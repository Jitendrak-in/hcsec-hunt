"""The ten required test cases from the investigation brief, plus the HCSEC-specific scenarios,
exercised end to end through analyze() on synthetic evidence."""
from __future__ import annotations

import csv
import json

import pytest

from conftest import (ACCOUNT, AZ_APP, GCP_SA, GHA_ROLE, LEGACY_USER, OIDC_GH, SUB_APPLY, TFC_ROLE, ali_event,
                      az_rest, ct, ct_web_identity, entra_sp_signin, gcp_entry, gh_audit, tfc_run, write_json)
from hcsec_hunt.pipeline import analyze
from hcsec_hunt.schema import FindingClass


def ms(iso_text: str) -> int:
    from hcsec_hunt.timeutil import parse_ts
    return int(parse_ts(iso_text).timestamp() * 1000)


@pytest.fixture
def dataset(tmp_path, base_cfg):
    ct_records = [
        # 1. approved deployment: federation inside run-AAA's apply phase, then a sensitive call on that session
        ct_web_identity("2026-12-01T10:06:30Z", TFC_ROLE, SUB_APPLY, "ASIAAPPROVED0000001", event_id="c1-fed"),
        ct("CreateRole", "iam.amazonaws.com", "2026-12-01T10:07:00Z", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/tfc-network-apply/terraform-run",
           issuer_arn=TFC_ROLE, key="ASIAAPPROVED0000001", req={"roleName": "app-role"}, event_id="c1-call",
           web_fed="arn:aws:iam::111111111111:oidc-provider/app.terraform.io"),
        ct("DescribeInstances", "ec2.amazonaws.com", "2026-12-01T10:07:10Z", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/tfc-network-apply/terraform-run",
           issuer_arn=TFC_ROLE, key="ASIAAPPROVED0000001", event_id="c1-read",
           web_fed="arn:aws:iam::111111111111:oidc-provider/app.terraform.io"),
        # 2. Terraform role used without a run (6 Dec 03:00, run history complete)
        ct_web_identity("2026-12-06T03:00:00Z", TFC_ROLE, SUB_APPLY, "ASIANORUN0000000001", event_id="c2-fed",
                        ip="203.0.113.77"),
        ct("CreateAccessKey", "iam.amazonaws.com", "2026-12-06T03:01:00Z", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/tfc-network-apply/x",
           issuer_arn=TFC_ROLE, key="ASIANORUN0000000001", req={"userName": "svc-backup"}, ip="203.0.113.77",
           ua="aws-cli/2.17", event_id="c2-call", web_fed="arn:aws:iam::111111111111:oidc-provider/app.terraform.io"),
        # 3. emergency change covers a legacy CI user's policy attachment with no Jenkins run
        ct("AttachUserPolicy", "iam.amazonaws.com", "2026-12-10T10:30:00Z", arn=LEGACY_USER, utype="IAMUser",
           key="AKIALEGACY0000000001", req={"userName": "legacy-ci", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
           event_id="c3-call"),
        # 5. logging disabled by a human, no change
        ct("StopLogging", "cloudtrail.amazonaws.com", "2026-12-07T22:00:00Z", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/AdminSSO/jane.doe@example.invalid",
           utype="AssumedRole", issuer_arn=f"arn:aws:iam::{ACCOUNT}:role/AdminSSO", key="ASIAHUMAN0000000001",
           ip="192.0.2.15", ua="console.amazonaws.com", req={"name": "org-trail"}, event_id="c5-call"),
        # 7. legacy CI user from an unexpected network
        ct("ListBuckets", "s3.amazonaws.com", "2026-12-08T09:00:00Z", arn=LEGACY_USER, utype="IAMUser",
           key="AKIALEGACY0000000001", ip="203.0.113.50", event_id="c7-call"),
        # 11. HCP Terraform federation while the service was suspended
        ct_web_identity("2026-12-10T08:00:00Z", TFC_ROLE, SUB_APPLY, "ASIASUSPENDED000001", event_id="c11-fed"),
        # 12. official IOC as source IP
        ct("GetCallerIdentity", "sts.amazonaws.com", "2026-12-05T15:00:00Z", arn=LEGACY_USER, utype="IAMUser",
           key="AKIALEGACY0000000001", ip="154.192.25.245", ua="curl/8.18.0", event_id="c12-call"),
        # 14. GitHub token from an unprotected branch exchanged for the deploy role, then used
        ct_web_identity("2026-12-05T14:10:00Z", GHA_ROLE, "repo:example-org/infra:ref:refs/heads/probe-6404-x",
                        "ASIABRANCH000000001", provider=OIDC_GH, event_id="c14-fed"),
        ct("GetSecretValue", "secretsmanager.amazonaws.com", "2026-12-05T14:11:00Z", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/gha-deploy/x",
           issuer_arn=GHA_ROLE, key="ASIABRANCH000000001", req={"secretId": "prod/db"}, event_id="c14-call",
           web_fed=OIDC_GH),
    ]
    # 8. failed privileged calls: twelve denials in one hour
    for i in range(12):
        ct_records.append(ct("ListUsers", "iam.amazonaws.com", f"2026-12-08T11:{i:02d}:00Z", arn=LEGACY_USER,
                             utype="IAMUser", key="AKIALEGACY0000000001", error="AccessDenied", event_id=f"c8-{i}"))
    # duplicate record in a second file must be removed
    files = [(write_json(tmp_path / "cloudtrail.json", {"Records": ct_records}), None),
             (write_json(tmp_path / "cloudtrail-dup.json", {"Records": ct_records[:1]}), None)]
    runs = [tfc_run("run-AAA", "prod-network", "networking", "2026-12-01T10:00:00Z",
                    plan=("2026-12-01T10:00:30Z", "2026-12-01T10:05:00Z"),
                    apply=("2026-12-01T10:06:00Z", "2026-12-01T10:12:00Z"), message="Deploy CHG1001")]
    files.append((write_json(tmp_path / "tfc_runs.json", runs), None))
    az = [
        # 4. credential added to the tier-0 automation app by a human, no change record
        {"id": "aud-1", "activityDateTime": "2026-12-06T05:00:00Z", "activityDisplayName": "Add service principal credentials",
         "category": "ApplicationManagement", "result": "success",
         "initiatedBy": {"user": {"id": "u-1", "userPrincipalName": "admin.person@example.invalid", "ipAddress": "192.0.2.44"}},
         "targetResources": [{"id": AZ_APP, "displayName": "tfc-azure-sp", "type": "ServicePrincipal",
                              "modifiedProperties": [{"displayName": "KeyDescription", "newValue": "[KeyIdentifier=abc]"}]}]},
    ]
    files.append((write_json(tmp_path / "entra_audit.json", {"value": az}), None))
    signins = [entra_sp_signin("2026-12-06T04:00:00Z", AZ_APP)]  # 13. azure side of the cross-cloud lineage
    files.append((write_json(tmp_path / "entra_signins.json", {"value": signins}), None))
    activity = [az_rest("Microsoft.Authorization/roleAssignments/write", "2026-12-06T04:05:00Z", app_id=AZ_APP,
                        uti="uti-sp-1", status="Started", record_id="ed-started"),
                az_rest("Microsoft.Authorization/roleAssignments/write", "2026-12-06T04:05:01Z", app_id=AZ_APP,
                        uti="uti-sp-1", record_id="ed-succeeded",
                        body={"properties": {"roleDefinitionId": "/subscriptions/x/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
                                             "principalId": "22222222-2222-4222-8222-222222222222"}})]
    files.append((write_json(tmp_path / "azure_activity.json", {"value": activity}), None))
    gcp = [  # 10. uncorrelated activity for an identity whose run history was never collected
        gcp_entry("google.iam.admin.v1.CreateServiceAccountKey", "2026-12-07T01:00:00Z", GCP_SA,
                  resource="projects/example-project/serviceAccounts/backup@example-project.iam.gserviceaccount.com"),
    ]
    files.append((write_json(tmp_path / "gcp.json", gcp), None))
    gh = [  # 6. workflow on an unprotected branch received secrets
        gh_audit("workflows.prepared_workflow_job", ms("2026-12-05T14:09:00Z"), "example-release-bot",
                 repo="example-org/infra", workflow_run_id=9001, job_name="docs-check",
                 job_workflow_ref="example-org/infra/.github/workflows/zz-probe-6404.yml@refs/heads/probe-6404-x",
                 secrets_passed=["AWS_ROLE_ARN", "SLACK_TOKEN"], is_hosted_runner=True, runner_name="GitHub Actions 2"),
        gh_audit("workflows.created_workflow_run", ms("2026-12-05T14:08:30Z"), "example-release-bot",
                 repo="example-org/infra", workflow_run_id=9001, head_branch="probe-6404-x", head_sha="a" * 40,
                 event="push", name="docs-check", started_at="2026-12-05T14:08:30Z"),
    ]
    files.append((write_json(tmp_path / "gh_audit.json", gh), None))
    ali = [ali_event("CreateAccessKey", "2026-12-06T06:00:00Z", req={"UserName": "terraform-ci"}),
           ali_event("DescribeInstances", "2026-12-06T06:01:00Z", region="cn-hangzhou", service="Ecs")]
    files.append((write_json(tmp_path / "actiontrail.json", {"Events": ali}), None))
    return base_cfg, files, tmp_path


@pytest.fixture
def result(dataset):
    cfg, files, tmp_path = dataset
    out = tmp_path / "out"
    res = analyze(cfg, files, out_dir=str(out))
    return res, out


def find(res, rule_id, **attrs):
    hits = [f for f in res.findings if f.rule_id == rule_id]
    for key, value in attrs.items():
        hits = [f for f in hits if getattr(f, key) == value]
    return hits


def by_evidence(res, record_id):
    return [f for f in res.findings if any(e.get("record_id") == record_id for e in f.evidence)]


def test_case1_approved_terraform_deployment_has_no_unauthorized_finding(result):
    res, _ = result
    linked = by_evidence(res, "c1-fed") + by_evidence(res, "c1-call") + by_evidence(res, "c1-read")
    assert linked, "the sensitive CreateRole call should still be reported for review"
    assert all(f.classification == FindingClass.LEGITIMATE_UNUSUAL for f in linked)
    assert {f.rule_id for f in linked} == {"AWS-IAM-002"}
    assert "CHG1001" in " ".join(linked[0].reasons)


def test_case2_terraform_role_without_run_is_suspicious(result):
    res, _ = result
    fed = find(res, "AWS-STS-001")
    assert fed and fed[0].classification == FindingClass.SUSPICIOUS
    key = find(res, "AWS-IAM-001")
    assert key and key[0].classification == FindingClass.SUSPICIOUS and key[0].confidence == "high"
    session = [f for f in find(res, "XC-A-001") if any(e["record_id"] == "c2-call" for e in f.evidence)]
    assert session and "CreateAccessKey" in " ".join(session[0].reasons)


def test_case3_emergency_change_is_authorized_exception(result):
    res, _ = result
    hits = by_evidence(res, "c3-call")
    assert hits and all(f.classification == FindingClass.LEGITIMATE_UNUSUAL for f in hits)
    assert any("emergency change CHG2002" in r for f in hits for r in f.reasons)


def test_case4_new_privileged_credential_is_high_priority(result):
    res, _ = result
    hits = find(res, "AZ-ENTRA-001")
    assert hits and hits[0].classification == FindingClass.SUSPICIOUS
    assert hits[0].identity_key == "az-tfc-sp"
    assert hits[0].priority in ("P1", "P2")
    assert hits[0].principal.startswith("person:"), "human initiator must be pseudonymised"


def test_case5_logging_disabled_is_high_severity(result):
    res, _ = result
    hits = find(res, "AWS-LOG-001")
    assert hits and hits[0].severity == "critical" and hits[0].classification == FindingClass.SUSPICIOUS


def test_case6_workflow_from_unauthorized_branch_is_suspicious(result):
    res, _ = result
    hits = find(res, "GH-WF-001")
    assert hits and hits[0].classification == FindingClass.SUSPICIOUS
    iocs = find(res, "IOC-002")
    assert any("probe" in " ".join(f.reasons) or "zz-probe" in " ".join(f.reasons) for f in iocs)


def test_case7_unexpected_source_ip_is_identity_anomaly(result):
    res, _ = result
    hits = find(res, "AWS-IDN-002")
    assert any(f.source_ip == "203.0.113.50" for f in hits)
    assert all(f.classification == FindingClass.SUSPICIOUS for f in hits)


def test_case8_failed_privileged_calls_are_recon_candidates(result):
    res, _ = result
    hits = find(res, "AWS-REC-001")
    assert hits and hits[0].event_count == 12 and hits[0].classification == FindingClass.SUSPICIOUS


def test_case9_missing_audit_logs_is_visibility_gap(result):
    res, _ = result
    gaps = [f for f in find(res, "GAP-001") if "222222222222" in " ".join(f.reasons)]
    assert gaps and gaps[0].classification == FindingClass.TELEMETRY_GAP
    assert find(res, "GAP-003")  # no GCP Data Access logs, no Key Vault logs


def test_case10_uncorrelated_activity_requires_investigation_not_malice(result):
    res, _ = result
    hits = find(res, "GCP-IAM-001")
    assert hits and hits[0].classification == FindingClass.SUSPICIOUS and hits[0].confidence == "low"
    assert any("run history incomplete" in limit for limit in hits[0].limitations)
    assert not [f for f in res.findings if f.classification == FindingClass.CONFIRMED_MALICIOUS]


def test_hcp_federation_during_suspension_is_critical(result):
    res, _ = result
    hits = find(res, "AWS-STS-003")
    assert hits and hits[0].severity == "critical" and hits[0].confidence == "high"


def test_official_ioc_is_reported(result):
    res, _ = result
    hits = find(res, "IOC-001")
    assert hits and hits[0].severity == "critical"
    assert "also matched weak indicator(s): curl/8.18.0" in hits[0].reasons


def test_unprotected_branch_token_used_for_cloud_calls(result):
    res, _ = result
    hits = find(res, "XC-D-001")
    assert hits and hits[0].severity == "critical"
    assert any(e.get("record_id") == "c14-call" for e in hits[0].evidence)
    assert find(res, "AWS-STS-002"), "subject outside the role's allowed pattern"


def test_cross_cloud_lineage(result):
    res, _ = result
    hits = find(res, "XC-J-001")
    assert hits and hits[0].lineage == "hcpt:EXAMPLE-ORG/prod-network"


def test_mainland_china_events_skipped_outside_region(result):
    res, _ = result
    assert res.stats["residency_skipped"] == 1
    assert find(res, "GAP-005")


def test_duplicates_and_started_records_removed(result):
    res, _ = result
    assert res.stats["duplicates"] >= 1
    assert sum(1 for e in res.events if e.source_system == "azure_activity") == 1


def test_reports_written_and_parseable(result):
    res, out = result
    for name in ("findings_register.csv", "findings_register.json", "timeline.csv", "identity_exposure_inventory.csv",
                 "telemetry_gaps.csv", "executive_summary.md", "normalized_events.jsonl", "stats.json"):
        assert (out / name).exists(), name
    rows = list(csv.DictReader(open(out / "findings_register.csv", encoding="utf-8")))
    assert len(rows) == len(res.findings)
    summary = (out / "executive_summary.md").read_text(encoding="utf-8")
    assert "No suspicious activity observed within available telemetry" in summary or "Not assessed" in summary
    assert "jane.doe" not in (out / "findings_register.csv").read_text(encoding="utf-8")
    assert "jane.doe" not in (out / "normalized_events.jsonl").read_text(encoding="utf-8")
    assert "admin.person" not in (out / "findings_register.json").read_text(encoding="utf-8")
    json.loads((out / "findings_register.json").read_text(encoding="utf-8"))
