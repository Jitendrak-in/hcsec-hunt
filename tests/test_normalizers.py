"""Normalizer tests on synthetic records shaped like each platform's documented export."""
from __future__ import annotations

import gzip
import json

import pytest

from conftest import ACCOUNT, OIDC_TFC, SUB_APPLY, TFC_ROLE, ali_event, az_rest, ct, ct_web_identity, entra_sp_signin, \
    gcp_entry, gh_audit, tfc_run, write_json
from hcsec_hunt.normalize import detect_source, load_file
from hcsec_hunt.normalize.context import NormalizeContext
from hcsec_hunt.timeutil import parse_ts

CTX = NormalizeContext(state_backends={"aws_s3": [{"bucket": "example-tfstate", "key_prefix": "env/"}],
                                       "gcs": [{"bucket": "example-gcs-state"}]},
                       protected_branches=["main", "release/*"], integration_actors=["terraform-cloud[bot]"])


def load(tmp_path, name, obj, source=None, raw=None):
    path = tmp_path / name
    if raw is not None:
        path.write_text(raw, encoding="utf-8")
    else:
        write_json(path, obj)
    return load_file(path, CTX, source)


def test_cloudtrail_web_identity_and_session_call(tmp_path):
    fed = ct_web_identity("2026-12-06T03:00:00Z", TFC_ROLE, SUB_APPLY, "ASIATEST")
    call = ct("GetObject", "s3.amazonaws.com", "2026-12-06T03:01:00Z", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/tfc-network-apply/s",
              issuer_arn=TFC_ROLE, key="ASIATEST", req={"bucketName": "example-tfstate", "key": "env/prod/terraform.tfstate"},
              web_fed=OIDC_TFC)
    res = load(tmp_path, "ct.json", {"Records": [fed, call]})
    assert res.source_counts == {"cloudtrail": 2}
    ev_fed, ev_call = res.events
    assert ev_fed.principal_type == "federated_workload"
    assert ev_fed.federated_issuer == "app.terraform.io"
    assert ev_fed.federated_subject == SUB_APPLY
    assert ev_fed.attributes["issued_session_key"] == "ASIATEST"
    assert ev_fed.attributes["target_role_arn"] == TFC_ROLE
    assert ev_call.principal_id == TFC_ROLE and ev_call.session_id == "ASIATEST"
    assert ev_call.auth_mechanism == "oidc_federation"
    assert ev_call.attributes["is_state_object"] is True
    assert ev_call.event_time == parse_ts("2026-12-06T03:01:00Z")
    assert len(ev_call.raw_ref.sha256) == 64


def test_cloudtrail_lookup_events_wrapper_and_world_cidr(tmp_path):
    inner = ct("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", "2026-12-06T03:00:00Z", arn="arn:aws:iam::111111111111:user/x",
               utype="IAMUser", key="AKIAEXAMPLE", req={"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}})
    wrapper = {"Events": [{"EventId": "e1", "EventName": "AuthorizeSecurityGroupIngress", "CloudTrailEvent": json.dumps(inner)}]}
    res = load(tmp_path, "lookup.json", wrapper)
    ev = res.events[0]
    assert ev.attributes["opens_world"] is True and ev.auth_mechanism == "static_key"


def test_cloudtrail_gzip_and_console(tmp_path):
    rec = ct("ConsoleLogin", "signin.amazonaws.com", "2026-12-06T03:00:00Z", arn="arn:aws:iam::111111111111:user/x",
             utype="IAMUser", console=True)
    path = tmp_path / "trail.json.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump({"Records": [rec]}, handle)
    res = load_file(path, CTX)
    assert res.events[0].auth_mechanism == "console"


def test_malformed_lines_and_missing_fields_are_counted_not_fatal(tmp_path):
    good = json.dumps(ct("ListBuckets", "s3.amazonaws.com", "2026-12-06T03:00:00Z", arn="a", utype="IAMUser"))
    missing_time = ct("ListBuckets", "s3.amazonaws.com", "2026-12-06T03:00:00Z", arn="a", utype="IAMUser")
    del missing_time["eventTime"]
    raw = "\n".join([good, "{not json", json.dumps(missing_time), json.dumps({"unrelated": True})]) + "\n"
    res = load(tmp_path, "mixed.jsonl", None, raw=raw)
    assert len(res.events) == 1
    assert len(res.errors) == 2  # the broken line and the record without eventTime
    assert res.skipped == 1


def test_duplicate_records_in_one_file(tmp_path):
    rec = ct("ListBuckets", "s3.amazonaws.com", "2026-12-06T03:00:00Z", arn="a", utype="IAMUser", event_id="same")
    res = load(tmp_path, "dup.json", {"Records": [rec, rec]})
    assert len(res.events) == 1 and res.duplicates == 1


def test_azure_rest_started_dropped_and_role_guid(tmp_path):
    body = {"properties": {"roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
                           "principalId": "p1", "principalType": "ServicePrincipal"}}
    recs = [az_rest("Microsoft.Authorization/roleAssignments/write", "2026-12-06T04:00:00Z", app_id="app-1", status="Started"),
            az_rest("Microsoft.Authorization/roleAssignments/write", "2026-12-06T04:00:01Z", app_id="app-1", body=body)]
    res = load(tmp_path, "az.json", {"value": recs})
    assert len(res.events) == 1
    ev = res.events[0]
    assert ev.principal_id == "app:app-1" and ev.principal_type == "service_principal"
    assert ev.attributes["role_definition_guid"] == "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
    assert ev.session_id == "uti-1" and ev.result == "success"


def test_azure_log_analytics_and_archive_shapes(tmp_path):
    la = {"TimeGenerated": "2026-12-06T04:00:00.1234567Z", "OperationNameValue": "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
          "Caller": "admin@example.invalid", "CallerIpAddress": "192.0.2.1", "ActivityStatusValue": "Success",
          "Claims": json.dumps({"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@example.invalid", "uti": "u"}),
          "SubscriptionId": "sub-1", "_ResourceId": "/subscriptions/sub-1/x", "EventDataId": "la-1", "CorrelationId": "c"}
    archive = {"time": "2026-12-06T05:00:00Z", "resourceId": "/subscriptions/sub-2/resourceGroups/r/providers/Microsoft.Network/networkSecurityGroups/n/securityRules/r1",
               "operationName": "Microsoft.Network/networkSecurityGroups/securityRules/write", "category": "Administrative",
               "resultType": "Success", "callerIpAddress": "192.0.2.2", "correlationId": "c2",
               "identity": {"claims": {"appid": "app-2", "uti": "u2"}},
               "properties": {"requestbody": json.dumps({"properties": {"sourceAddressPrefix": "*", "access": "Allow", "direction": "Inbound",
                                                                         "destinationPortRange": "22"}})}}
    res = load(tmp_path, "az2.json", [la, archive])
    a, b = res.events
    assert a.principal_type == "human" and a.scope == "sub-1"
    assert b.scope == "sub-2" and b.attributes["opens_world"] is True


def test_entra_audit_and_signins(tmp_path):
    audit = {"id": "a1", "activityDateTime": "2026-12-06T05:00:00Z", "activityDisplayName": "Update application – Certificates and secrets management ",
             "category": "ApplicationManagement", "result": "success",
             "initiatedBy": {"app": {"appId": "app-x", "displayName": "automation", "servicePrincipalId": "sp-x"}},
             "targetResources": [{"id": "app-obj-1", "type": "Application",
                                  "modifiedProperties": [{"displayName": "FederatedIdentityCredentials", "newValue": "[...]"}]}]}
    sign = entra_sp_signin("2026-12-06T06:00:00Z", "app-y", cred="clientSecret", key_id="k-1")
    la_sign = {"Type": "AADServicePrincipalSignInLogs", "TimeGenerated": "2026-12-06T06:30:00Z", "AppId": "app-z",
               "ServicePrincipalId": "sp-z", "IPAddress": "198.51.100.9", "ResultType": "7000215",
               "ClientCredentialType": "ClientSecret", "UniqueTokenIdentifier": "uti-z", "Id": "la-s"}
    human = {"id": "h1", "createdDateTime": "2026-12-06T07:00:00Z", "appId": "app-portal", "userPrincipalName": "user@example.invalid",
             "userId": "u-1", "ipAddress": "192.0.2.9", "isInteractive": True, "status": {"errorCode": 0},
             "location": {"city": "Somewhere", "countryOrRegion": "XX"}}
    res_a = load(tmp_path, "audit.json", {"value": [audit]})
    res_s = load(tmp_path, "sign.json", {"value": [sign, la_sign, human]})
    ev = res_a.events[0]
    assert ev.principal_id == "app:app-x" and "FederatedIdentityCredentials" in ev.attributes["modified_properties_text"]
    s1, s2, s3 = res_s.events
    assert s1.auth_mechanism == "client_secret" and s1.attributes["credential_key_id"] == "k-1"
    assert s2.result == "failure" and s2.session_id == "uti-z"
    assert s3.principal_type == "human" and s3.attributes["interactive"] is True
    assert "location" not in json.dumps(s3.to_dict()).lower() or "somewhere" not in json.dumps(s3.to_dict()).lower()


def test_gcp_wif_delegation_and_policy_delta(tmp_path):
    subject = "principal://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/hcp/subject/" + SUB_APPLY
    token = gcp_entry("GenerateAccessToken", "2026-12-06T07:00:00Z", None, service="iamcredentials.googleapis.com",
                      log="data_access", subject=subject,
                      resource="projects/-/serviceAccounts/tfc-apply@example-project.iam.gserviceaccount.com")
    call = gcp_entry("google.iam.admin.v1.CreateServiceAccountKey", "2026-12-06T07:01:00Z",
                     "tfc-apply@example-project.iam.gserviceaccount.com",
                     delegation=[{"principalSubject": subject}])
    policy = gcp_entry("SetIamPolicy", "2026-12-06T07:02:00Z", "admin@example.invalid", service="cloudresourcemanager.googleapis.com",
                       deltas=[{"action": "ADD", "role": "roles/owner", "member": "user:x@example.invalid"},
                               {"action": "REMOVE", "role": "roles/viewer", "member": "user:y@example.invalid"}])
    denied = gcp_entry("storage.objects.get", "2026-12-06T07:03:00Z", "tfc-apply@example-project.iam.gserviceaccount.com",
                       service="storage.googleapis.com", log="data_access", code=7,
                       resource="projects/_/buckets/example-gcs-state/objects/prod/default.tfstate")
    res = load(tmp_path, "gcp.json", [token, call, policy, denied])
    t, c, p, d = res.events
    assert t.federated_subject == SUB_APPLY and t.attributes["target_service_account"].startswith("tfc-apply@")
    assert t.principal_type == "federated_workload"
    assert c.federated_subject == SUB_APPLY and c.auth_mechanism == "oidc_federation"
    assert p.attributes["added_roles"] == ["roles/owner"]
    assert d.result == "failure" and d.error_code == "PERMISSION_DENIED" and d.attributes["is_state_object"] is True


def test_actiontrail_direct_and_sls_wrapper(tmp_path):
    direct = ali_event("AuthorizeSecurityGroup", "2026-12-06T08:00:00Z", service="Ecs",
                       req={"SourceCidrIp": "0.0.0.0/0", "PortRange": "22/22"})
    sls = {"__time__": 1796500000, "event": json.dumps(ali_event("AssumeRole", "2026-12-06T08:01:00Z", service="Sts",
                                                                 req={"RoleArn": "acs:ram::5000000000000001:role/terraform"},
                                                                 key="STS.EXAMPLE", region="cn-shanghai"))}
    res = load(tmp_path, "ali.json", [direct, sls])
    a, b = res.events
    assert a.attributes["opens_world"] is True and a.auth_mechanism == "static_key" and a.service == "ecs"
    assert b.auth_mechanism == "sts_token" and b.attributes["mainland_china"] is True
    assert b.attributes["target_role_arn"].endswith(":role/terraform")


def test_github_audit_prepared_job_and_integration(tmp_path):
    job = gh_audit("workflows.prepared_workflow_job", 1796481449000, "dev-user", repo="example-org/app",
                   job_workflow_ref="example-org/app/.github/workflows/ci.yml@refs/heads/release/2026.12",
                   secrets_passed="AWS_ROLE,NPM_TOKEN", actor_ip="192.0.2.7", actor_location={"country_code": "XX"})
    feature = gh_audit("workflows.prepared_workflow_job", 1796481450000, "dev-user", repo="example-org/app",
                       job_workflow_ref="example-org/app/.github/workflows/ci.yml@refs/heads/feature-x", secrets_passed=[])
    bot = gh_audit("workflows.created_workflow_run", 1796481451000, "dependabot[bot]", repo="example-org/app",
                   head_branch="dependabot/npm/x", workflow_run_id=1)
    tfc = gh_audit("git.push", 1796481452000, "terraform-cloud[bot]", repo="example-org/infra",
                   programmatic_access_type="GitHub App server-to-server token")
    res = load(tmp_path, "gh.json", [job, feature, bot, tfc])
    j, f, b, t = res.events
    assert j.attributes["secrets_passed_count"] == 2 and j.attributes["non_protected_ref"] is False
    assert j.event_time == parse_ts("2026-12-05T14:37:29Z")
    assert "actor_location" not in j.attributes
    assert f.attributes["non_protected_ref"] is True and f.attributes["secrets_passed_count"] == 0
    assert b.attributes["non_protected_ref"] is False  # excluded bot branch prefix
    assert t.principal_type == "bot" and t.attributes["is_hcp_terraform_integration"] is True
    assert t.auth_mechanism == "app_token"


def test_run_sources(tmp_path):
    gh_run = {"id": 42, "name": "deploy", "head_branch": "main", "head_sha": "b" * 40, "path": ".github/workflows/deploy.yml",
              "event": "push", "status": "completed", "conclusion": "success", "workflow_id": 7, "run_number": 3,
              "run_attempt": 1, "created_at": "2026-12-06T09:00:00Z", "run_started_at": "2026-12-06T09:00:05Z",
              "updated_at": "2026-12-06T09:05:00Z", "actor": {"login": "dev"}, "repository": {"full_name": "example-org/infra"}}
    job = {"id": 1, "run_id": 42, "runner_name": "self-hosted-1", "runner_group_name": "prod", "labels": ["self-hosted"],
           "started_at": "2026-12-06T09:00:10Z", "completed_at": "2026-12-06T09:04:00Z", "steps": []}
    ado = {"id": 77, "buildNumber": "20261206.1", "definition": {"name": "infra-deploy-prod"}, "sourceBranch": "refs/heads/main",
           "sourceVersion": "c" * 40, "startTime": "2026-12-06T09:10:00Z", "finishTime": "2026-12-06T09:20:00Z",
           "requestedFor": {"uniqueName": "dev@example.invalid"}, "repository": {"name": "infra"}, "result": "succeeded"}
    gitlab = {"id": 88, "project_id": 5, "sha": "d" * 40, "ref": "main", "status": "success", "source": "push",
              "created_at": "2026-12-06T09:30:00Z", "updated_at": "2026-12-06T09:35:00Z", "web_url": "https://gitlab.example.invalid/p/-/pipelines/88"}
    jenkins = {"number": 12, "fullDisplayName": "infra-deploy #12", "timestamp": 1796500000000, "duration": 600000,
               "result": "SUCCESS", "actions": [{"lastBuiltRevision": {"SHA1": "e" * 40, "branch": [{"name": "origin/main"}]}}]}
    res = load(tmp_path, "runs.json", [gh_run, job, ado, gitlab, jenkins])
    platforms = sorted(r.platform for r in res.runs)
    assert platforms == ["azure_devops", "github_actions", "github_actions", "gitlab", "jenkins"]
    jenkins_run = next(r for r in res.runs if r.platform == "jenkins")
    assert jenkins_run.branch == "main" and (jenkins_run.end - jenkins_run.start).seconds == 600
    csv_path = tmp_path / "runs.csv"
    csv_path.write_text("platform,run_id,start,end,repo,branch,commit_sha,pipeline,actor,status,runner,environment,identities,message\n"
                        "other,ali-1,2026-12-06T10:00:00Z,2026-12-06T10:10:00Z,,main,,ali-deploy,,success,,,ali-terraform-ak,CHG1\n",
                        encoding="utf-8")
    res_csv = load_file(csv_path, CTX)
    assert res_csv.runs[0].identities == ["ali-terraform-ak"]


def test_hcp_terraform_run_audit_state(tmp_path):
    run = tfc_run("run-1", "prod-network", "networking", "2026-12-01T10:00:00Z",
                  plan=("2026-12-01T10:00:30Z", "2026-12-01T10:05:00Z"), apply=("2026-12-01T10:06:00Z", "2026-12-01T10:12:00Z"),
                  message="Apply CHG1001")
    audit = {"id": "au-1", "version": "0", "type": "Resource", "timestamp": "2026-12-06T10:00:00.000Z",
             "auth": {"accessor_id": "user-abc", "description": "someone", "type": "Client", "impersonator_id": "user-hashicorp",
                      "organization_id": "org-1"}, "request": {"id": "r-1"},
             "resource": {"id": "var-1", "type": "var", "action": "update", "meta": None}}
    state = {"state_version": {"id": "sv-1", "type": "state-versions",
                               "attributes": {"created-at": "2026-12-06T11:00:00Z", "serial": 42},
                               "relationships": {"run": {"data": None}, "created-by": {"data": {"id": "user-abc"}}}},
             "workspace": {"name": "prod-network", "organization": "EXAMPLE-ORG"}}
    res = load_file(write_json(tmp_path / "tfc.json", [run]), CTX, change_pattern=r"\bCHG\d+\b")
    r = res.runs[0]
    assert [p["phase"] for p in r.phases] == ["plan", "apply"] and r.change_ref == "CHG1001"
    assert r.oidc_subjects()[1] == "organization:EXAMPLE-ORG:project:networking:workspace:prod-network:run_phase:apply"
    res2 = load(tmp_path, "tfc2.json", [audit, state])
    a, s = res2.events
    assert a.operation == "var.update" and a.attributes["impersonated"] is True
    assert s.operation == "state_version.create" and s.attributes["has_run"] is False


@pytest.mark.parametrize("record,expected", [
    (ct("X", "s3.amazonaws.com", "2026-12-06T00:00:00Z"), "cloudtrail"),
    (ali_event("X", "2026-12-06T00:00:00Z"), "actiontrail"),
    (gcp_entry("m", "2026-12-06T00:00:00Z", "p"), "gcp_audit"),
    (gh_audit("repo.access", 1, "a"), "github_audit"),
])
def test_detection_disambiguates_similar_shapes(record, expected):
    assert detect_source(record) == expected


# ------------------------------------------------------------------------------ fixes from the vendor-documentation re-check
def test_azure_role_assignment_body_in_pascal_case(tmp_path):
    body = {"Properties": {"RoleDefinitionId": "/subscriptions/x/providers/Microsoft.Authorization/roleDefinitions/"
                                               "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "PrincipalId": "22222222-2222-4222-8222-222222222222",
                           "PrincipalType": "ServicePrincipal"}}
    rec = az_rest("Microsoft.Authorization/roleAssignments/write", "2026-12-06T04:00:00Z", app_id="app-x", body=body)
    ev = load(tmp_path, "az.json", {"value": [rec]}).events[0]
    assert ev.attributes["role_definition_guid"] == "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
    assert ev.attributes["assignee_principal_id"] == "22222222-2222-4222-8222-222222222222"


def test_azure_nsg_rule_in_pascal_case_opens_world(tmp_path):
    body = {"Properties": {"SourceAddressPrefix": "*", "Access": "Allow", "Direction": "Inbound", "DestinationPortRange": "22"}}
    rec = az_rest("Microsoft.Network/networkSecurityGroups/securityRules/write", "2026-12-06T04:05:00Z", app_id="app-x", body=body)
    ev = load(tmp_path, "nsg.json", {"value": [rec]}).events[0]
    assert ev.attributes.get("opens_world") is True


def test_alibaba_ims_events_keep_their_service(tmp_path):
    rec = ali_event("CreateOIDCProvider", "2026-12-06T05:00:00Z", service="Ims")
    ev = load(tmp_path, "ali.json", {"Events": [rec]}).events[0]
    assert ev.service == "ims" and ev.operation == "CreateOIDCProvider"


def test_gcp_token_exchange_with_raw_subject_and_mapped_principal(tmp_path):
    raw_sub = "organization:EXAMPLE-ORG:project:data:workspace:prod-gcp:run_phase:apply"
    rec = gcp_entry("google.identity.sts.v1.SecurityTokenService.ExchangeToken", "2026-12-06T06:00:00Z", None,
                    service="sts.googleapis.com", log="data_access", subject=raw_sub)
    rec["protoPayload"]["metadata"] = {"mapped_principal": "principal://iam.googleapis.com/projects/123456789012/locations/"
                                                           f"global/workloadIdentityPools/tfc-pool/subject/{raw_sub}"}
    ev = load(tmp_path, "gcp.json", [rec]).events[0]
    assert ev.federated_subject == raw_sub
    assert ev.federated_issuer == "wif:123456789012/tfc-pool"
    assert ev.principal_type == "federated_workload"


def test_gcp_token_exchange_without_mapped_principal_keeps_raw_subject(tmp_path):
    raw_sub = "repo:example-org/infra:ref:refs/heads/main"
    rec = gcp_entry("google.identity.sts.v1.SecurityTokenService.ExchangeToken", "2026-12-06T06:05:00Z", None,
                    service="sts.googleapis.com", log="data_access", subject=raw_sub)
    ev = load(tmp_path, "gcp2.json", [rec]).events[0]
    assert ev.federated_subject == raw_sub and ev.federated_issuer == "wif:unmapped"
