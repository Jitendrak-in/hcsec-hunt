"""Synthetic fixtures. Every value here is invented for testing: account 111111111111, organization
EXAMPLE-ORG, repositories under example-org, documentation IP ranges (RFC 5737) for 'unexpected'
networks, and the published HCSEC-2026-64 indicators only where an IOC match is under test."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import yaml

os.environ.setdefault("HCSEC_PSEUDONYM_KEY", "test-only-pseudonym-key-0123456789")

ACCOUNT = "111111111111"
TFC_ROLE = f"arn:aws:iam::{ACCOUNT}:role/tfc-network-apply"
GHA_ROLE = f"arn:aws:iam::{ACCOUNT}:role/gha-deploy"
LEGACY_USER = f"arn:aws:iam::{ACCOUNT}:user/legacy-ci"
OIDC_TFC = f"arn:aws:iam::{ACCOUNT}:oidc-provider/app.terraform.io"
OIDC_GH = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
AZ_APP = "00000000-0000-4000-8000-000000000001"
GCP_SA = "tfc-apply@example-project.iam.gserviceaccount.com"
SUB_APPLY = "organization:EXAMPLE-ORG:project:networking:workspace:prod-network:run_phase:apply"

IDENTITIES = {
    "identities": [
        {"key": "tfc-aws-apply", "platform": "aws", "owner": "platform-network@example.invalid", "privilege_tier": 0,
         "principal_patterns": [TFC_ROLE, f"arn:aws:sts::{ACCOUNT}:assumed-role/tfc-network-apply/*"],
         "credential": "oidc_federation", "issuer": "app.terraform.io",
         "allowed_subjects": ["organization:EXAMPLE-ORG:project:networking:workspace:prod-network:run_phase:*"],
         "run_sources": [{"platform": "hcp_terraform", "organization": "EXAMPLE-ORG", "workspaces": ["prod-network"]}],
         "expected_user_agents": ["Terraform/"], "lineage": "hcpt:EXAMPLE-ORG/prod-network"},
        {"key": "gha-aws-deploy", "platform": "aws", "privilege_tier": 1,
         "principal_patterns": [GHA_ROLE, f"arn:aws:sts::{ACCOUNT}:assumed-role/gha-deploy/*"],
         "credential": "oidc_federation", "issuer": "token.actions.githubusercontent.com",
         "allowed_subjects": ["repo:example-org/infra:ref:refs/heads/main", "repo:example-org/infra:environment:prod"],
         "run_sources": [{"platform": "github_actions", "repos": ["example-org/infra"], "branches": ["main"]}],
         "lineage": "github:example-org/infra"},
        {"key": "legacy-ci-user", "platform": "aws", "privilege_tier": 1, "principal_patterns": [LEGACY_USER],
         "credential": "static_key", "allowed_source_cidrs": ["198.51.100.0/24"],
         "run_sources": [{"platform": "jenkins", "pipelines": ["infra-deploy*"]}]},
        {"key": "az-tfc-sp", "platform": "azure", "privilege_tier": 0, "app_ids": [AZ_APP],
         "credential": "oidc_federation", "issuer": "app.terraform.io",
         "run_sources": [{"platform": "hcp_terraform", "organization": "EXAMPLE-ORG", "workspaces": ["prod-network"]}],
         "lineage": "hcpt:EXAMPLE-ORG/prod-network"},
        {"key": "gcp-tfc-sa", "platform": "gcp", "privilege_tier": 1, "principal_patterns": [GCP_SA],
         "credential": "oidc_federation", "issuer": "app.terraform.io",
         "allowed_subjects": ["organization:EXAMPLE-ORG:project:data:workspace:prod-gcp:run_phase:*"],
         "run_sources": [{"platform": "hcp_terraform", "organization": "EXAMPLE-ORG", "workspaces": ["prod-gcp"]}]},
        {"key": "ali-terraform-ak", "platform": "alibaba", "privilege_tier": 1, "principal_patterns": ["terraform-ci"],
         "credential": "static_key", "allowed_source_cidrs": ["198.51.100.0/24"],
         "run_sources": [{"platform": "other", "pipelines": ["ali-deploy"]}]},
        {"key": "gh-release-bot", "platform": "github", "privilege_tier": 1, "logins": ["example-release-bot"],
         "credential": "pat"},
    ]
}

CHANGES = (
    "change_id,state,type,start_utc,end_utc,identities,scopes,workspaces,repos,principals,approver\n"
    "CHG1001,approved,normal,2026-12-01T00:00:00Z,2026-12-01T23:59:59Z,tfc-aws-apply,,prod-network,,,cab@example.invalid\n"
    "CHG2002,approved,emergency,2026-12-10T10:00:00Z,2026-12-10T12:00:00Z,legacy-ci-user,,,,,duty-manager@example.invalid\n"
    "CHG3003,rejected,normal,2026-12-06T00:00:00Z,2026-12-06T23:59:59Z,tfc-aws-apply,,prod-network,,,cab@example.invalid\n"
)

COVERAGE = [
    {"source": "hcp_terraform_runs", "key": "EXAMPLE-ORG/prod-network", "start": "2026-11-01T00:00:00Z", "end": "2026-12-31T00:00:00Z", "complete": True},
    {"source": "github_actions_runs", "key": "example-org/infra", "start": "2026-11-01T00:00:00Z", "end": "2026-12-31T00:00:00Z", "complete": True},
    {"source": "jenkins_runs", "key": "*", "start": "2026-11-01T00:00:00Z", "end": "2026-12-31T00:00:00Z", "complete": True},
]


def write_json(path: Path, obj) -> str:
    path.write_text(json.dumps(obj), encoding="utf-8")
    return str(path)


@pytest.fixture
def base_cfg(tmp_path):
    (tmp_path / "identities.yaml").write_text(yaml.safe_dump(IDENTITIES), encoding="utf-8")
    (tmp_path / "changes.csv").write_text(CHANGES, encoding="utf-8")
    cfg = {
        "case_id": "TEST-HCSEC",
        "window": {"start": "2026-11-01T00:00:00Z", "end": "2026-12-14T00:00:00Z"},
        "baseline": {"identities": "identities.yaml", "change_records": "changes.csv", "run_history_coverage": COVERAGE},
        "managed_scopes": {"aws_accounts": [ACCOUNT, "222222222222"]},
        "github": {"protected_branches": ["main"], "hcp_terraform_integration_actors": ["terraform-cloud[bot]"]},
        "asset_criticality": [{"pattern": ACCOUNT, "level": "critical"}],
    }
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    from hcsec_hunt.config import load_config
    return load_config(tmp_path / "config.yaml")


# ---------------------------------------------------------------------------- raw record builders
def ct(event_name, source, when, *, arn=None, utype="AssumedRole", key=None, issuer_arn=None, ip="198.51.100.10",
       ua="APN/1.0 HashiCorp/1.0 Terraform/1.14.0 (+https://www.terraform.io) terraform-provider-aws/6.20.0",
       req=None, resp=None, error=None, event_id=None, region="eu-west-1", web_fed=None, console=False):
    ui = {"type": utype, "accountId": ACCOUNT}
    if arn:
        ui["arn"] = arn
    if key:
        ui["accessKeyId"] = key
    if utype == "AssumedRole":
        ui["sessionContext"] = {"sessionIssuer": {"type": "Role", "arn": issuer_arn or arn, "accountId": ACCOUNT},
                                "attributes": {"creationDate": when, "mfaAuthenticated": "false"}}
        if web_fed:
            ui["sessionContext"]["webIdFederationData"] = {"federatedProvider": web_fed, "attributes": {}}
    rec = {"eventVersion": "1.10", "userIdentity": ui, "eventTime": when, "eventSource": source, "eventName": event_name,
           "awsRegion": region, "sourceIPAddress": ip, "userAgent": ua, "requestParameters": req or {},
           "responseElements": resp, "requestID": f"req-{event_id or event_name}-{when}",
           "eventID": event_id or f"evt-{event_name}-{when}", "readOnly": False, "eventType": "AwsApiCall",
           "managementEvent": True, "recipientAccountId": ACCOUNT}
    if error:
        rec["errorCode"] = error
        rec["errorMessage"] = "synthetic denial"
    if console:
        rec["sessionCredentialFromConsole"] = "true"
    return rec


def ct_web_identity(when, role_arn, subject, issued_key, provider=OIDC_TFC, event_id=None, error=None,
                    ip="44.0.0.10"):
    host = provider.split("oidc-provider/")[1]
    rec = ct("AssumeRoleWithWebIdentity", "sts.amazonaws.com", when, utype="WebIdentityUser", ip=ip,
             ua="aws-sdk-go-v2/1.30", req={"roleArn": role_arn, "roleSessionName": "terraform-run",
                                           "durationSeconds": 3600},
             resp=None if error else {"credentials": {"accessKeyId": issued_key, "expiration": None},
                                      "subjectFromWebIdentityToken": subject, "provider": provider,
                                      "audience": "aws.workload.identity",
                                      "assumedRoleUser": {"arn": role_arn.replace(":role/", ":assumed-role/").replace("iam::", "sts::") + "/terraform-run"}},
             event_id=event_id, error=error)
    rec["userIdentity"] = {"type": "WebIdentityUser", "principalId": f"{host}:aws.workload.identity:{subject}",
                           "userName": subject, "identityProvider": provider}
    return rec


def tfc_run(run_id, workspace, project, created, plan=None, apply=None, message="", org="EXAMPLE-ORG", source="tfe-vcs",
            creator="user-EXAMPLE"):
    ts = {}
    if plan:
        ts.update({"planning-at": plan[0], "planned-at": plan[1]})
    if apply:
        ts.update({"applying-at": apply[0], "applied-at": apply[1]})
    return {"run": {"id": run_id, "type": "runs", "attributes": {"status": "applied" if apply else "planned",
                                                                 "created-at": created, "status-timestamps": ts,
                                                                 "message": message, "source": source},
                    "relationships": {"workspace": {"data": {"id": f"ws-{workspace}", "type": "workspaces"}},
                                      "created-by": {"data": {"id": creator, "type": "users"}}}},
            "workspace": {"id": f"ws-{workspace}", "name": workspace, "project": project, "organization": org}}


def gh_audit(action, when_ms, actor, **fields):
    rec = {"@timestamp": when_ms, "_document_id": f"doc-{action}-{when_ms}-{actor}", "action": action, "actor": actor,
           "org": "example-org", "created_at": when_ms}
    rec.update(fields)
    return rec


def az_rest(op, when, app_id=None, upn=None, status="Succeeded", ip="198.51.100.20", uti="uti-1", body=None,
            sub="00000000-0000-4000-8000-0000000000aa", record_id=None):
    claims = {"uti": uti}
    if app_id:
        claims["appid"] = app_id
        claims["http://schemas.microsoft.com/identity/claims/objectidentifier"] = "11111111-1111-4111-8111-111111111111"
    if upn:
        claims["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"] = upn
    props = {}
    if body is not None:
        props["requestbody"] = json.dumps(body)
    return {"eventTimestamp": when, "operationName": {"value": op}, "status": {"value": status}, "claims": claims,
            "caller": upn or "11111111-1111-4111-8111-111111111111", "httpRequest": {"clientIpAddress": ip},
            "resourceId": f"/subscriptions/{sub}/resourceGroups/rg/providers/Microsoft.Authorization/roleAssignments/x",
            "subscriptionId": sub, "eventDataId": record_id or f"ed-{op}-{when}-{status}", "correlationId": f"corr-{op}-{when}",
            "properties": props, "category": {"value": "Administrative"}}


def entra_sp_signin(when, app_id, ip="198.51.100.30", cred="federatedIdentityCredential", ok=True, uti="uti-sp-1",
                    key_id=None):
    return {"id": f"si-{when}-{app_id}", "createdDateTime": when, "appId": app_id, "servicePrincipalId": "sp-obj-1",
            "servicePrincipalName": "tfc-azure-sp", "ipAddress": ip, "status": {"errorCode": 0 if ok else 7000215},
            "signInEventTypes": ["servicePrincipal"], "clientCredentialType": cred, "uniqueTokenIdentifier": uti,
            "servicePrincipalCredentialKeyId": key_id, "resourceDisplayName": "Azure Resource Manager"}


def gcp_entry(method, when, principal, service="iam.googleapis.com", log="activity", subject=None, ip="198.51.100.40",
              resource="projects/example-project", code=0, deltas=None, request=None, delegation=None, insert=None):
    auth = {"principalEmail": principal} if principal else {}
    if subject:
        auth["principalSubject"] = subject
    if delegation:
        auth["serviceAccountDelegationInfo"] = delegation
    payload = {"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "serviceName": service, "methodName": method,
               "resourceName": resource, "authenticationInfo": auth,
               "requestMetadata": {"callerIp": ip, "callerSuppliedUserAgent": "Terraform/1.14.0 google-provider/7.0"}}
    if code:
        payload["status"] = {"code": code, "message": "denied"}
    if deltas:
        payload["serviceData"] = {"policyDelta": {"bindingDeltas": deltas}}
    if request:
        payload["request"] = request
    return {"insertId": insert or f"ins-{method}-{when}", "logName": f"projects/example-project/logs/cloudaudit.googleapis.com%2F{log}",
            "timestamp": when, "resource": {"type": "project", "labels": {"project_id": "example-project"}},
            "protoPayload": payload}


def ali_event(name, when, user="terraform-ci", ip="198.51.100.50", region="eu-central-1", service="Ram", req=None,
              error=None, key="LTAIEXAMPLEKEY000001"):
    rec = {"eventId": f"ali-{name}-{when}-{region}", "eventName": name, "eventTime": when, "eventType": "ApiCall",
           "acsRegion": region, "serviceName": service, "eventSource": f"{service.lower()}.aliyuncs.com",
           "sourceIpAddress": ip, "userAgent": "Terraform/1.14.0 terraform-provider-alicloud/1.250.0",
           "requestParameters": req or {}, "requestId": f"req-{name}-{when}",
           "userIdentity": {"type": "ram-user", "principalId": "200000000000000001", "accountId": "5000000000000001",
                            "accessKeyId": key, "userName": user}}
    if error:
        rec["errorCode"] = error
    return rec
