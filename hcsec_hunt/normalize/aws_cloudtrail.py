"""AWS CloudTrail records (trail files, LookupEvents output, JSON Lines) -> UnifiedEvent."""
from __future__ import annotations

import json
from typing import Any, Iterator

from ..schema import UnifiedEvent
from ..timeutil import parse_ts
from .common import as_bool, contains_world_cidr, dig, first, maybe_json, raw_ref
from .context import NormalizeContext

SOURCE = "cloudtrail"

_PTYPE = {
    "Root": "root",
    "IAMUser": "iam_user",
    "AssumedRole": "assumed_role",
    "FederatedUser": "federated_user",
    "WebIdentityUser": "federated_workload",
    "SAMLUser": "federated_user",
    "AWSService": "system",
    "AWSAccount": "account",
    "IdentityCenterUser": "human",
}


def detect(rec: dict[str, Any]) -> bool:
    if "CloudTrailEvent" in rec:
        return True
    source = str(rec.get("eventSource") or "")
    return "eventName" in rec and "userIdentity" in rec and (source.endswith("amazonaws.com") or "awsRegion" in rec)


def normalize(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    if "CloudTrailEvent" in rec:  # LookupEvents wraps the record as a JSON string
        rec = json.loads(rec["CloudTrailEvent"]) if isinstance(rec["CloudTrailEvent"], str) else rec["CloudTrailEvent"]
    ui = rec.get("userIdentity") or {}
    utype = ui.get("type") or "Unknown"
    session = ui.get("sessionContext") or {}
    issuer = session.get("sessionIssuer") or {}
    web_fed = session.get("webIdFederationData") or {}
    req = maybe_json(rec.get("requestParameters")) or {}
    resp = maybe_json(rec.get("responseElements")) or {}
    if not isinstance(req, dict):
        req = {}
    if not isinstance(resp, dict):
        resp = {}
    event_name = rec.get("eventName") or ""
    event_source = rec.get("eventSource") or ""
    access_key = ui.get("accessKeyId")

    principal_id = first(issuer.get("arn"), ui.get("arn"), ui.get("principalId"), ui.get("invokedBy"))
    federated_issuer = None
    federated_subject = None
    if utype == "WebIdentityUser":
        federated_issuer = _issuer_host(ui.get("identityProvider"))
        federated_subject = first(resp.get("subjectFromWebIdentityToken"), ui.get("userName"))
        principal_id = f"web-identity:{federated_issuer}:{federated_subject}"
    elif web_fed:
        federated_issuer = _issuer_host(web_fed.get("federatedProvider"))

    console = (as_bool(rec.get("sessionCredentialFromConsole")) is True) or event_name == "ConsoleLogin"
    if console:
        auth = "console"
    elif utype == "WebIdentityUser" or web_fed:
        auth = "oidc_federation"
    elif utype == "IAMUser" and (access_key or "").startswith("AKIA"):
        auth = "static_key"
    elif utype == "AssumedRole":
        auth = "assumed_role"
    elif utype == "Root":
        auth = "root"
    else:
        auth = None

    attrs: dict[str, Any] = {
        "user_identity_type": utype,
        "event_type": rec.get("eventType"),
        "management_event": as_bool(rec.get("managementEvent")),
        "session_issuer_arn": issuer.get("arn"),
        "policy_arn": req.get("policyArn"),
        "role_session_name": req.get("roleSessionName"),
        "user_name_param": req.get("userName"),
        "bucket": req.get("bucketName"),
        "object_key": req.get("key"),
        "with_decryption": req.get("withDecryption"),
        "vpc_endpoint_id": rec.get("vpcEndpointId"),
        "invoked_by": ui.get("invokedBy"),
    }
    if event_name in ("AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML"):
        attrs["target_role_arn"] = req.get("roleArn")
        attrs["issued_session_key"] = dig(resp, "credentials", "accessKeyId")
        attrs["session_expiration"] = dig(resp, "credentials", "expiration")
        attrs["assumed_role_arn"] = dig(resp, "assumedRoleUser", "arn")
        attrs["audience"] = resp.get("audience")
        if event_name == "AssumeRole":
            attrs["caller_arn"] = ui.get("arn")
    if event_name in ("AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"):
        attrs["opens_world"] = contains_world_cidr(req)
    if event_source == "guardduty.amazonaws.com" and event_name == "UpdateDetector":
        attrs["detector_disabled"] = req.get("enable") is False
    if event_source == "s3.amazonaws.com" and attrs["bucket"]:
        attrs["is_state_object"] = ctx.is_state_object("aws_s3", attrs["bucket"], attrs.get("object_key") or "")

    error_code = rec.get("errorCode")
    resources = rec.get("resources") or []
    target = first(
        resources[0].get("ARN") if resources and isinstance(resources[0], dict) else None,
        req.get("roleArn"), req.get("bucketName"), req.get("userName"), req.get("roleName"), req.get("secretId"),
    )
    yield UnifiedEvent(
        event_time=parse_ts(rec["eventTime"]),
        provider="aws",
        source_system=SOURCE,
        record_id=rec.get("eventID") or ref.sha256,
        operation=event_name,
        service=event_source,
        scope=first(rec.get("recipientAccountId"), ui.get("accountId")),
        region=rec.get("awsRegion"),
        principal_id=principal_id,
        principal_display=first(ui.get("arn"), ui.get("userName"), principal_id),
        principal_type=_PTYPE.get(utype, "unknown"),
        auth_mechanism=auth,
        session_id=access_key,
        federated_issuer=federated_issuer,
        federated_subject=federated_subject,
        source_ip=rec.get("sourceIPAddress"),
        user_agent=rec.get("userAgent"),
        target_resource=target,
        result="failure" if error_code else "success",
        error_code=error_code,
        read_only=as_bool(rec.get("readOnly")),
        correlation_id=rec.get("requestID"),
        attributes={k: v for k, v in attrs.items() if v is not None},
        raw_ref=ref,
    )


def _issuer_host(value: str | None) -> str | None:
    """'arn:aws:iam::111111111111:oidc-provider/app.terraform.io' -> 'app.terraform.io'."""
    if not value:
        return None
    if "oidc-provider/" in value:
        return value.split("oidc-provider/", 1)[1]
    return value.replace("https://", "")
