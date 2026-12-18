"""Alibaba Cloud ActionTrail events (LookupEvents output or Simple Log Service export) -> UnifiedEvent."""
from __future__ import annotations

import json
from typing import Any, Iterator

from ..privacy import is_mainland_china_region
from ..schema import UnifiedEvent
from ..timeutil import parse_ts
from .common import contains_world_cidr, first, maybe_json, raw_ref
from .context import NormalizeContext

SOURCE = "actiontrail"
_PTYPE = {"root-account": "root", "ram-user": "ram_user", "assumed-role": "assumed_role", "system": "system",
          "alibaba-cloud-account": "account", "saml-user": "federated_user"}


def detect(rec: dict[str, Any]) -> bool:
    if isinstance(rec.get("event"), (str, dict)):
        inner = maybe_json(rec["event"])
        return isinstance(inner, dict) and "eventName" in inner and "acsRegion" in inner
    return "eventName" in rec and ("acsRegion" in rec or "serviceName" in rec) and "userIdentity" in rec


def normalize(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    if "event" in rec and "eventName" not in rec:
        rec = maybe_json(rec["event"])
        if not isinstance(rec, dict):
            return
    ui = rec.get("userIdentity") or {}
    utype = (ui.get("type") or "").lower()
    access_key = ui.get("accessKeyId")
    req = maybe_json(rec.get("requestParameters")) or {}
    if not isinstance(req, dict):
        req = {}
    event_name = rec.get("eventName") or ""
    service = (rec.get("serviceName") or (rec.get("eventSource") or "").split(".")[0]).lower()
    region = rec.get("acsRegion")
    if (rec.get("eventType") or "").lower() == "consolesignin":
        auth = "console"
    elif (access_key or "").startswith("STS."):
        auth = "sts_token"
    elif access_key:
        auth = "static_key"
    else:
        auth = None
    principal = first(ui.get("userName"), ui.get("principalId"), ui.get("accountId"))
    attrs: dict[str, Any] = {
        "user_identity_type": utype,
        "account_id": ui.get("accountId"),
        "mainland_china": is_mainland_china_region(region),
        "event_type": rec.get("eventType"),
        "policy_name": req.get("PolicyName"),
        "role_session_name": req.get("RoleSessionName"),
    }
    if event_name in ("AssumeRole", "AssumeRoleWithOIDC", "AssumeRoleWithSAML"):
        attrs["target_role_arn"] = req.get("RoleArn")
    if event_name in ("AuthorizeSecurityGroup", "ModifySecurityGroupRule"):
        attrs["opens_world"] = contains_world_cidr({k: v for k, v in req.items() if "Cidr" in k})
    error_code = rec.get("errorCode")
    yield UnifiedEvent(
        event_time=parse_ts(rec["eventTime"]),
        provider="alibaba",
        source_system=SOURCE,
        record_id=str(first(rec.get("eventId"), ref.sha256)),
        operation=event_name,
        service=service,
        scope=ui.get("accountId"),
        region=region,
        principal_id=principal,
        principal_display=first(ui.get("userName"), principal),
        principal_type=_PTYPE.get(utype, "unknown"),
        auth_mechanism=auth,
        session_id=access_key,
        source_ip=rec.get("sourceIpAddress"),
        user_agent=rec.get("userAgent"),
        target_resource=first(_resource(rec), req.get("RoleArn"), req.get("UserName"), req.get("RoleName")),
        result="failure" if error_code else "success",
        error_code=error_code,
        correlation_id=rec.get("requestId"),
        attributes={k: v for k, v in attrs.items() if v is not None},
        raw_ref=ref,
    )


def _resource(rec: dict[str, Any]) -> str | None:
    refs = rec.get("referencedResources")
    if isinstance(refs, dict):
        for values in refs.values():
            if values:
                return json.dumps(values)[:300]
    return first(rec.get("resourceName"))
