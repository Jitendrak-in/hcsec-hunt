"""Azure Activity Log and Key Vault AuditEvent records -> UnifiedEvent.

Accepted shapes:
  REST   GET .../providers/Microsoft.Insights/eventtypes/management/values (eventTimestamp, operationName.value)
  Export diagnostic-setting archive to storage or Event Hubs (time, operationName, identity.claims)
  Logs   Log Analytics AzureActivity table export (TimeGenerated, OperationNameValue, Claims)
  KV     Key Vault diagnostic logs, category AuditEvent (SecretGet and similar)

Activity Log writes a Started and a Succeeded or Failed record per operation. Started records are
dropped so one operation yields one event.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

from ..schema import UnifiedEvent
from ..timeutil import parse_ts
from .common import dig, dig_ci, first, lower_keys, maybe_json, raw_ref
from .context import NormalizeContext

SOURCE = "azure_activity"
KV_SOURCE = "azure_keyvault"
OID = "http://schemas.microsoft.com/identity/claims/objectidentifier"
UPN_KEYS = ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", "upn", "unique_name")
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_SKIP_STATUS = {"started"}


def detect(rec: dict[str, Any]) -> bool:
    if "eventTimestamp" in rec and "operationName" in rec:
        return True
    if "OperationNameValue" in rec and ("Caller" in rec or "CallerIpAddress" in rec):
        return True
    if "time" in rec and "operationName" in rec and "resourceId" in rec and rec.get("category") in (
            "Administrative", "Policy", "Security", "AuditEvent"):
        return True
    return False


def normalize(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    if rec.get("category") == "AuditEvent":
        yield from _keyvault(rec, ref)
        return
    if "eventTimestamp" in rec:  # REST
        op = dig(rec, "operationName", "value") or rec.get("operationName")
        status = (dig(rec, "status", "value") or "").lower()
        claims = rec.get("claims") or {}
        when = rec["eventTimestamp"]
        caller = rec.get("caller")
        ip = dig(rec, "httpRequest", "clientIpAddress") or claims.get("ipaddr")
        resource_id = rec.get("resourceId")
        scope = rec.get("subscriptionId")
        record_id = rec.get("eventDataId") or rec.get("id")
        corr = rec.get("correlationId")
        props = rec.get("properties") or {}
    elif "OperationNameValue" in rec:  # Log Analytics
        op = rec.get("OperationNameValue")
        status = (rec.get("ActivityStatusValue") or "").lower()
        claims = maybe_json(rec.get("Claims_d") or rec.get("Claims")) or {}
        when = rec.get("TimeGenerated")
        caller = rec.get("Caller")
        ip = rec.get("CallerIpAddress")
        resource_id = rec.get("_ResourceId") or rec.get("ResourceId")
        scope = rec.get("SubscriptionId")
        record_id = rec.get("EventDataId") or ref.sha256
        corr = rec.get("CorrelationId")
        props = maybe_json(rec.get("Properties_d") or rec.get("Properties")) or {}
    else:  # diagnostic-setting archive
        op = rec.get("operationName")
        status = (rec.get("resultType") or "").lower()
        claims = dig(rec, "identity", "claims") or {}
        when = rec.get("time")
        caller = rec.get("caller") or claims.get(OID)
        ip = rec.get("callerIpAddress")
        resource_id = rec.get("resourceId")
        scope = _subscription(resource_id)
        record_id = first(rec.get("eventDataId"), dig(rec, "properties", "eventDataId")) or ref.sha256
        corr = rec.get("correlationId")
        props = rec.get("properties") or {}
    if status in _SKIP_STATUS:
        return
    if not isinstance(claims, dict):
        claims = {}
    if not isinstance(props, dict):
        props = {}
    app_id = claims.get("appid") or claims.get("azp")
    object_id = claims.get(OID) or claims.get("oid")
    upn = next((claims[k] for k in UPN_KEYS if claims.get(k)), None)
    is_mi = bool(claims.get("xms_mirid"))
    if upn:
        ptype, principal = "human", upn
    elif is_mi:
        ptype, principal = "managed_identity", f"mi:{claims.get('xms_mirid')}"
    elif app_id:
        ptype, principal = "service_principal", f"app:{app_id}"
    else:
        ptype, principal = "unknown", caller
    request_body = maybe_json(props.get("requestbody") or props.get("requestBody")) or {}
    if not isinstance(request_body, dict):
        request_body = {}
    attrs: dict[str, Any] = {
        "app_id": app_id,
        "object_id": object_id,
        "appidacr": claims.get("appidacr") or claims.get("azpacr"),
        "token_ip": claims.get("ipaddr"),
        "caller": caller,
        "status": status,
    }
    op_low = (op or "").lower()
    if op_low == "microsoft.authorization/roleassignments/write":
        role_def = dig_ci(request_body, "properties", "roleDefinitionId") or ""
        guid = _GUID.findall(role_def)
        attrs["role_definition_guid"] = guid[-1].lower() if guid else None
        attrs["assignee_principal_id"] = dig_ci(request_body, "properties", "principalId")
        attrs["assignee_principal_type"] = dig_ci(request_body, "properties", "principalType")
    if op_low.startswith("microsoft.network/networksecuritygroups"):
        attrs["opens_world"] = _nsg_opens_world(request_body)
    if op_low.startswith("microsoft.managedidentity/userassignedidentities/federatedidentitycredentials"):
        attrs["fic_issuer"] = dig_ci(request_body, "properties", "issuer")
        attrs["fic_subject"] = dig_ci(request_body, "properties", "subject")
    result = "failure" if status in ("failed", "failure") else ("success" if status else "unknown")
    yield UnifiedEvent(
        event_time=parse_ts(when),
        provider="azure",
        source_system=SOURCE,
        record_id=str(record_id),
        operation=op or "",
        service=(op or "").split("/")[0] or None,
        scope=scope,
        region=None,
        principal_id=principal,
        principal_display=caller or principal,
        principal_type=ptype,
        auth_mechanism="managed_identity" if is_mi else None,
        session_id=claims.get("uti"),
        source_ip=ip,
        target_resource=resource_id,
        result=result,
        error_code=None if result != "failure" else (dig(props, "statusCode") or status),
        read_only=None,
        correlation_id=corr,
        attributes={k: v for k, v in attrs.items() if v is not None},
        raw_ref=ref,
    )


def _keyvault(rec: dict[str, Any], ref) -> Iterator[UnifiedEvent]:
    claim = dig(rec, "identity", "claim") or {}
    app_id = claim.get("appid")
    upn = claim.get("upn") or claim.get(UPN_KEYS[0])
    principal = upn or (f"app:{app_id}" if app_id else claim.get(OID))
    result_type = (rec.get("resultType") or rec.get("resultSignature") or "").lower()
    yield UnifiedEvent(
        event_time=parse_ts(rec["time"]),
        provider="azure",
        source_system=KV_SOURCE,
        record_id=str(first(dig(rec, "properties", "requestId"), rec.get("correlationId"), ref.sha256)),
        operation=rec.get("operationName") or "",
        service="Microsoft.KeyVault",
        scope=_subscription(rec.get("resourceId")),
        principal_id=principal,
        principal_display=principal,
        principal_type="human" if upn else ("service_principal" if app_id else "unknown"),
        source_ip=rec.get("callerIpAddress"),
        target_resource=dig(rec, "properties", "id") or rec.get("resourceId"),
        result="success" if result_type in ("success", "ok", "200") else ("failure" if result_type else "unknown"),
        correlation_id=rec.get("correlationId"),
        attributes={k: v for k, v in {"app_id": app_id, "object_id": claim.get(OID)}.items() if v},
        raw_ref=ref,
    )


def _subscription(resource_id: str | None) -> str | None:
    if resource_id and "/subscriptions/" in resource_id.lower():
        parts = resource_id.split("/")
        lower = [p.lower() for p in parts]
        return parts[lower.index("subscriptions") + 1]
    return None


def _nsg_opens_world(body: dict[str, Any]) -> bool:
    body = lower_keys(body)
    rules = []
    if "properties" in body and isinstance(body["properties"], dict):
        props = body["properties"]
        if "securityrules" in props:
            rules = [r.get("properties", {}) for r in props.get("securityrules") or []]
        else:
            rules = [props]
    for rule in rules:
        prefixes = [rule.get("sourceaddressprefix")] + list(rule.get("sourceaddressprefixes") or [])
        world = any(str(p).strip().lower() in ("*", "internet", "any", "0.0.0.0/0", "::/0") for p in prefixes if p)
        if world and str(rule.get("access", "")).lower() == "allow" and str(rule.get("direction", "")).lower() == "inbound":
            return True
    return False
