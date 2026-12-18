"""Google Cloud Audit Logs (LogEntry JSON from gcloud, entries.list or BigQuery sink rows) -> UnifiedEvent."""
from __future__ import annotations

import re
from typing import Any, Iterator

from ..schema import UnifiedEvent
from ..timeutil import parse_ts
from .common import contains_world_cidr, dig, first, maybe_json, raw_ref
from .context import NormalizeContext

SOURCE = "gcp_audit"
_WIF = re.compile(
    r"^principal://iam\.googleapis\.com/projects/(?P<project>[^/]+)/locations/global/"
    r"workloadIdentityPools/(?P<pool>[^/]+)/subject/(?P<subject>.+)$"
)
_SA_RESOURCE = re.compile(r"serviceAccounts/(?P<sa>[^/]+)$")
_LOG_TYPE = re.compile(r"cloudaudit\.googleapis\.com%2F(?P<kind>activity|data_access|system_event|policy)")
_STATUS = {7: "PERMISSION_DENIED", 16: "UNAUTHENTICATED", 5: "NOT_FOUND", 3: "INVALID_ARGUMENT"}


def detect(rec: dict[str, Any]) -> bool:
    payload = rec.get("protoPayload") or rec.get("protopayload_auditlog")
    return isinstance(payload, dict) and ("methodName" in payload or "serviceName" in payload)


def normalize(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    p = rec.get("protoPayload") or rec.get("protopayload_auditlog") or {}
    auth = p.get("authenticationInfo") or {}
    meta = p.get("requestMetadata") or {}
    status = p.get("status") or {}
    request = maybe_json(p.get("request") or p.get("requestJson")) or {}
    service_data = maybe_json(p.get("serviceData") or p.get("servicedata_v1_iam")) or {}
    metadata = maybe_json(p.get("metadata") or p.get("metadataJson")) or {}
    method = p.get("methodName") or ""
    service = p.get("serviceName")
    principal_email = auth.get("principalEmail")
    principal_subject = auth.get("principalSubject")
    principal = first(principal_email, principal_subject)
    if principal_email and principal_email.endswith(".gserviceaccount.com"):
        ptype = "service_account"
    elif principal_subject and principal_subject.startswith(("principal://", "principalSet://")):
        ptype = "federated_workload"
    elif principal_email and "@" in principal_email:
        ptype = "human"
    else:
        ptype = "unknown"

    delegation = auth.get("serviceAccountDelegationInfo") or []
    chain: list[str] = []
    fed_subject = fed_issuer = None
    for item in delegation:
        who = first(dig(item, "firstPartyPrincipal", "principalEmail"), item.get("principalSubject"),
                    dig(item, "thirdPartyPrincipal", "thirdPartyClaims", "sub"))
        if who:
            chain.append(str(who))
        subj = item.get("principalSubject")
        if subj and _WIF.match(subj):
            m = _WIF.match(subj)
            fed_subject, fed_issuer = m.group("subject"), f"wif:{m.group('project')}/{m.group('pool')}"
    if principal_subject and _WIF.match(principal_subject):
        m = _WIF.match(principal_subject)
        fed_subject, fed_issuer = m.group("subject"), f"wif:{m.group('project')}/{m.group('pool')}"
    # Token-exchange entries carry the raw `sub` claim in principalSubject and the principal:// form in
    # metadata.mapped_principal (Google's workload identity federation log examples).
    mapped = dig(metadata, "mapped_principal") or dig(metadata, "mappedPrincipal")
    if not fed_subject and isinstance(mapped, str) and _WIF.match(mapped):
        m = _WIF.match(mapped)
        fed_subject, fed_issuer = m.group("subject"), f"wif:{m.group('project')}/{m.group('pool')}"
    if not fed_subject and principal_subject and method.endswith("ExchangeToken") \
            and not principal_subject.startswith(("principal://", "principalSet://")):
        fed_subject, fed_issuer = principal_subject, "wif:unmapped"
    if fed_subject and ptype in ("unknown", "human") and not principal_email:
        ptype = "federated_workload"

    if auth.get("serviceAccountKeyName"):
        mechanism = "sa_key"
    elif fed_subject:
        mechanism = "oidc_federation"
    elif delegation:
        mechanism = "impersonation"
    else:
        mechanism = None

    code = status.get("code")
    try:
        code_int = int(code) if code not in (None, "") else 0
    except (TypeError, ValueError):
        code_int = -1
    log_kind = None
    match = _LOG_TYPE.search(rec.get("logName") or "")
    if match:
        log_kind = match.group("kind")
    resource_name = p.get("resourceName") or ""
    project = first(dig(rec, "resource", "labels", "project_id"), _project_from_logname(rec.get("logName")))

    deltas = first(dig(service_data, "policyDelta", "bindingDeltas"), dig(metadata, "policyDelta", "bindingDeltas")) or []
    added_roles = sorted({d.get("role") for d in deltas if (d.get("action") or "").upper() == "ADD" and d.get("role")})
    audit_deltas = first(dig(service_data, "policyDelta", "auditConfigDeltas"),
                         dig(metadata, "policyDelta", "auditConfigDeltas")) or []
    audit_removed = any((d.get("action") or "").upper() == "REMOVE" for d in audit_deltas)
    weakens_logging = audit_removed or bool(re.search(
        r"ConfigServiceV2\.(DeleteSink|UpdateSink|CreateExclusion|UpdateExclusion|DeleteBucket|UpdateBucket)$", method))

    attrs: dict[str, Any] = {
        "log_type": log_kind,
        "added_roles": added_roles,
        "added_members": sorted({d.get("member") for d in deltas if (d.get("action") or "").upper() == "ADD"}),
        "audit_config_removed": audit_removed,
        "weakens_logging": weakens_logging,
        "sa_key_name": auth.get("serviceAccountKeyName"),
        "delegation_chain": chain,
        "resource_type": dig(rec, "resource", "type"),
    }
    sa_match = _SA_RESOURCE.search(resource_name)
    if service == "iamcredentials.googleapis.com" and sa_match:
        attrs["target_service_account"] = sa_match.group("sa")
    if re.search(r"compute\.firewalls\.(insert|patch|update)$", method):
        attrs["opens_world"] = contains_world_cidr(dig(request, "sourceRanges") or request)
    if method.startswith("storage.objects.") and "/buckets/" in resource_name:
        bucket, _, obj = resource_name.split("/buckets/", 1)[1].partition("/objects/")
        attrs["bucket"], attrs["object_key"] = bucket, obj
        attrs["is_state_object"] = ctx.is_state_object("gcs", bucket, obj)

    yield UnifiedEvent(
        event_time=parse_ts(first(rec.get("timestamp"), rec.get("receiveTimestamp"))),
        provider="gcp",
        source_system=SOURCE,
        record_id=str(first(rec.get("insertId"), ref.sha256)),
        operation=method,
        service=service,
        scope=project,
        region=first(_first_location(p), dig(rec, "resource", "labels", "location"),
                     dig(rec, "resource", "labels", "region"), dig(rec, "resource", "labels", "zone")),
        principal_id=principal,
        principal_display=principal,
        principal_type=ptype,
        auth_mechanism=mechanism,
        session_id=first(auth.get("serviceAccountKeyName"), principal_subject if fed_subject else None),
        federated_issuer=fed_issuer,
        federated_subject=fed_subject,
        source_ip=meta.get("callerIp"),
        user_agent=meta.get("callerSuppliedUserAgent"),
        target_resource=resource_name or None,
        result="success" if code_int == 0 else "failure",
        error_code=None if code_int == 0 else _STATUS.get(code_int, str(code)),
        read_only=True if log_kind == "data_access" and method.endswith((".get", ".list")) else None,
        correlation_id=dig(rec, "operation", "id"),
        attributes={k: v for k, v in attrs.items() if v not in (None, [], False) or k in ("weakens_logging",)},
        raw_ref=ref,
    )


def _first_location(payload: dict[str, Any]) -> str | None:
    locations = dig(payload, "resourceLocation", "currentLocations")
    if isinstance(locations, list) and locations:
        return str(locations[0])
    return None


def _project_from_logname(log_name: str | None) -> str | None:
    if log_name and log_name.startswith("projects/"):
        return log_name.split("/")[1]
    return None
