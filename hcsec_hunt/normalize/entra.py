"""Microsoft Entra ID audit and sign-in records -> UnifiedEvent.

Audit:   Graph /auditLogs/directoryAudits or the Log Analytics AuditLogs table.
Sign-in: Graph /auditLogs/signIns (beta for service principals) or the Log Analytics tables
         AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, SigninLogs,
         AADNonInteractiveUserSignInLogs. Location fields of human sign-ins are not carried forward.
"""
from __future__ import annotations

from typing import Any, Iterator

from ..schema import UnifiedEvent
from ..timeutil import parse_ts
from .common import dig, first, maybe_json, raw_ref
from .context import NormalizeContext

AUDIT = "entra_audit"
SIGNIN = "entra_signin"

_CRED = {
    "clientsecret": "client_secret",
    "clientassertion": "client_assertion",
    "federatedidentitycredential": "oidc_federation",
    "managedidentity": "managed_identity",
    "certificate": "certificate",
}


def detect_audit(rec: dict[str, Any]) -> bool:
    return ("activityDisplayName" in rec and ("initiatedBy" in rec or "InitiatedBy" in rec)) or (
        "ActivityDisplayName" in rec and "InitiatedBy" in rec)


def detect_signin(rec: dict[str, Any]) -> bool:
    if "createdDateTime" in rec and ("appId" in rec or "servicePrincipalId" in rec):
        return True
    return rec.get("Type") in ("AADServicePrincipalSignInLogs", "AADManagedIdentitySignInLogs", "SigninLogs",
                               "AADNonInteractiveUserSignInLogs") or (
        "ServicePrincipalId" in rec and "TimeGenerated" in rec and "IPAddress" in rec)


def normalize_audit(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    initiated = maybe_json(first(rec.get("initiatedBy"), rec.get("InitiatedBy"))) or {}
    targets = maybe_json(first(rec.get("targetResources"), rec.get("TargetResources"))) or []
    user = initiated.get("user") or {}
    app = initiated.get("app") or {}
    if user.get("userPrincipalName") or user.get("id"):
        principal, ptype = first(user.get("userPrincipalName"), user.get("id")), "human"
        ip = user.get("ipAddress")
    elif app:
        principal, ptype = f"app:{first(app.get('appId'), app.get('servicePrincipalId'))}", "service_principal"
        ip = None
    else:
        principal, ptype, ip = None, "unknown", None
    target_ids: list[str] = []
    modified: list[str] = []
    for target in targets if isinstance(targets, list) else []:
        for key in ("id", "userPrincipalName"):
            if target.get(key):
                target_ids.append(target[key])
        for prop in target.get("modifiedProperties") or []:
            modified.append(f"{prop.get('displayName')}={prop.get('newValue')}")
    result = (first(rec.get("result"), rec.get("Result")) or "").lower()
    activity = first(rec.get("activityDisplayName"), rec.get("ActivityDisplayName"), rec.get("OperationName")) or ""
    yield UnifiedEvent(
        event_time=parse_ts(first(rec.get("activityDateTime"), rec.get("TimeGenerated"))),
        provider="entra",
        source_system=AUDIT,
        record_id=str(first(rec.get("id"), rec.get("Id"), ref.sha256)),
        operation=activity.strip(),
        service=f"entra:{first(rec.get('category'), rec.get('Category')) or 'audit'}",
        scope=first(rec.get("tenantId"), rec.get("TenantId")),
        principal_id=principal,
        principal_display=first(app.get("displayName"), principal),
        principal_type=ptype,
        source_ip=ip,
        target_resource=target_ids[0] if target_ids else None,
        result="success" if result == "success" else ("failure" if result else "unknown"),
        correlation_id=first(rec.get("correlationId"), rec.get("CorrelationId")),
        attributes={
            "app_id": app.get("appId"),
            "object_id": app.get("servicePrincipalId") or user.get("id"),
            "target_ids": target_ids,
            "modified_properties_text": "; ".join(modified)[:4000],
            "logged_by": first(rec.get("loggedByService"), rec.get("LoggedByService")),
        },
        raw_ref=ref,
    )


def normalize_signin(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    table = rec.get("Type")
    event_types = rec.get("signInEventTypes") or []
    if table == "AADServicePrincipalSignInLogs" or "servicePrincipal" in event_types:
        kind = "service_principal"
    elif table == "AADManagedIdentitySignInLogs" or "managedIdentity" in event_types:
        kind = "managed_identity"
    elif first(rec.get("ServicePrincipalId"), rec.get("servicePrincipalId")) and not first(
            rec.get("userPrincipalName"), rec.get("UserPrincipalName")):
        kind = "service_principal"
    else:
        kind = "human"
    app_id = first(rec.get("appId"), rec.get("AppId"))
    sp_id = first(rec.get("servicePrincipalId"), rec.get("ServicePrincipalId"))
    upn = first(rec.get("userPrincipalName"), rec.get("UserPrincipalName"))
    if kind == "human":
        principal = upn or first(rec.get("userId"), rec.get("UserId"))
        interactive = rec.get("isInteractive")
        if interactive is None:
            interactive = rec.get("IsInteractive")
        if interactive is None:
            interactive = table == "SigninLogs" or "interactiveUser" in event_types
    else:
        principal = f"app:{app_id}" if app_id else sp_id
        interactive = False
    cred = (first(rec.get("clientCredentialType"), rec.get("ClientCredentialType")) or "").replace(" ", "").lower()
    error_code = first(dig(rec, "status", "errorCode"), rec.get("ResultType"))
    success = str(error_code) in ("0", "None", "") if error_code is not None else True
    attrs = {
        "app_id": app_id,
        "object_id": sp_id,
        "credential_key_id": first(rec.get("servicePrincipalCredentialKeyId"), rec.get("ServicePrincipalCredentialKeyId")),
        "credential_thumbprint": first(rec.get("servicePrincipalCredentialThumbprint"),
                                       rec.get("ServicePrincipalCredentialThumbprint")),
        "federated_credential_id": first(rec.get("federatedCredentialId"), rec.get("FederatedCredentialId")),
        "resource": first(rec.get("resourceDisplayName"), rec.get("ResourceDisplayName")),
        "interactive": bool(interactive),
        "signin_kind": kind,
    }
    yield UnifiedEvent(
        event_time=parse_ts(first(rec.get("createdDateTime"), rec.get("TimeGenerated"))),
        provider="entra",
        source_system=SIGNIN,
        record_id=str(first(rec.get("id"), rec.get("Id"), ref.sha256)),
        operation="SignIn",
        service="entra:signin",
        scope=first(rec.get("resourceTenantId"), rec.get("ResourceTenantId"), rec.get("TenantId")),
        principal_id=principal,
        principal_display=first(rec.get("servicePrincipalName"), rec.get("ServicePrincipalName"), principal),
        principal_type=kind,
        auth_mechanism=_CRED.get(cred) or ("managed_identity" if kind == "managed_identity" else None),
        session_id=first(rec.get("uniqueTokenIdentifier"), rec.get("UniqueTokenIdentifier")),
        source_ip=first(rec.get("ipAddress"), rec.get("IPAddress")),
        user_agent=first(rec.get("userAgent"), rec.get("UserAgent")),
        target_resource=attrs["resource"],
        result="success" if success else "failure",
        error_code=None if success else str(error_code),
        correlation_id=first(rec.get("correlationId"), rec.get("CorrelationId")),
        attributes={k: v for k, v in attrs.items() if v is not None},
        raw_ref=ref,
    )
