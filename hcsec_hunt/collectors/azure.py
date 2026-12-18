"""Azure and Entra collector: Activity Log (ARM REST), directory audits and workload sign-ins (Graph).

Tokens: AZURE_ARM_TOKEN and GRAPH_TOKEN (for example from `az account get-access-token`), or
azure-identity's DefaultAzureCredential when installed. Required roles: Reader (or Monitoring Reader)
on each subscription; AuditLog.Read.All and Directory.Read.All for Graph.
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Callable

from ..evidence import EvidenceStore
from ..timeutil import iso
from .base import Allow, ReadOnlyClient

ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com"


def token_provider(env_name: str, scope: str) -> Callable[[], str]:
    cache: dict[str, str] = {}

    def _token() -> str:
        if os.environ.get(env_name):
            return os.environ[env_name]
        if "token" not in cache:
            try:
                from azure.identity import DefaultAzureCredential  # optional dependency
            except ImportError as exc:
                raise RuntimeError(f"set {env_name} or install azure-identity") from exc
            cache["token"] = DefaultAzureCredential().get_token(scope).token
        return cache["token"]
    return _token


def make_clients(store: EvidenceStore, session=None, sleep=None) -> tuple[ReadOnlyClient, ReadOnlyClient]:
    kwargs = {"sleep": sleep} if sleep else {}
    arm = ReadOnlyClient("azure_arm", [Allow("GET", r"https://management\.azure\.com/subscriptions/[^/]+/providers/"
                                              r"Microsoft\.Insights/eventtypes/management/values")], store,
                         token=token_provider("AZURE_ARM_TOKEN", "https://management.azure.com/.default"),
                         session=session, **kwargs)
    graph = ReadOnlyClient("graph", [
        Allow("GET", r"https://graph\.microsoft\.com/v1\.0/auditLogs/directoryAudits"),
        Allow("GET", r"https://graph\.microsoft\.com/beta/auditLogs/signIns"),
        Allow("GET", r"https://graph\.microsoft\.com/v1\.0/applications"),
        Allow("GET", r"https://graph\.microsoft\.com/v1\.0/applications/[^/]+/federatedIdentityCredentials"),
    ], store, token=token_provider("GRAPH_TOKEN", "https://graph.microsoft.com/.default"), session=session, **kwargs)
    return arm, graph


def _follow(client: ReadOnlyClient, store: EvidenceStore, url: str, params: dict | None, source: str, prefix: str,
            next_key: str, normalize_as: str | None) -> tuple[int, bool]:
    page, total = 0, 0
    while url:
        resp = client.get(url, params=params if page == 0 else None)
        if resp.status_code != 200:
            return total, False
        body = resp.json()
        store.write_bytes(source, f"{prefix}-{page:05d}.json", resp.content,
                          params={"normalize_as": normalize_as} if normalize_as else {"inventory": True})
        total += len(body.get("value", []))
        url = body.get(next_key)
        page += 1
    return total, True


def collect_activity_log(client: ReadOnlyClient, store: EvidenceStore, subscription: str, start: datetime,
                         end: datetime) -> int:
    url = f"{ARM}/subscriptions/{subscription}/providers/Microsoft.Insights/eventtypes/management/values"
    params = {"api-version": "2015-04-01",
              "$filter": f"eventTimestamp ge '{iso(start)}' and eventTimestamp le '{iso(end)}'"}
    total, complete = _follow(client, store, url, params, "azure_activity", subscription, "nextLink", "azure_activity")
    store.coverage("azure_activity", subscription, start, end, complete, notes="Activity Log keeps 90 days")
    return total


def collect_directory_audits(client: ReadOnlyClient, store: EvidenceStore, tenant: str, start: datetime,
                             end: datetime) -> int:
    url = f"{GRAPH}/v1.0/auditLogs/directoryAudits"
    params = {"$filter": f"activityDateTime ge {iso(start)} and activityDateTime le {iso(end)}"}
    total, complete = _follow(client, store, url, params, "entra_audit", tenant, "@odata.nextLink", "entra_audit")
    store.coverage("entra_audit", tenant, start, end, complete, notes="7 days Free, 30 days P1/P2 unless exported")
    return total


def collect_workload_signins(client: ReadOnlyClient, store: EvidenceStore, tenant: str, start: datetime,
                             end: datetime) -> int:
    total = 0
    for kind in ("servicePrincipal", "managedIdentity"):
        url = f"{GRAPH}/beta/auditLogs/signIns"
        params = {"$filter": f"createdDateTime ge {iso(start)} and createdDateTime le {iso(end)} "
                             f"and signInEventTypes/any(t: t eq '{kind}')"}
        count, complete = _follow(client, store, url, params, "entra_signin", f"{tenant}-{kind}", "@odata.nextLink",
                                  "entra_signin")
        store.coverage("entra_signin", f"{tenant}/{kind}", start, end, complete,
                       notes="Graph beta endpoint; confirm field names against your tenant")
        total += count
    return total


def collect_app_federation(client: ReadOnlyClient, store: EvidenceStore, tenant: str) -> int:
    url = f"{GRAPH}/v1.0/applications"
    params = {"$select": "id,appId,displayName"}
    apps: list[dict] = []
    page = 0
    while url:
        resp = client.get(url, params=params if page == 0 else None)
        if resp.status_code != 200:
            break
        body = resp.json()
        apps.extend(body.get("value", []))
        url = body.get("@odata.nextLink")
        page += 1
    for app in apps:
        _follow(client, store, f"{GRAPH}/v1.0/applications/{app['id']}/federatedIdentityCredentials", None,
                "entra_fic", f"{tenant}-{app['appId']}", "@odata.nextLink", None)
    return len(apps)
