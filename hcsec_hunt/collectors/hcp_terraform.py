"""HCP Terraform collector: audit trail, run history, state-version metadata and a credential inventory.

State contents are never downloaded. Variable values are replaced before anything is written, so the
evidence holds keys, categories and sensitive flags only. Works against Terraform Enterprise by changing
the hostname, except the audit trail, which Terraform Enterprise does not offer through this API.
"""
from __future__ import annotations

import json
import re
from datetime import datetime

from ..evidence import EvidenceStore
from ..timeutil import iso, try_parse
from .base import Allow, ReadOnlyClient, env_token

REDACTED = "[REDACTED by hcsec-hunt]"


def make_client(store: EvidenceStore, hostname: str = "app.terraform.io", session=None, sleep=None) -> ReadOnlyClient:
    base = re.escape(f"https://{hostname}/api/v2")
    allow = [Allow("GET", base + p) for p in (
        r"/organization/audit-trail", r"/organizations/[^/]+/workspaces", r"/organizations/[^/]+/projects",
        r"/workspaces/[^/]+/runs", r"/workspaces/[^/]+/vars", r"/organizations/[^/]+/varsets",
        r"/varsets/[^/]+/relationships/vars", r"/organizations/[^/]+/agent-pools", r"/organizations/[^/]+/oauth-clients",
        r"/state-versions", r"/configuration-versions/[^/]+/ingress-attributes")]
    kwargs = {"sleep": sleep} if sleep else {}
    return ReadOnlyClient("hcp_terraform", allow, store, token=env_token("TFE_TOKEN", "TFC_TOKEN"), session=session,
                          min_interval=0.05, extra_headers={"Content-Type": "application/vnd.api+json"}, **kwargs)


def _pages(client: ReadOnlyClient, url: str, params: dict | None = None, size: int = 100):
    page = 1
    while True:
        query = dict(params or {})
        query.update({"page[number]": page, "page[size]": size})
        resp = client.get(url, params=query)
        yield page, resp
        if resp.status_code != 200:
            return
        body = resp.json()
        pagination = (body.get("meta") or {}).get("pagination") or body.get("pagination") or {}
        nxt = pagination.get("next-page") or pagination.get("next_page")
        if not nxt:
            return
        page = int(nxt)


def collect_audit_trail(client: ReadOnlyClient, store: EvidenceStore, hostname: str, organization: str,
                        start: datetime, end: datetime) -> int:
    url = f"https://{hostname}/api/v2/organization/audit-trail"
    total, complete = 0, True
    for page, resp in _pages(client, url, {"since": iso(start)}, size=1000):
        if resp.status_code != 200:
            complete = False
            break
        store.write_bytes("hcp_terraform_audit", f"{organization}-audit-{page:05d}.json", resp.content,
                          params={"since": iso(start), "normalize_as": "hcp_terraform_audit"})
        total += len(resp.json().get("data", []))
    store.coverage("hcp_terraform_audit", organization, start, end, complete,
                   notes="HCP Terraform keeps 14 days of audit trail")
    return total


def collect_workspaces(client: ReadOnlyClient, hostname: str, organization: str) -> tuple[list[dict], dict[str, str]]:
    base = f"https://{hostname}/api/v2/organizations/{organization}"
    projects: dict[str, str] = {}
    for _, resp in _pages(client, f"{base}/projects"):
        if resp.status_code == 200:
            for item in resp.json().get("data", []):
                projects[item["id"]] = (item.get("attributes") or {}).get("name")
    workspaces = []
    for _, resp in _pages(client, f"{base}/workspaces"):
        if resp.status_code != 200:
            break
        for item in resp.json().get("data", []):
            project_id = (((item.get("relationships") or {}).get("project") or {}).get("data") or {}).get("id")
            workspaces.append({"id": item["id"], "name": (item.get("attributes") or {}).get("name"),
                               "project": projects.get(project_id), "organization": organization,
                               "execution_mode": (item.get("attributes") or {}).get("execution-mode"),
                               "agent_pool": (((item.get("relationships") or {}).get("agent-pool") or {}).get("data") or {}).get("id")})
    return workspaces, projects


def collect_runs(client: ReadOnlyClient, store: EvidenceStore, hostname: str, organization: str,
                 workspaces: list[dict], start: datetime, end: datetime, with_commits: bool = False) -> int:
    total = 0
    enriched = []
    for ws in workspaces:
        url = f"https://{hostname}/api/v2/workspaces/{ws['id']}/runs"
        complete = True
        for page, resp in _pages(client, url):
            if resp.status_code != 200:
                complete = False
                break
            body = resp.json()
            store.write_bytes("hcp_terraform_runs_raw", f"{ws['name']}-{page:04d}.json", resp.content,
                              params={"workspace": ws["name"], "inventory": True})
            oldest = None
            for run in body.get("data", []):
                created = try_parse((run.get("attributes") or {}).get("created-at"))
                oldest = created if oldest is None or (created and created < oldest) else oldest
                if created and start <= created <= end:
                    record = {"run": run, "workspace": ws}
                    cv = (((run.get("relationships") or {}).get("configuration-version") or {}).get("data") or {}).get("id")
                    if with_commits and cv:
                        ia = client.get(f"https://{hostname}/api/v2/configuration-versions/{cv}/ingress-attributes")
                        if ia.status_code == 200:
                            attrs = (ia.json().get("data") or {}).get("attributes") or {}
                            record["configuration_version"] = {"commit_sha": attrs.get("commit-sha"),
                                                               "branch": attrs.get("branch")}
                    enriched.append(record)
                    total += 1
            if oldest and oldest < start:
                break  # runs are listed newest first
        store.coverage("hcp_terraform_runs", f"{organization}/{ws['name']}", start, end, complete)
    store.write_jsonl("hcp_terraform_runs", f"{organization}-runs-enriched.jsonl", enriched,
                      params={"normalize_as": "hcp_terraform_runs"},
                      notes="derived: raw run pages joined with workspace and project names")
    return total


def collect_state_versions(client: ReadOnlyClient, store: EvidenceStore, hostname: str, organization: str,
                           workspaces: list[dict], start: datetime, end: datetime) -> int:
    url = f"https://{hostname}/api/v2/state-versions"
    enriched, total = [], 0
    for ws in workspaces:
        for page, resp in _pages(client, url, {"filter[workspace][name]": ws["name"],
                                               "filter[organization][name]": organization}):
            if resp.status_code != 200:
                break
            store.write_bytes("hcp_terraform_state_raw", f"{ws['name']}-{page:04d}.json", resp.content,
                              params={"workspace": ws["name"], "inventory": True})
            stop = False
            for sv in resp.json().get("data", []):
                created = try_parse((sv.get("attributes") or {}).get("created-at"))
                if created and created < start:
                    stop = True
                if created and start <= created <= end:
                    enriched.append({"state_version": sv, "workspace": ws})
                    total += 1
            if stop:
                break
    store.write_jsonl("hcp_terraform_state", f"{organization}-state-versions.jsonl", enriched,
                      params={"normalize_as": "hcp_terraform_state"}, notes="metadata only; no state content")
    return total


def collect_inventory(client: ReadOnlyClient, store: EvidenceStore, hostname: str, organization: str,
                      workspaces: list[dict]) -> dict:
    base = f"https://{hostname}/api/v2"
    variables, varsets = [], []
    for ws in workspaces:
        resp = client.get(f"{base}/workspaces/{ws['id']}/vars")
        if resp.status_code == 200:
            for item in resp.json().get("data", []):
                variables.append(_var(item, ws["name"]))
    for _, resp in _pages(client, f"{base}/organizations/{organization}/varsets"):
        if resp.status_code != 200:
            break
        for item in resp.json().get("data", []):
            attrs = item.get("attributes") or {}
            vs = {"id": item["id"], "name": attrs.get("name"), "global": attrs.get("global"),
                  "workspaces": [w.get("id") for w in (((item.get("relationships") or {}).get("workspaces") or {}).get("data") or [])],
                  "variables": []}
            vresp = client.get(f"{base}/varsets/{item['id']}/relationships/vars")
            if vresp.status_code == 200:
                vs["variables"] = [_var(v, f"varset:{vs['name']}") for v in vresp.json().get("data", [])]
            varsets.append(vs)
    pools = client.get(f"{base}/organizations/{organization}/agent-pools")
    oauth = client.get(f"{base}/organizations/{organization}/oauth-clients")
    inventory = {
        "kind": "hcp_terraform_inventory", "organization": organization, "workspaces": workspaces,
        "variables": variables, "varsets": varsets,
        "agent_pools": [{"id": p["id"], "name": (p.get("attributes") or {}).get("name")}
                        for p in (pools.json().get("data", []) if pools.status_code == 200 else [])],
        "oauth_clients": [{"id": o["id"], "service_provider": (o.get("attributes") or {}).get("service-provider"),
                           "http_url": (o.get("attributes") or {}).get("http-url")}
                          for o in (oauth.json().get("data", []) if oauth.status_code == 200 else [])],
    }
    store.write_bytes("hcp_terraform_inventory", f"{organization}-inventory.json",
                      json.dumps(inventory, indent=1).encode("utf-8"), params={"inventory": True},
                      redactions=["variable values removed before write"])
    return inventory


def _var(item: dict, workspace: str) -> dict:
    attrs = item.get("attributes") or {}
    return {"id": item.get("id"), "workspace": workspace, "key": attrs.get("key"), "category": attrs.get("category"),
            "sensitive": attrs.get("sensitive"), "hcl": attrs.get("hcl"),
            "value": None if attrs.get("value") is None else REDACTED}
