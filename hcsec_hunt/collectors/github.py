"""GitHub collector: organization or enterprise audit log and Actions run history (read-only REST)."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta

from ..evidence import EvidenceStore
from ..timeutil import iso
from .base import Allow, ReadOnlyClient, env_token

AUDIT_INTERVAL = 3600 / 1700  # stay under 1,750 audit-log queries per hour per user and IP
RUNS_CAP = 1000  # the runs endpoint returns at most 1,000 results for filtered queries


def make_client(store: EvidenceStore, base_url: str = "https://api.github.com", session=None, sleep=None) -> ReadOnlyClient:
    host = re.escape(base_url.rstrip("/"))
    allow = [
        Allow("GET", host + r"/orgs/[^/]+/audit-log"),
        Allow("GET", host + r"/enterprises/[^/]+/audit-log"),
        Allow("GET", host + r"/repos/[^/]+/[^/]+/actions/runs"),
        Allow("GET", host + r"/repos/[^/]+/[^/]+/actions/runs/\d+/jobs"),
        Allow("GET", host + r"/orgs/[^/]+/repos"),
    ]
    kwargs = {"sleep": sleep} if sleep else {}
    return ReadOnlyClient("github", allow, store, token=env_token("GITHUB_TOKEN", "GH_TOKEN"), session=session,
                          extra_headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
                          **kwargs)


def _next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    for part in link_header.split(","):
        if 'rel="next"' in part:
            return part[part.find("<") + 1: part.find(">")]
    return None


def collect_audit_log(client: ReadOnlyClient, store: EvidenceStore, org: str | None, start: datetime, end: datetime,
                      enterprise: str | None = None, base_url: str = "https://api.github.com", phrase: str = "") -> int:
    scope = f"enterprises/{enterprise}" if enterprise else f"orgs/{org}"
    url = f"{base_url.rstrip('/')}/{scope}/audit-log"
    query = f"created:{start.date().isoformat()}..{end.date().isoformat()}" + (f" {phrase}" if phrase else "")
    params = {"phrase": query, "include": "all", "per_page": 100, "order": "asc"}
    client.min_interval = max(client.min_interval, AUDIT_INTERVAL)
    page, total, complete = 0, 0, True
    while url:
        resp = client.get(url, params=params if page == 0 else None)
        if resp.status_code != 200:
            complete = False
            break
        items = resp.json()
        store.write_bytes("github_audit", f"{scope.replace('/', '_')}-{page:05d}.json", resp.content,
                          params={"url": url, "phrase": query, "normalize_as": "github_audit"})
        total += len(items)
        page += 1
        url = _next_link(resp.headers.get("Link"))
    store.coverage("github_audit", enterprise or org, start, end, complete,
                   notes="REST audit log keeps web events 180 days and Git events 7 days")
    return total


def collect_runs(client: ReadOnlyClient, store: EvidenceStore, repo: str, start: datetime, end: datetime,
                 base_url: str = "https://api.github.com", with_jobs: bool = False) -> int:
    url = f"{base_url.rstrip('/')}/repos/{repo}/actions/runs"
    total, complete = 0, True
    day = datetime(start.year, start.month, start.day, tzinfo=start.tzinfo)
    while day <= end:
        windows = [(day, day + timedelta(days=1) - timedelta(seconds=1))]
        while windows:
            w_start, w_end = windows.pop(0)
            created = f"{iso(w_start)}..{iso(w_end)}"
            page, seen, reported = 1, 0, 0
            while True:
                resp = client.get(url, params={"created": created, "per_page": 100, "page": page})
                if resp.status_code != 200:
                    complete = False
                    break
                body = resp.json()
                reported = body.get("total_count", 0)
                if page == 1 and reported > RUNS_CAP and (w_end - w_start) > timedelta(minutes=5):
                    mid = w_start + (w_end - w_start) / 2
                    windows[:0] = [(w_start, mid), (mid + timedelta(seconds=1), w_end)]
                    break
                runs = body.get("workflow_runs", [])
                store.write_bytes("github_actions_runs",
                                  f"{repo.replace('/', '_')}-{w_start.strftime('%Y%m%dT%H%M%S')}-{page:03d}.json",
                                  resp.content, params={"repo": repo, "created": created,
                                                        "normalize_as": "github_actions_runs"})
                seen += len(runs)
                total += len(runs)
                if with_jobs:
                    for run in runs:
                        jobs = client.get(f"{url}/{run['id']}/jobs", params={"per_page": 100})
                        if jobs.status_code == 200:
                            store.write_bytes("github_actions_jobs", f"{repo.replace('/', '_')}-{run['id']}.json",
                                              jobs.content, params={"normalize_as": "github_actions_jobs"})
                if len(runs) < 100 or seen >= min(reported, RUNS_CAP):
                    if reported > RUNS_CAP:
                        complete = False
                        store.log({"type": "error", "action": "runs result cap", "target": repo, "truncated": True,
                                   "error": f"{reported} runs in {created}; only {RUNS_CAP} retrievable"})
                    break
                page += 1
        day += timedelta(days=1)
    store.coverage("github_actions_runs", repo, start, end, complete)
    return total


def save_json(store: EvidenceStore, source: str, name: str, obj) -> None:
    store.write_bytes(source, name, json.dumps(obj).encode("utf-8"))
