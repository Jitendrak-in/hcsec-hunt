"""Google Cloud collector: Cloud Audit Logs through Logging API entries:list (POST, read-only).

Token: GOOGLE_OAUTH_ACCESS_TOKEN (for example `gcloud auth print-access-token`) or google-auth default
credentials. Required roles: Logs Viewer for Admin Activity, Private Logs Viewer for Data Access.
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Callable

from ..evidence import EvidenceStore
from ..timeutil import iso
from .base import Allow, ReadOnlyClient

ENTRIES = "https://logging.googleapis.com/v2/entries:list"
READ_INTERVAL = 1.05  # entries.list read requests are rate-limited per project per minute
DEFAULT_FILTER = 'logName:"cloudaudit.googleapis.com"'


def token_provider() -> Callable[[], str]:
    cache: dict[str, str] = {}

    def _token() -> str:
        if os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN"):
            return os.environ["GOOGLE_OAUTH_ACCESS_TOKEN"]
        if "token" not in cache:
            try:
                import google.auth
                import google.auth.transport.requests
            except ImportError as exc:
                raise RuntimeError("set GOOGLE_OAUTH_ACCESS_TOKEN or install google-auth") from exc
            creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/logging.read"])
            creds.refresh(google.auth.transport.requests.Request())
            cache["token"] = creds.token
        return cache["token"]
    return _token


def make_client(store: EvidenceStore, session=None, sleep=None) -> ReadOnlyClient:
    kwargs = {"sleep": sleep} if sleep else {}
    return ReadOnlyClient("gcp_logging", [Allow("POST", r"https://logging\.googleapis\.com/v2/entries:list")], store,
                          token=token_provider(), session=session, min_interval=READ_INTERVAL, **kwargs)


def collect_audit_logs(client: ReadOnlyClient, store: EvidenceStore, project: str, start: datetime, end: datetime,
                       extra_filter: str = "") -> int:
    log_filter = f'{DEFAULT_FILTER} AND timestamp>="{iso(start)}" AND timestamp<="{iso(end)}"'
    if extra_filter:
        log_filter += f" AND ({extra_filter})"
    body = {"resourceNames": [f"projects/{project}"], "filter": log_filter, "orderBy": "timestamp asc", "pageSize": 1000}
    page, total, complete = 0, 0, True
    while True:
        resp = client.request("POST", ENTRIES, json_body=body)
        if resp.status_code != 200:
            complete = False
            break
        payload = resp.json()
        store.write_bytes("gcp_audit", f"{project}-{page:05d}.json", resp.content,
                          params={"filter": log_filter, "normalize_as": "gcp_audit"})
        total += len(payload.get("entries", []))
        token = payload.get("nextPageToken")
        if not token:
            break
        body = {**body, "pageToken": token}
        page += 1
    store.coverage("gcp_audit", project, start, end, complete,
                   notes="Admin Activity 400 days; Data Access only if enabled, 30 days in _Default")
    return total
