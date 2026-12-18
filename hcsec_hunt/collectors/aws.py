"""AWS collector: CloudTrail Event History (LookupEvents) and IAM trust inventory through boto3.

A botocore before-call hook rejects any operation outside READ_OPERATIONS, so the session cannot
write even if the caller's credentials could. Event History covers 90 days of management events per
Region; use the Athena queries for organization trails, S3 data events and larger volumes.
"""
from __future__ import annotations

import json
import time
from datetime import datetime
from typing import Any, Iterable

from ..evidence import EvidenceStore
from .base import ReadOnlyViolation

READ_OPERATIONS = {
    "cloudtrail": {"LookupEvents", "DescribeTrails", "GetTrailStatus", "GetEventSelectors", "ListTrails"},
    "iam": {"ListRoles", "GetRole", "ListOpenIDConnectProviders", "GetOpenIDConnectProvider", "ListUsers",
            "ListAccessKeys", "GetAccessKeyLastUsed"},
    "sts": {"GetCallerIdentity"},
}
LOOKUP_INTERVAL = 0.55  # LookupEvents allows 2 requests per second per account per Region


def guard(client) -> Any:
    service = client.meta.service_model.service_name
    allowed = READ_OPERATIONS.get(service, set())

    def _check(model, **kwargs):
        if model.name not in allowed:
            raise ReadOnlyViolation(f"aws {service}:{model.name} is not on the read-only allow-list")

    client.meta.events.register(f"before-call.{service}", _check)
    return client


def make_client(session, service: str, region: str | None = None):
    return guard(session.client(service, region_name=region))


def collect_lookup_events(client, store: EvidenceStore, account: str, region: str, start: datetime, end: datetime,
                          attributes: Iterable[tuple[str, str]] | None = None, sleep=time.sleep) -> int:
    """attributes: (AttributeKey, AttributeValue) pairs, one lookup each; None = everything (management events)."""
    lookups = list(attributes) if attributes else [None]
    total, complete = 0, True
    for lookup in lookups:
        token, page = None, 0
        while True:
            kwargs: dict[str, Any] = {"StartTime": start, "EndTime": end, "MaxResults": 50}
            if lookup:
                kwargs["LookupAttributes"] = [{"AttributeKey": lookup[0], "AttributeValue": lookup[1]}]
            if token:
                kwargs["NextToken"] = token
            sleep(LOOKUP_INTERVAL)
            try:
                resp = client.lookup_events(**kwargs)
            except ReadOnlyViolation:
                raise
            except Exception as exc:  # throttling after botocore retries, permissions
                complete = False
                store.log({"type": "error", "action": "cloudtrail:LookupEvents", "target": f"{account}/{region}",
                           "error": repr(exc)[:300], "lookup": lookup})
                break
            events = resp.get("Events", [])
            name = f"{account}-{region}-{(lookup[1] if lookup else 'all')}-{page:05d}.json"
            store.write_bytes("cloudtrail", name, json.dumps({"Events": events}, default=str).encode("utf-8"),
                              params={"account": account, "region": region, "lookup": lookup,
                                      "normalize_as": "cloudtrail"})
            total += len(events)
            token = resp.get("NextToken")
            page += 1
            if not token:
                break
    store.coverage("cloudtrail_event_history", f"{account}/{region}", start, end, complete,
                   notes="management events only; 90-day Event History")
    return total


def collect_iam_trust(client, store: EvidenceStore, account: str) -> int:
    roles: list[dict] = []
    marker = None
    while True:
        resp = client.list_roles(**({"Marker": marker} if marker else {}))
        roles.extend(resp.get("Roles", []))
        if not resp.get("IsTruncated"):
            break
        marker = resp.get("Marker")
    store.write_bytes("aws_iam_roles", f"{account}-roles.json", json.dumps({"Roles": roles}, default=str).encode("utf-8"),
                      params={"inventory": True})
    return len(roles)
