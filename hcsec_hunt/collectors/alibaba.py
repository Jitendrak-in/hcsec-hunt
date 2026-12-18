"""Alibaba Cloud collector: ActionTrail LookupEvents through the official `aliyun` CLI.

The CLI handles request signing and endpoints. Only allow-listed read commands can be executed.
Mainland-China regions are collected only when residency.run_location is cn-mainland.
"""
from __future__ import annotations

import json
import subprocess
from datetime import datetime
from typing import Callable

from ..evidence import EvidenceStore
from ..privacy import ResidencyGuard
from ..timeutil import iso
from .base import ReadOnlyViolation

READ_COMMANDS = {("actiontrail", "LookupEvents"), ("ram", "ListRoles"), ("ram", "GetRole"), ("ram", "ListUsers"),
                 ("ram", "ListAccessKeys"), ("ram", "ListOIDCProviders"), ("ram", "GetOIDCProvider")}


def run_cli(argv: list[str], runner: Callable = subprocess.run) -> dict:
    if len(argv) < 3 or argv[0] != "aliyun" or (argv[1], argv[2]) not in READ_COMMANDS:
        raise ReadOnlyViolation(f"aliyun {' '.join(argv[1:3])} is not on the read-only allow-list")
    proc = runner(argv, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"aliyun exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    return json.loads(proc.stdout or "{}")


def collect_lookup_events(store: EvidenceStore, account: str, region: str, start: datetime, end: datetime,
                          guard: ResidencyGuard, event_names: list[str] | None = None, runner: Callable = subprocess.run,
                          profile: str | None = None) -> int:
    guard.check_collection("alibaba", [region])
    total, complete = 0, True
    for name in event_names or [None]:
        token, page = None, 0
        while True:
            argv = ["aliyun", "actiontrail", "LookupEvents", "--region", region, "--StartTime", iso(start),
                    "--EndTime", iso(end), "--MaxResults", "50"]
            if profile:
                argv += ["--profile", profile]
            if name:
                argv += ["--LookupAttribute.1.Key", "EventName", "--LookupAttribute.1.Value", name]
            if token:
                argv += ["--NextToken", token]
            try:
                body = run_cli(argv, runner)
            except ReadOnlyViolation:
                raise
            except Exception as exc:
                complete = False
                store.log({"type": "error", "action": "actiontrail:LookupEvents", "target": f"{account}/{region}",
                           "error": repr(exc)[:300]})
                break
            store.write_bytes("actiontrail", f"{account}-{region}-{name or 'all'}-{page:05d}.json",
                              json.dumps(body).encode("utf-8"), params={"region": region, "event_name": name,
                                                                        "normalize_as": "actiontrail"})
            total += len(body.get("Events", []))
            token = body.get("NextToken")
            page += 1
            if not token:
                break
    store.coverage("actiontrail", f"{account}/{region}", start, end, complete, notes="90-day event query per region")
    return total
