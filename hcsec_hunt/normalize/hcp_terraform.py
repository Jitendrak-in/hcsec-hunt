"""HCP Terraform runs, audit trail and state versions.

Runs and state versions may arrive as raw JSON:API items or in the enriched form the collector writes:
  {"run": {...JSON:API run...}, "workspace": {"id", "name", "project", "organization"},
   "configuration_version": {"commit_sha", "branch"}}
  {"state_version": {...JSON:API state version...}, "workspace": {...}}
"""
from __future__ import annotations

import re
from typing import Any, Iterator

from ..schema import RunRecord, UnifiedEvent
from ..timeutil import parse_ts, try_parse
from .common import dig, first, raw_ref
from .context import NormalizeContext

AUDIT = "hcp_terraform_audit"
STATE = "hcp_terraform_state"
_PLAN_KEYS = (("plan", ("planning-at", "plan-queued-at"), ("planned-at", "planned-and-finished-at", "errored-at",
                                                            "canceled-at", "discarded-at"))),
_APPLY_KEYS = (("apply", ("applying-at", "apply-queued-at"), ("applied-at", "errored-at", "canceled-at")),)


def detect_run(rec: dict[str, Any]) -> bool:
    item = rec.get("run") if isinstance(rec.get("run"), dict) else rec
    return item.get("type") == "runs" and "attributes" in item


def detect_audit(rec: dict[str, Any]) -> bool:
    return "auth" in rec and "resource" in rec and "timestamp" in rec and isinstance(rec.get("resource"), dict)


def detect_state(rec: dict[str, Any]) -> bool:
    item = rec.get("state_version") if isinstance(rec.get("state_version"), dict) else rec
    return item.get("type") == "state-versions"


def normalize_run(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext,
                  change_pattern: str | None = None) -> Iterator[RunRecord]:
    ref = raw_ref(path, index, rec)
    item = rec.get("run") if isinstance(rec.get("run"), dict) else rec
    ws = rec.get("workspace") or {}
    cv = rec.get("configuration_version") or {}
    attrs = item.get("attributes") or {}
    ts = attrs.get("status-timestamps") or {}
    start = try_parse(attrs.get("created-at"))
    if start is None:
        return
    stamps = [try_parse(v) for v in ts.values()]
    stamps = [s for s in stamps if s]
    end = max(stamps) if stamps else None
    phases = []
    for phase, start_keys, end_keys in _PLAN_KEYS + _APPLY_KEYS:
        p_start = first(*[try_parse(ts.get(k)) for k in start_keys])
        if p_start:
            p_end = first(*[try_parse(ts.get(k)) for k in end_keys])
            phases.append({"phase": phase, "start": p_start, "end": p_end})
    message = attrs.get("message")
    change = None
    if change_pattern and message:
        m = re.search(change_pattern, message)
        change = m.group(0) if m else None
    created_by = dig(item, "relationships", "created-by", "data", "id")
    yield RunRecord(
        platform="hcp_terraform",
        run_id=item.get("id"),
        start=start,
        end=end,
        status=attrs.get("status"),
        organization=ws.get("organization"),
        project=ws.get("project"),
        workspace=ws.get("name") or dig(item, "relationships", "workspace", "data", "id"),
        commit_sha=cv.get("commit_sha"),
        branch=cv.get("branch"),
        trigger=attrs.get("trigger-reason"),
        phases=phases,
        message=message,
        change_ref=change,
        source=attrs.get("source"),
        created_by=created_by,
        attributes={"is_destroy": attrs.get("is-destroy"), "plan_only": attrs.get("plan-only"),
                    "workspace_id": ws.get("id") or dig(item, "relationships", "workspace", "data", "id")},
        raw_ref=ref,
    )


def normalize_audit(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    auth = rec.get("auth") or {}
    resource = rec.get("resource") or {}
    accessor = auth.get("accessor_id") or ""
    if accessor.startswith("user-"):
        ptype = "human"
    elif accessor.startswith("team-"):
        ptype = "team_token"
    elif accessor.startswith("org-") or accessor.startswith("organization"):
        ptype = "organization_token"
    else:
        ptype = "unknown"
    rtype, action = resource.get("type") or "", resource.get("action") or ""
    yield UnifiedEvent(
        event_time=parse_ts(rec["timestamp"]),
        provider="hcp_terraform",
        source_system=AUDIT,
        record_id=str(first(rec.get("id"), ref.sha256)),
        operation=f"{rtype}.{action}",
        service="hcp_terraform",
        scope=auth.get("organization_id"),
        principal_id=accessor or None,
        principal_display=auth.get("description") or accessor,
        principal_type=ptype,
        auth_mechanism=(auth.get("type") or "").lower() or None,
        target_resource=resource.get("id"),
        result="success",
        correlation_id=dig(rec, "request", "id"),
        attributes={"impersonated": bool(auth.get("impersonator_id")),
                    "impersonator_id": auth.get("impersonator_id"), "resource_meta": resource.get("meta")},
        raw_ref=ref,
    )


def normalize_state(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    item = rec.get("state_version") if isinstance(rec.get("state_version"), dict) else rec
    ws = rec.get("workspace") or {}
    attrs = item.get("attributes") or {}
    run_id = dig(item, "relationships", "run", "data", "id")
    created_by = dig(item, "relationships", "created-by", "data", "id")
    when = try_parse(attrs.get("created-at"))
    if when is None:
        return
    yield UnifiedEvent(
        event_time=when,
        provider="hcp_terraform",
        source_system=STATE,
        record_id=str(item.get("id") or ref.sha256),
        operation="state_version.create",
        service="hcp_terraform",
        scope=ws.get("organization"),
        principal_id=created_by,
        principal_display=created_by,
        principal_type="human" if (created_by or "").startswith("user-") else "unknown",
        target_resource=ws.get("name") or ws.get("id"),
        result="success",
        attributes={"has_run": bool(run_id), "run_id": run_id, "serial": attrs.get("serial"),
                    "workspace": ws.get("name"), "terraform_version": attrs.get("terraform-version")},
        raw_ref=ref,
    )
