"""Source detection and dispatch. Every raw file is turned into UnifiedEvents (audit) or RunRecords (runs)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..schema import RunRecord, UnifiedEvent
from . import aws_cloudtrail, azure_activity, alibaba_actiontrail, entra, gcp_audit, generic_ci, github, hcp_terraform
from .common import NormalizeError, iter_records
from .context import NormalizeContext

# name -> (detector, normalizer, kind)
EVENT_SOURCES: dict[str, tuple[Callable, Callable]] = {
    "cloudtrail": (aws_cloudtrail.detect, aws_cloudtrail.normalize),
    "azure_activity": (azure_activity.detect, azure_activity.normalize),
    "entra_audit": (entra.detect_audit, entra.normalize_audit),
    "entra_signin": (entra.detect_signin, entra.normalize_signin),
    "gcp_audit": (gcp_audit.detect, gcp_audit.normalize),
    "actiontrail": (alibaba_actiontrail.detect, alibaba_actiontrail.normalize),
    "github_audit": (github.detect_audit, github.normalize_audit),
    "hcp_terraform_audit": (hcp_terraform.detect_audit, hcp_terraform.normalize_audit),
    "hcp_terraform_state": (hcp_terraform.detect_state, hcp_terraform.normalize_state),
}
RUN_SOURCES: dict[str, tuple[Callable, Callable]] = {
    "github_actions_runs": (github.detect_run, github.normalize_run),
    "github_actions_jobs": (github.detect_job, github.normalize_job),
    "hcp_terraform_runs": (hcp_terraform.detect_run, hcp_terraform.normalize_run),
    "ci_runs": (generic_ci.detect, generic_ci.normalize),
}
ALL_SOURCES = {**EVENT_SOURCES, **RUN_SOURCES}


@dataclass
class LoadResult:
    events: list[UnifiedEvent] = field(default_factory=list)
    runs: list[RunRecord] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    skipped: int = 0
    duplicates: int = 0
    source_counts: dict[str, int] = field(default_factory=dict)

    def extend(self, other: "LoadResult") -> None:
        self.events.extend(other.events)
        self.runs.extend(other.runs)
        self.errors.extend(other.errors)
        self.skipped += other.skipped
        self.duplicates += other.duplicates
        for k, v in other.source_counts.items():
            self.source_counts[k] = self.source_counts.get(k, 0) + v


def detect_source(record: dict[str, Any]) -> str | None:
    for name, (detector, _) in ALL_SOURCES.items():
        try:
            if detector(record):
                return name
        except Exception:  # detectors must never stop a load
            continue
    return None


def load_file(path: str | Path, ctx: NormalizeContext, source: str | None = None,
              change_pattern: str | None = None) -> LoadResult:
    """Normalize one file. Unknown or malformed records are counted, never silently dropped."""
    result = LoadResult()
    if source and source not in ALL_SOURCES:
        raise NormalizeError(f"unknown source {source!r}; choose from {sorted(ALL_SOURCES)}")
    seen: set[str] = set()
    for index, record in iter_records(path):
        if "_parse_error" in record:
            result.errors.append({"file": str(path), "index": index, "error": record["_parse_error"]})
            continue
        name = source or detect_source(record)
        if name is None:
            result.skipped += 1
            continue
        _, normalizer = ALL_SOURCES[name]
        try:
            if name == "hcp_terraform_runs":
                produced = list(normalizer(str(path), index, record, ctx, change_pattern))
            else:
                produced = list(normalizer(str(path), index, record, ctx))
        except Exception as exc:  # a malformed record is evidence of something; record it
            result.errors.append({"file": str(path), "index": index, "source": name, "error": repr(exc)})
            continue
        for item in produced:
            if isinstance(item, UnifiedEvent):
                key = f"{item.source_system}:{item.record_id}"
                if key in seen:
                    result.duplicates += 1
                    continue
                seen.add(key)
                result.events.append(item)
            else:
                result.runs.append(item)
            result.source_counts[name] = result.source_counts.get(name, 0) + 1
    return result


def dedupe(events: list[UnifiedEvent]) -> tuple[list[UnifiedEvent], int]:
    """Drop duplicate records across files (same source system and record ID)."""
    seen: set[str] = set()
    unique: list[UnifiedEvent] = []
    for ev in events:
        key = f"{ev.source_system}:{ev.record_id}"
        if key in seen:
            continue
        seen.add(key)
        unique.append(ev)
    return unique, len(events) - len(unique)
