"""Unified records shared by every stage of the toolkit.

UnifiedEvent  one audit record from any platform, normalized.
RunRecord     one pipeline or Terraform run, used to attribute cloud activity.
Finding       one detection result with its evidence references.
"""
from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class FindingClass(str, Enum):
    CONFIRMED_MALICIOUS = "confirmed_malicious"  # analyst decision only, never set by code
    SUSPICIOUS = "suspicious"
    LEGITIMATE_UNUSUAL = "legitimate_unusual"
    UNVERIFIED_EXPOSURE = "unverified_exposure"
    TELEMETRY_GAP = "telemetry_gap"


class Attribution(str, Enum):
    ATTRIBUTED_APPROVED = "attributed_approved"
    ATTRIBUTED_NO_CHANGE = "attributed_no_change"
    UNATTRIBUTED = "unattributed"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    NOT_APPLICABLE = "not_applicable"


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class RawRef:
    """Pointer back to the original record: file, position and SHA-256 of the canonical record."""

    file: str
    index: int
    sha256: str


@dataclass
class UnifiedEvent:
    event_time: datetime
    provider: str
    source_system: str
    record_id: str
    operation: str
    service: str | None = None
    scope: str | None = None
    region: str | None = None
    principal_id: str | None = None
    principal_display: str | None = None
    principal_type: str = "unknown"
    auth_mechanism: str | None = None
    session_id: str | None = None
    federated_issuer: str | None = None
    federated_subject: str | None = None
    source_ip: str | None = None
    user_agent: str | None = None
    target_resource: str | None = None
    result: str = "unknown"
    error_code: str | None = None
    read_only: bool | None = None
    correlation_id: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    raw_ref: RawRef | None = None
    # Enrichment, filled by baseline matching and correlation.
    identity_key: str | None = None
    target_identity_key: str | None = None
    principal_class: str = "unknown"  # automation | human | unknown
    attribution: Attribution = Attribution.NOT_APPLICABLE
    attribution_basis: list[str] = field(default_factory=list)
    terraform_run_id: str | None = None
    ci_run_id: str | None = None
    commit_sha: str | None = None
    change_ref: str | None = None
    contexts: dict[str, Any] = field(default_factory=dict)

    def evidence_ref(self) -> dict[str, Any]:
        ref = {"record_id": self.record_id, "source_system": self.source_system}
        if self.raw_ref:
            ref.update({"file": self.raw_ref.file, "index": self.raw_ref.index, "sha256": self.raw_ref.sha256})
        return ref

    def to_dict(self) -> dict[str, Any]:
        return _to_jsonable(self)


@dataclass
class RunRecord:
    platform: str  # hcp_terraform | github_actions | azure_devops | gitlab | jenkins | other
    run_id: str
    start: datetime
    end: datetime | None = None
    status: str | None = None
    organization: str | None = None
    project: str | None = None
    workspace: str | None = None
    repo: str | None = None
    branch: str | None = None
    commit_sha: str | None = None
    workflow_path: str | None = None
    trigger: str | None = None
    actor: str | None = None
    runner_name: str | None = None
    runner_group: str | None = None
    is_hosted_runner: bool | None = None
    environment: str | None = None
    phases: list[dict[str, Any]] = field(default_factory=list)
    message: str | None = None
    change_ref: str | None = None
    source: str | None = None
    created_by: str | None = None
    identities: list[str] = field(default_factory=list)
    attributes: dict[str, Any] = field(default_factory=dict)
    raw_ref: RawRef | None = None

    def window(self) -> tuple[datetime, datetime]:
        return self.start, (self.end or self.start)

    def oidc_subjects(self) -> list[str]:
        """Subject claims this run could legitimately present."""
        subjects: list[str] = []
        if self.platform == "hcp_terraform" and self.organization and self.workspace:
            phases = [p["phase"] for p in self.phases if p.get("phase")] or ["plan", "apply"]
            project = self.project or "Default Project"
            for phase in phases:
                subjects.append(
                    f"organization:{self.organization}:project:{project}:workspace:{self.workspace}:run_phase:{phase}"
                )
        if self.platform == "github_actions" and self.repo:
            if self.branch:
                subjects.append(f"repo:{self.repo}:ref:refs/heads/{self.branch}")
            if self.environment:
                subjects.append(f"repo:{self.repo}:environment:{self.environment}")
            if self.trigger in ("pull_request", "pull_request_target"):
                subjects.append(f"repo:{self.repo}:pull_request")
        return subjects

    def to_dict(self) -> dict[str, Any]:
        return _to_jsonable(self)


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    title: str
    severity: str
    classification: FindingClass
    confidence: str
    workstream: str
    scenarios: list[str]
    attack: list[str]
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    provider: str | None = None
    scope: str | None = None
    principal: str | None = None
    identity_key: str | None = None
    operation: str | None = None
    target: str | None = None
    source_ip: str | None = None
    user_agent: str | None = None
    attribution: str | None = None
    reasons: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    event_count: int = 1
    lineage: str | None = None
    risk_score: int = 0
    priority: str = ""
    score_factors: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _to_jsonable(self)


def _to_jsonable(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj):
        return {f.name: _to_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, datetime):
        return obj.isoformat().replace("+00:00", "Z")
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_to_jsonable(v) for v in obj]
    return obj


def dumps(obj: Any) -> str:
    return json.dumps(_to_jsonable(obj), sort_keys=True, ensure_ascii=False)
