"""GitHub audit log events -> UnifiedEvent; GitHub Actions workflow runs and jobs -> RunRecord."""
from __future__ import annotations

from typing import Any, Iterator

from ..schema import RunRecord, UnifiedEvent
from ..timeutil import parse_ts, try_parse
from .common import first, raw_ref
from .context import NormalizeContext

AUDIT = "github_audit"

_ACCESS = {
    "personal access token (classic)": "pat_classic",
    "fine-grained personal access token": "pat_fine_grained",
    "oauth access token": "oauth_token",
    "github app server-to-server token": "app_token",
    "github app user-to-server token": "app_user_token",
}
_WORKFLOW_FIELDS = (
    "workflow_run_id", "workflow_id", "head_branch", "head_sha", "event", "name", "run_number", "run_attempt",
    "trigger_id", "conclusion", "started_at", "completed_at", "job_name", "job_workflow_ref", "environment_name",
    "runner_name", "runner_group_name", "runner_group_id", "runner_id", "runner_labels", "is_hosted_runner",
    "calling_workflow_refs", "imposer_repo", "branch", "permission", "visibility", "integration", "key",
    "oauth_application_name", "ruleset_name", "ruleset_conditions", "events_added", "events_removed",
    "repositories_added", "user_programmatic_access_name",
)


def detect_audit(rec: dict[str, Any]) -> bool:
    return "action" in rec and ("@timestamp" in rec or "created_at" in rec) and (
        "actor" in rec or "_document_id" in rec or "org" in rec or "business" in rec)


def normalize_audit(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[UnifiedEvent]:
    ref = raw_ref(path, index, rec)
    action = rec.get("action") or ""
    actor = rec.get("actor")
    access = (rec.get("programmatic_access_type") or "").strip().lower()
    if actor and actor.endswith("[bot]"):
        ptype = "bot"
    elif access.startswith("github app"):
        ptype = "app"
    elif actor:
        ptype = "human"  # machine users are ordinary accounts; the inventory decides automation
    else:
        ptype = "unknown"
    attrs: dict[str, Any] = {k: rec[k] for k in _WORKFLOW_FIELDS if rec.get(k) not in (None, "", [])}
    secrets = rec.get("secrets_passed")
    if isinstance(secrets, list):
        attrs["secrets_passed"] = secrets
        attrs["secrets_passed_count"] = len(secrets)
    elif isinstance(secrets, str) and secrets:
        names = [s for s in secrets.split(",") if s.strip()]
        attrs["secrets_passed"] = names
        attrs["secrets_passed_count"] = len(names)
    ref_value = first(rec.get("job_workflow_ref"), _as_ref(rec.get("head_branch")))
    branch = _branch(ref_value)
    protected = ctx.ref_is_protected(ref_value)
    if protected is not None:
        attrs["non_protected_ref"] = (not protected) and not ctx.excluded_bot_branch(branch)
    attrs["ref_branch"] = branch
    attrs["is_hcp_terraform_integration"] = bool(actor) and actor in ctx.integration_actors
    attrs["token_id"] = rec.get("token_id")
    repo = rec.get("repo") or rec.get("repository")
    yield UnifiedEvent(
        event_time=parse_ts(first(rec.get("@timestamp"), rec.get("created_at"))),
        provider="github",
        source_system=AUDIT,
        record_id=str(first(rec.get("_document_id"), ref.sha256)),
        operation=action,
        service=f"github:{action.split('.')[0]}",
        scope=first(rec.get("org"), rec.get("business")),
        principal_id=actor,
        principal_display=actor,
        principal_type=ptype,
        auth_mechanism=_ACCESS.get(access) or ("web_session" if actor and not access else None),
        session_id=rec.get("hashed_token"),
        source_ip=rec.get("actor_ip"),
        user_agent=rec.get("user_agent"),
        target_resource=first(repo, rec.get("org")),
        result="success",
        correlation_id=rec.get("request_id"),
        attributes={k: v for k, v in attrs.items() if v is not None},
        raw_ref=ref,
    )


def detect_run(rec: dict[str, Any]) -> bool:
    return "head_sha" in rec and "workflow_id" in rec and ("run_number" in rec or "run_attempt" in rec)


def detect_job(rec: dict[str, Any]) -> bool:
    return "run_id" in rec and "steps" in rec and ("runner_name" in rec or "labels" in rec)


def normalize_run(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[RunRecord]:
    ref = raw_ref(path, index, rec)
    start = try_parse(first(rec.get("run_started_at"), rec.get("created_at")))
    if start is None:
        return
    end = try_parse(rec.get("updated_at")) if rec.get("status") == "completed" else None
    yield RunRecord(
        platform="github_actions",
        run_id=str(rec["id"]),
        start=start,
        end=end,
        status=first(rec.get("conclusion"), rec.get("status")),
        repo=(rec.get("repository") or {}).get("full_name") or (rec.get("head_repository") or {}).get("full_name"),
        branch=rec.get("head_branch"),
        commit_sha=rec.get("head_sha"),
        workflow_path=rec.get("path"),
        trigger=rec.get("event"),
        actor=(rec.get("actor") or {}).get("login"),
        message=rec.get("display_title") or rec.get("name"),
        source=rec.get("event"),
        created_by=(rec.get("triggering_actor") or {}).get("login"),
        attributes={"head_repository": (rec.get("head_repository") or {}).get("full_name"),
                    "run_attempt": rec.get("run_attempt"), "workflow_id": rec.get("workflow_id")},
        raw_ref=ref,
    )


def normalize_job(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[RunRecord]:
    ref = raw_ref(path, index, rec)
    start = try_parse(first(rec.get("started_at"), rec.get("created_at")))
    if start is None:
        return
    yield RunRecord(
        platform="github_actions",
        run_id=str(rec["run_id"]),
        start=start,
        end=try_parse(rec.get("completed_at")),
        status=first(rec.get("conclusion"), rec.get("status")),
        branch=rec.get("head_branch"),
        commit_sha=rec.get("head_sha"),
        runner_name=rec.get("runner_name"),
        runner_group=rec.get("runner_group_name"),
        attributes={"job": True, "job_name": rec.get("name"), "labels": rec.get("labels")},
        raw_ref=ref,
    )


def runs_from_audit(events: list[UnifiedEvent]) -> list[RunRecord]:
    """Rebuild run windows from workflows.* audit events when the Actions API history is unavailable."""
    runs: dict[str, RunRecord] = {}
    for ev in events:
        if ev.source_system != AUDIT or not ev.operation.startswith("workflows."):
            continue
        run_id = ev.attributes.get("workflow_run_id")
        if run_id is None:
            continue
        key = str(run_id)
        run = runs.get(key)
        started = try_parse(ev.attributes.get("started_at")) or ev.event_time
        if run is None:
            run = RunRecord(platform="github_actions", run_id=key, start=started, repo=ev.target_resource,
                            branch=ev.attributes.get("head_branch") or ev.attributes.get("ref_branch"),
                            commit_sha=ev.attributes.get("head_sha"), trigger=ev.attributes.get("event"),
                            actor=ev.principal_id, attributes={"from_audit_log": True}, raw_ref=ev.raw_ref)
            runs[key] = run
        run.start = min(run.start, started)
        completed = try_parse(ev.attributes.get("completed_at"))
        if completed:
            run.end = max(run.end or completed, completed)
        if ev.operation == "workflows.prepared_workflow_job":
            run.runner_name = run.runner_name or ev.attributes.get("runner_name")
            run.runner_group = run.runner_group or ev.attributes.get("runner_group_name")
            run.is_hosted_runner = ev.attributes.get("is_hosted_runner", run.is_hosted_runner)
            run.environment = run.environment or ev.attributes.get("environment_name")
            if not run.branch:
                run.branch = ev.attributes.get("ref_branch")
    return list(runs.values())


def _as_ref(branch: str | None) -> str | None:
    if not branch:
        return None
    return branch if branch.startswith("refs/") else f"refs/heads/{branch}"


def _branch(ref: str | None) -> str | None:
    if not ref:
        return None
    if "@" in ref:
        ref = ref.rsplit("@", 1)[1]
    return ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref
