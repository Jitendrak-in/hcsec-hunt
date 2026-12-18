"""Run history from Azure DevOps, GitLab, Jenkins or a generic CSV -> RunRecord.

Generic CSV columns: platform,run_id,start,end,repo,branch,commit_sha,pipeline,actor,status,runner,
environment,identities (semicolon-separated identity keys),message
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Iterator

from ..schema import RunRecord
from ..timeutil import try_parse
from .common import dig, first, raw_ref
from .context import NormalizeContext


def detect(rec: dict[str, Any]) -> bool:
    return any((_is_ado(rec), _is_gitlab(rec), _is_jenkins(rec), _is_generic(rec)))


def _is_ado(rec): return "buildNumber" in rec and "definition" in rec and "sourceBranch" in rec
def _is_gitlab(rec): return "sha" in rec and "ref" in rec and "project_id" in rec and "web_url" in rec
def _is_jenkins(rec): return "number" in rec and "timestamp" in rec and "duration" in rec and "result" in rec
def _is_generic(rec): return "run_id" in rec and "start" in rec and "platform" in rec


def normalize(path: str, index: int, rec: dict[str, Any], ctx: NormalizeContext) -> Iterator[RunRecord]:
    ref = raw_ref(path, index, rec)
    if _is_ado(rec):
        start = try_parse(first(rec.get("startTime"), rec.get("queueTime")))
        if start:
            yield RunRecord(platform="azure_devops", run_id=str(rec.get("id")), start=start,
                            end=try_parse(rec.get("finishTime")), status=first(rec.get("result"), rec.get("status")),
                            repo=dig(rec, "repository", "name"), branch=_strip(rec.get("sourceBranch")),
                            commit_sha=rec.get("sourceVersion"), workflow_path=dig(rec, "definition", "name"),
                            trigger=rec.get("reason"), actor=first(dig(rec, "requestedFor", "uniqueName"),
                                                                   dig(rec, "requestedFor", "displayName")),
                            runner_group=dig(rec, "queue", "name"), raw_ref=ref)
    elif _is_gitlab(rec):
        start = try_parse(first(rec.get("started_at"), rec.get("created_at")))
        if start:
            yield RunRecord(platform="gitlab", run_id=str(rec.get("id")), start=start,
                            end=try_parse(first(rec.get("finished_at"), rec.get("updated_at"))),
                            status=rec.get("status"), repo=str(rec.get("project_id")), branch=rec.get("ref"),
                            commit_sha=rec.get("sha"), trigger=rec.get("source"),
                            actor=dig(rec, "user", "username"), raw_ref=ref)
    elif _is_jenkins(rec):
        start = try_parse(rec.get("timestamp"))
        if start:
            duration = rec.get("duration") or 0
            branch = sha = None
            for action in rec.get("actions") or []:
                if isinstance(action, dict) and action.get("lastBuiltRevision"):
                    sha = dig(action, "lastBuiltRevision", "SHA1")
                    branches = dig(action, "lastBuiltRevision", "branch") or []
                    branch = branches[0].get("name") if branches else None
            yield RunRecord(platform="jenkins", run_id=str(first(rec.get("fullDisplayName"), rec.get("number"))),
                            start=start, end=start + timedelta(milliseconds=duration) if duration else None,
                            status=rec.get("result"), branch=_strip(branch), commit_sha=sha,
                            workflow_path=rec.get("fullDisplayName"), runner_name=rec.get("builtOn"), raw_ref=ref)
    elif _is_generic(rec):
        start = try_parse(rec.get("start"))
        if start:
            yield RunRecord(platform=rec.get("platform") or "other", run_id=str(rec["run_id"]), start=start,
                            end=try_parse(rec.get("end")), status=rec.get("status"), repo=rec.get("repo") or None,
                            branch=rec.get("branch") or None, commit_sha=rec.get("commit_sha") or None,
                            workflow_path=rec.get("pipeline") or None, actor=rec.get("actor") or None,
                            runner_name=rec.get("runner") or None, environment=rec.get("environment") or None,
                            message=rec.get("message") or None,
                            identities=[i.strip() for i in (rec.get("identities") or "").split(";") if i.strip()],
                            raw_ref=ref)


def _strip(branch: str | None) -> str | None:
    if not branch:
        return None
    for prefix in ("refs/heads/", "origin/"):
        if branch.startswith(prefix):
            return branch[len(prefix):]
    return branch
