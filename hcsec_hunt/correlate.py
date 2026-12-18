"""Identity enrichment, session reconstruction and run attribution.

For each event the correlator answers: which inventoried identity acted (or was acted on), which
federated session the call belongs to, which run (if any) explains it, and which change record (if
any) authorizes it. The answer is stored on the event as `attribution` plus `attribution_basis`,
a list of plain-language reasons that end up in the findings register.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .baseline import ChangeRecords, Identity, IdentityInventory
from .iocs import IOCSet
from .schema import Attribution, RunRecord, UnifiedEvent
from .timeutil import parse_ts, try_parse

FEDERATION_OPS = {
    ("cloudtrail", "AssumeRoleWithWebIdentity"),
    ("cloudtrail", "AssumeRole"),
    ("cloudtrail", "AssumeRoleWithSAML"),
    ("actiontrail", "AssumeRole"),
    ("actiontrail", "AssumeRoleWithOIDC"),
    ("actiontrail", "AssumeRoleWithSAML"),
}
GCP_TOKEN_OPS = {"GenerateAccessToken", "GenerateIdToken", "SignJwt", "SignBlob",
                 "google.identity.sts.v1.SecurityTokenService.ExchangeToken"}
STATIC_MECHANISMS = {"static_key", "sa_key", "client_secret", "client_assertion", "certificate"}
_HCPT_SUB = re.compile(r"^organization:(?P<org>[^:]+):project:(?P<project>[^:]+):workspace:(?P<ws>[^:]+):run_phase:(?P<phase>[^:]+)$")
_GH_SUB = re.compile(r"^repo:(?P<repo>[^:]+/[^:]+):(?P<kind>ref|environment|pull_request)(?::(?P<value>.+))?$")


@dataclass
class Session:
    key: str
    identity_key: str | None
    start: datetime
    expires: datetime
    issuer: str | None = None
    subject: str | None = None
    federation_event: UnifiedEvent | None = None
    attribution: Attribution = Attribution.NOT_APPLICABLE
    basis: list[str] = field(default_factory=list)
    run_id: str | None = None
    change_ref: str | None = None


def parse_subject(subject: str | None) -> dict | None:
    """Split HCP Terraform and GitHub Actions OIDC subject claims into their parts."""
    if not subject:
        return None
    m = _HCPT_SUB.match(subject)
    if m:
        return {"platform": "hcp_terraform", "organization": m.group("org"), "project": m.group("project"),
                "workspace": m.group("ws"), "phase": m.group("phase"), "lineage": f"hcpt:{m.group('org')}/{m.group('ws')}"}
    m = _GH_SUB.match(subject)
    if m:
        out = {"platform": "github_actions", "repo": m.group("repo"), "lineage": f"github:{m.group('repo')}"}
        if m.group("kind") == "ref":
            value = m.group("value") or ""
            out["ref"] = value
            out["branch"] = value[len("refs/heads/"):] if value.startswith("refs/heads/") else None
        elif m.group("kind") == "environment":
            out["environment"] = m.group("value")
        else:
            out["pull_request"] = True
        return out
    return None


class RunIndex:
    def __init__(self, runs: list[RunRecord], tolerance_minutes: int = 15, session_minutes: int = 60,
                 coverage: list[dict] | None = None):
        self.tolerance = timedelta(minutes=tolerance_minutes)
        self.session = timedelta(minutes=session_minutes)
        self.runs = merge_runs(runs)
        self.coverage = [c for c in (coverage or []) if c.get("complete")]

    # ------------------------------------------------------------------ coverage
    def covered(self, identity: Identity | None, when: datetime) -> bool:
        if identity is None or not identity.run_sources:
            return False
        for src in identity.run_sources:
            if not any(self._coverage_matches(c, src, when) for c in self.coverage):
                return False
        return True

    def _coverage_matches(self, cov: dict, src: dict, when: datetime) -> bool:
        start, end = try_parse(cov.get("start")), try_parse(cov.get("end"))
        if not start or not end or not (start <= when <= end):
            return False
        source, key = cov.get("source", ""), cov.get("key", "")
        platform = src.get("platform")
        # Coverage must span every workspace, repository or pipeline the run source names; a coverage key
        # is a glob, so 'ORG/*' covers all workspaces while 'ORG/prod-network' covers only that one.
        if platform == "hcp_terraform" and source in ("hcp_terraform_runs", "hcp_terraform"):
            org = src.get("organization", "*")
            return all(fnmatch.fnmatchcase(f"{org}/{ws}", key) for ws in src.get("workspaces", ["*"]))
        if platform == "github_actions" and source in ("github_actions_runs", "github_audit"):
            return all(fnmatch.fnmatch(repo.lower(), key.lower())
                       or (source == "github_audit" and key.lower() == repo.split("/")[0].lower())
                       for repo in src.get("repos", ["*"]))
        if source in (f"{platform}_runs", platform, "ci_runs"):
            return all(fnmatch.fnmatch(p, key) for p in src.get("pipelines", src.get("repos", ["*"])))
        return False

    # ------------------------------------------------------------------ matching
    def candidates(self, identity: Identity | None, when: datetime, subject: dict | None = None,
                   widen: timedelta | None = None) -> list[RunRecord]:
        extra = widen or timedelta(0)
        out = []
        for run in self.runs:
            if not self._run_for_identity(run, identity, subject):
                continue
            start, end = self._window(run, subject)
            if start - self.tolerance - extra <= when <= end + self.tolerance:
                out.append(run)
        return out

    def _window(self, run: RunRecord, subject: dict | None) -> tuple[datetime, datetime]:
        if subject and subject.get("phase") and run.phases:
            for phase in run.phases:
                if phase.get("phase") == subject["phase"]:
                    p_start = phase.get("start") or run.start
                    p_end = phase.get("end") or run.end or (p_start + self.session)
                    return p_start, p_end
        return run.start, run.end or (run.start + self.session)

    def _run_for_identity(self, run: RunRecord, identity: Identity | None, subject: dict | None) -> bool:
        """A run explains activity only if it matches the token subject (when known) AND is one of the
        identity's approved run sources: a run on an unapproved branch or workspace is not the expected workflow."""
        if subject and not _subject_matches(subject, run):
            return False
        if identity is None:
            return subject is not None
        if identity.key in run.identities:
            return True
        return any(_source_matches(src, run) for src in identity.run_sources)


def _subject_matches(subject: dict, run: RunRecord) -> bool:
    if subject["platform"] == "hcp_terraform":
        if run.platform != "hcp_terraform":
            return False
        if run.organization and run.organization != subject["organization"]:
            return False
        if run.workspace != subject["workspace"]:
            return False
        return not (run.project and subject.get("project") and run.project != subject["project"])
    if subject["platform"] == "github_actions":
        if run.platform != "github_actions" or (run.repo or "").lower() != subject["repo"].lower():
            return False
        if subject.get("branch"):
            return run.branch == subject["branch"]
        if subject.get("environment"):
            return run.environment in (None, subject["environment"])
        if subject.get("pull_request"):
            return run.trigger in ("pull_request", "pull_request_target", None)
        return True
    return False


def _source_matches(src: dict, run: RunRecord) -> bool:
    platform = src.get("platform")
    if platform != run.platform:
        return False
    if platform == "hcp_terraform":
        if src.get("organization") and run.organization and src["organization"] != run.organization:
            return False
        return any(fnmatch.fnmatch(run.workspace or "", w) for w in src.get("workspaces", ["*"]))
    if platform == "github_actions":
        if not any(fnmatch.fnmatch((run.repo or "").lower(), r.lower()) for r in src.get("repos", ["*"])):
            return False
        branches = src.get("branches")
        return not branches or any(fnmatch.fnmatch(run.branch or "", b) for b in branches)
    patterns = src.get("pipelines") or src.get("repos") or ["*"]
    return any(fnmatch.fnmatch(run.workflow_path or run.repo or "", p) for p in patterns)


def merge_runs(runs: list[RunRecord]) -> list[RunRecord]:
    """Merge job records and audit-derived runs into one record per (platform, run_id)."""
    merged: dict[tuple[str, str], RunRecord] = {}
    for run in runs:
        key = (run.platform, run.run_id)
        if key not in merged:
            merged[key] = run
            continue
        base = merged[key]
        base.start = min(base.start, run.start)
        if run.end:
            base.end = max(base.end or run.end, run.end)
        for attr in ("repo", "branch", "commit_sha", "workflow_path", "trigger", "actor", "runner_name",
                     "runner_group", "environment", "organization", "project", "workspace", "message", "change_ref"):
            if getattr(base, attr) is None and getattr(run, attr) is not None:
                setattr(base, attr, getattr(run, attr))
        if base.is_hosted_runner is None:
            base.is_hosted_runner = run.is_hosted_runner
        base.phases = base.phases or run.phases
        base.identities = sorted(set(base.identities) | set(run.identities))
        base.attributes = {**run.attributes, **base.attributes}
    return list(merged.values())


class Correlator:
    def __init__(self, cfg: dict, inventory: IdentityInventory, changes: ChangeRecords, run_index: RunIndex,
                 iocs: IOCSet):
        self.cfg = cfg
        self.inventory = inventory
        self.changes = changes
        self.runs = run_index
        self.iocs = iocs
        self.require_change = cfg["correlation"].get("require_change_for_routine", True)
        sus = cfg["hcp_terraform"].get("suspension") or {}
        self.sus_start = parse_ts(sus["start"]) if sus.get("start") else None
        self.sus_end = parse_ts(sus["end"]) if sus.get("end") else None
        self.hcpt_host = cfg["hcp_terraform"].get("hostname", "app.terraform.io")
        self.sessions: dict[str, Session] = {}

    # ------------------------------------------------------------------ public
    def run(self, events: list[UnifiedEvent]) -> list[UnifiedEvent]:
        events.sort(key=lambda e: e.event_time)
        for ev in events:
            self._identify(ev)
        for ev in events:
            if self._is_federation(ev):
                self._attribute_federation(ev)
        for ev in events:
            if not self._is_federation(ev):
                self._attribute_call(ev)
            self._contexts(ev)
        return events

    # ------------------------------------------------------------------ identity
    def _identify(self, ev: UnifiedEvent) -> None:
        ident = self.inventory.match_principal(ev)
        target = self.inventory.match_target(ev)
        if target:
            ev.target_identity_key = target.key
        federated_actor = ev.principal_type == "federated_workload" or (
            ev.source_system == "gcp_audit" and ev.operation in GCP_TOKEN_OPS and ev.federated_subject)
        if ident is None and target is not None and federated_actor:
            ident = target  # the federated workload is acting as the role or service account it assumes
        if ident is not None:
            ev.identity_key = ident.key
            ev.principal_class = "automation"
        elif ev.principal_type in ("human", "federated_user"):
            ev.principal_class = "human"
        else:
            ev.principal_class = "unknown"

    def _is_federation(self, ev: UnifiedEvent) -> bool:
        if (ev.source_system, ev.operation) in FEDERATION_OPS:
            return True
        if ev.source_system == "entra_signin" and ev.principal_type in ("service_principal", "managed_identity"):
            return True
        return ev.source_system == "gcp_audit" and ev.operation in GCP_TOKEN_OPS

    # ------------------------------------------------------------------ attribution
    def _attribute_federation(self, ev: UnifiedEvent) -> None:
        identity = self.inventory.get(ev.identity_key) or self.inventory.get(ev.target_identity_key)
        if identity is None:
            ev.attribution = Attribution.NOT_APPLICABLE
            return
        subject = parse_subject(ev.federated_subject)
        self._decide(ev, identity, subject, ev.event_time, widen=None)
        key = ev.attributes.get("issued_session_key") or (ev.session_id if ev.source_system == "entra_signin" else None)
        if key and ev.result == "success":
            expires = try_parse(ev.attributes.get("session_expiration")) or (ev.event_time + self.runs.session)
            self.sessions[key] = Session(key=key, identity_key=identity.key, start=ev.event_time, expires=expires,
                                         issuer=ev.federated_issuer, subject=ev.federated_subject,
                                         federation_event=ev, attribution=ev.attribution,
                                         basis=list(ev.attribution_basis), run_id=ev.terraform_run_id or ev.ci_run_id,
                                         change_ref=ev.change_ref)

    def _attribute_call(self, ev: UnifiedEvent) -> None:
        identity = self.inventory.get(ev.identity_key)
        if identity is None:
            self._attribute_non_automation(ev)
            return
        session = self.sessions.get(ev.session_id or "")
        if session and session.start <= ev.event_time <= session.expires + self.runs.tolerance:
            ev.attribution = session.attribution
            ev.attribution_basis = [f"inherits session {session.key} opened {session.start.isoformat()}"] + session.basis
            ev.terraform_run_id = session.run_id if session.run_id and session.run_id.startswith("run-") else None
            ev.ci_run_id = session.run_id if session.run_id and not session.run_id.startswith("run-") else None
            ev.change_ref = session.change_ref
            if session.federation_event is not None:
                ev.federated_subject = ev.federated_subject or session.subject
                ev.federated_issuer = ev.federated_issuer or session.issuer
            return
        subject = parse_subject(ev.federated_subject)
        self._decide(ev, identity, subject, ev.event_time, widen=self.runs.session)
        if subject is None:
            ev.attribution_basis.append("matched on identity and time window only (no session or subject link)")

    def _decide(self, ev: UnifiedEvent, identity: Identity, subject: dict | None, when: datetime,
                widen: timedelta | None) -> None:
        runs = self.runs.candidates(identity, when, subject, widen)
        if runs:
            run = runs[0]
            if run.platform == "hcp_terraform":
                ev.terraform_run_id = run.run_id
            else:
                ev.ci_run_id = run.run_id
            ev.commit_sha = run.commit_sha
            change = None
            if run.change_ref:
                change = next((c for c in self.changes.records if c.change_id == run.change_ref
                               and c.state in self.changes.approved_states and c.covers_time(when)), None)
            change = change or self.changes.covering(when, identity.key, ev.principal_id, ev.scope, run.workspace, run.repo)
            basis = [f"run {run.platform}:{run.run_id} active at {when.isoformat()}"]
            if subject:
                basis.append(f"subject {ev.federated_subject} matches run")
            if change:
                ev.change_ref = change.change_id
                ev.attribution = Attribution.ATTRIBUTED_APPROVED
                basis.append(f"change {change.change_id} ({change.change_type}) covers identity and time")
            elif self.require_change:
                ev.attribution = Attribution.ATTRIBUTED_NO_CHANGE
                basis.append("no covering change record")
            else:
                ev.attribution = Attribution.ATTRIBUTED_APPROVED
                basis.append("run attribution accepted without change record (require_change_for_routine=false)")
                ev.attributes["no_change_record"] = True
            ev.attribution_basis = basis
            return
        change = self.changes.covering(when, identity.key, ev.principal_id, ev.scope)
        if change and change.change_type == "emergency":
            ev.attribution = Attribution.ATTRIBUTED_APPROVED
            ev.change_ref = change.change_id
            ev.attribution_basis = [f"no run; emergency change {change.change_id} covers identity and time"]
            return
        if self.runs.covered(identity, when):
            ev.attribution = Attribution.UNATTRIBUTED
            ev.attribution_basis = ["no run inside tolerance; run history complete for this identity's sources"]
        else:
            ev.attribution = Attribution.INSUFFICIENT_EVIDENCE
            ev.attribution_basis = ["no run found, but run history coverage is incomplete for this identity"]

    def _attribute_non_automation(self, ev: UnifiedEvent) -> None:
        change = self.changes.covering(ev.event_time, None, ev.principal_id, ev.scope)
        if change:
            ev.attribution = Attribution.ATTRIBUTED_APPROVED
            ev.change_ref = change.change_id
            ev.attribution_basis = [f"change {change.change_id} names this principal and scope"]
        else:
            ev.attribution = Attribution.NOT_APPLICABLE

    # ------------------------------------------------------------------ contexts for rules
    def _contexts(self, ev: UnifiedEvent) -> None:
        ident = self.inventory.get(ev.identity_key)
        target = self.inventory.get(ev.target_identity_key)
        c = ev.contexts
        c["no_run"] = ev.attribution == Attribution.UNATTRIBUTED
        federation = self._is_federation(ev)
        if ident:
            # Token exchanges are made by the platform (HCP Terraform, GitHub), not by the identity's own
            # client, so network and client checks apply to the calls that follow, not to the exchange.
            c["unexpected_ip"] = (not federation) and ident.ip_allowed(ev.source_ip) is False
            c["unexpected_region"] = ident.region_allowed(ev.region) is False
            c["unexpected_user_agent"] = (not federation) and ident.user_agent_allowed(ev.user_agent) is False
            c["outside_window"] = ident.in_window(ev.event_time) is False
            # Federated sign-ins name their credential in FederatedCredentialId, not in the credential key ID.
            key_id = ev.attributes.get("federated_credential_id") or ev.attributes.get("credential_key_id")
            c["new_credential_key"] = bool(ident.known_key_ids and key_id and key_id not in ident.known_key_ids)
            c["unexpected_auth"] = (ident.credential == "oidc_federation" and ev.auth_mechanism in STATIC_MECHANISMS) \
                or c["new_credential_key"]
        subject_owner = target if target and target.allowed_subjects else ident
        if subject_owner and ev.federated_subject:
            c["unexpected_subject"] = subject_owner.subject_allowed(ev.federated_subject) is False
        if target and ev.operation == "AssumeRole":
            c["unexpected_caller"] = target.caller_allowed(ev.attributes.get("caller_arn") or ev.principal_id) is False
        dispatchers = self.cfg["github"].get("allowed_dispatchers") or []
        if ev.source_system == "github_audit" and dispatchers:
            c["unexpected_caller"] = ev.principal_id not in dispatchers
        if ev.operation == "workflows.prepared_workflow_job":
            c["unexpected_runner"] = self._unexpected_runner(ev)
        c["suspension"] = self._in_suspension(ev, ident or target)
        hits = self.iocs.match_event(ev)
        c["ioc"] = [h for h in hits if h.get("strength") == "strong"]
        c["ioc_weak"] = [h for h in hits if h.get("strength") == "weak"]
        c["non_protected_ref"] = bool(ev.attributes.get("non_protected_ref"))

    def _unexpected_runner(self, ev: UnifiedEvent) -> bool:
        allowed_map = self.cfg["github"].get("allowed_runner_groups") or {}
        repo = ev.target_resource or ""
        for pattern, groups in allowed_map.items():
            if fnmatch.fnmatch(repo, pattern):
                group = ev.attributes.get("runner_group_name")
                if ev.attributes.get("is_hosted_runner") and "github-hosted" in groups:
                    return False
                return group not in groups
        return False

    def _in_suspension(self, ev: UnifiedEvent, identity: Identity | None) -> bool:
        session = self.sessions.get(ev.session_id or "")
        when = session.start if session and not self._is_federation(ev) else ev.event_time
        if self.sus_start is None or when < self.sus_start:
            return False
        if self.sus_end and when > self.sus_end:
            return False
        if ev.federated_issuer and self.hcpt_host in ev.federated_issuer:
            return True
        if parse_subject(ev.federated_subject or "") and (ev.federated_subject or "").startswith("organization:"):
            return True
        return bool(identity and identity.issuer and self.hcpt_host in identity.issuer and ev.provider != "github"
                    and ev.auth_mechanism in (None, "oidc_federation", "assumed_role"))
