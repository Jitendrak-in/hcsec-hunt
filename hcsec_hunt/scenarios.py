"""Correlation-level findings (Scenarios A, D, J and the NHI and HCP Terraform checks) and telemetry gaps."""
from __future__ import annotations

import fnmatch
import hashlib
from collections import defaultdict
from datetime import datetime, timedelta

from .baseline import IdentityInventory
from .correlate import GCP_TOKEN_OPS, RunIndex, parse_subject
from .normalize.context import NormalizeContext
from .privacy import Pseudonymizer
from .rules.engine import ANOMALY_CONTEXTS, Rule
from .schema import Attribution, Finding, FindingClass, RunRecord, UnifiedEvent
from .timeutil import hour_bucket, parse_ts

WRITE_HINTS = ("create", "put", "update", "attach", "delete", "set", "add", "write", "modify", "authorize",
               "run", "invoke", "stop", "disable", "regenerate", "import", "upload")


class ScenarioBuilder:
    def __init__(self, cfg: dict, rules: dict[str, Rule], inventory: IdentityInventory, run_index: RunIndex,
                 pseudo: Pseudonymizer, nctx: NormalizeContext, lineage_of):
        self.cfg = cfg
        self.rules = rules
        self.inventory = inventory
        self.runs = run_index
        self.pseudo = pseudo
        self.nctx = nctx
        self.lineage_of = lineage_of
        self.window_start = parse_ts(cfg["window"]["start"])

    # ------------------------------------------------------------------ helpers
    def _make(self, rule_id: str, key: str, evs: list[UnifiedEvent], klass: FindingClass, confidence: str,
              reasons: list[str], limits: list[str] | None = None, severity: str | None = None,
              runs: list[RunRecord] | None = None, extra_evidence: list[dict] | None = None) -> Finding:
        rule = self.rules[rule_id]
        evs = sorted(evs, key=lambda e: e.event_time)
        head = evs[0] if evs else None
        times = [e.event_time for e in evs] + [r.start for r in runs or []]
        evidence = [e.evidence_ref() for e in evs[:50]]
        for run in runs or []:
            evidence.append({"record_id": f"{run.platform}:{run.run_id}", "source_system": f"{run.platform}_runs",
                             **({"file": run.raw_ref.file, "index": run.raw_ref.index, "sha256": run.raw_ref.sha256}
                                if run.raw_ref else {})})
        evidence.extend(extra_evidence or [])
        return Finding(
            finding_id=f"{rule_id}-{hashlib.sha1((rule_id + '|' + key).encode()).hexdigest()[:10]}",
            rule_id=rule_id, title=rule.title, severity=severity or rule.severity, classification=klass,
            confidence=confidence, workstream=rule.workstream, scenarios=list(rule.scenarios or []),
            attack=list(rule.attack or []), first_seen=min(times) if times else None,
            last_seen=max(times) if times else None, provider=head.provider if head else (runs[0].platform if runs else None),
            scope=head.scope if head else None,
            principal=self.pseudo.principal(head.principal_id, head.principal_class) if head else None,
            identity_key=(head.identity_key or head.target_identity_key) if head else None,
            operation=head.operation if head and len({e.operation for e in evs}) == 1 else (
                f"{len({e.operation for e in evs})} operations" if evs else None),
            target=head.target_resource if head else None,
            source_ip=self.pseudo.ip(head.source_ip, head.principal_class) if head else None,
            user_agent=head.user_agent if head else None,
            attribution=head.attribution.value if head else None,
            reasons=reasons, limitations=limits or [], evidence=evidence,
            event_count=len(evs) + len(runs or []), lineage=self.lineage_of(head) if head else None,
        )

    # ------------------------------------------------------------------ Scenario A summary
    def unattributed_sessions(self, events: list[UnifiedEvent]) -> list[Finding]:
        groups: dict[tuple, list[UnifiedEvent]] = defaultdict(list)
        for ev in events:
            if ev.principal_class == "automation" and ev.attribution == Attribution.UNATTRIBUTED:
                groups[(ev.identity_key, ev.session_id or hour_bucket(ev.event_time))].append(ev)
        out = []
        for (identity, session), evs in groups.items():
            ops = sorted({f"{e.service}:{e.operation}" if e.service else e.operation for e in evs})
            writes = [o for o in ops if any(h in o.split(":")[-1].lower() for h in WRITE_HINTS)]
            signals = sorted({a for e in evs for a in ANOMALY_CONTEXTS if e.contexts.get(a)})
            ioc = any(e.contexts.get("ioc") for e in evs)
            reasons = [f"{len(evs)} call(s) by {identity} in session {session} with no run inside tolerance",
                       f"{len(ops)} distinct operation(s); {len(writes)} mutating: {', '.join(writes[:8])}"]
            reasons += [ANOMALY_CONTEXTS[s] for s in signals]
            severity = "critical" if (ioc or "suspension" in signals) else ("high" if writes else "medium")
            confidence = "high" if (signals or ioc) else "medium"
            out.append(self._make("XC-A-001", f"{identity}|{session}", evs, FindingClass.SUSPICIOUS, confidence,
                                  reasons, severity=severity))
        return out

    # ------------------------------------------------------------------ Scenario D
    def unprotected_branch_tokens(self, events: list[UnifiedEvent], runs: list[RunRecord]) -> list[Finding]:
        by_session: dict[str, list[UnifiedEvent]] = defaultdict(list)
        for ev in events:
            if ev.session_id:
                by_session[ev.session_id].append(ev)
        out = []
        session_span = self.runs.session
        for ev in events:
            is_exchange = bool(ev.attributes.get("issued_session_key")) or ev.operation in GCP_TOKEN_OPS \
                or ev.operation == "AssumeRoleWithOIDC"
            if not is_exchange:
                continue  # calls inside a session are attached to their token exchange below
            parsed = parse_subject(ev.federated_subject)
            if not parsed or parsed["platform"] != "github_actions" or not parsed.get("branch"):
                continue
            if self.nctx.ref_is_protected(parsed["ref"]) or ev.result != "success":
                continue
            session_key = ev.attributes.get("issued_session_key")
            if session_key:
                calls = [c for c in by_session.get(session_key, []) if c is not ev]
            else:
                calls = [c for c in events if c is not ev and c.federated_subject == ev.federated_subject
                         and c.operation not in GCP_TOKEN_OPS and ev.event_time <= c.event_time <= ev.event_time + session_span]
            matching_runs = [r for r in runs if r.platform == "github_actions"
                             and (r.repo or "").lower() == parsed["repo"].lower() and r.branch == parsed["branch"]]
            reasons = [f"token for {parsed['repo']} on unprotected branch {parsed['branch']} exchanged for cloud credentials",
                       f"{len(calls)} call(s) made with the issued session"]
            severity = "critical" if calls else "high"
            out.append(self._make("XC-D-001", f"{ev.record_id}", [ev] + calls, FindingClass.SUSPICIOUS, "high",
                                  reasons, severity=severity, runs=matching_runs[:5]))
        return out

    # ------------------------------------------------------------------ HCP Terraform run checks
    def hcp_terraform_runs(self, runs: list[RunRecord]) -> list[Finding]:
        out = []
        sus = self.cfg["hcp_terraform"].get("suspension") or {}
        sus_start = parse_ts(sus["start"]) if sus.get("start") else None
        sus_end = parse_ts(sus["end"]) if sus.get("end") else None
        expected_sources = self.cfg.get("hcp_terraform_baseline", {}).get("expected_run_sources") or {}
        expected_creators = self.cfg.get("hcp_terraform_baseline", {}).get("expected_run_creators") or {}
        for run in runs:
            if run.platform != "hcp_terraform":
                continue
            if sus_start and run.start >= sus_start and (sus_end is None or run.start <= sus_end):
                out.append(self._make("TFC-RUN-002", run.run_id, [], FindingClass.SUSPICIOUS, "high",
                                      [f"run {run.run_id} in {run.workspace} created {run.start.isoformat()}, "
                                       "inside the suspension window"], runs=[run]))
            for pattern, sources in expected_sources.items():
                if fnmatch.fnmatch(run.workspace or "", pattern) and run.source and run.source not in sources:
                    out.append(self._make("TFC-RUN-001", f"src|{run.run_id}", [], FindingClass.SUSPICIOUS, "medium",
                                          [f"run source {run.source} not in expected {sources} for {run.workspace}"],
                                          runs=[run]))
            for pattern, creators in expected_creators.items():
                if fnmatch.fnmatch(run.workspace or "", pattern) and run.created_by and run.created_by not in creators:
                    out.append(self._make("TFC-RUN-001", f"by|{run.run_id}", [], FindingClass.SUSPICIOUS, "medium",
                                          [f"run created by {run.created_by}, not an expected creator for {run.workspace}"],
                                          runs=[run]))
        return out

    # ------------------------------------------------------------------ CI checks
    def ci_runs(self, events: list[UnifiedEvent], runs: list[RunRecord],
                default_workflows: dict[str, list[str]] | None = None) -> list[Finding]:
        out = []
        calls_by_run: dict[str, list[UnifiedEvent]] = defaultdict(list)
        tolerance = self.runs.tolerance
        gh_runs = [r for r in runs if r.platform == "github_actions" and r.repo and r.branch]
        for ev in events:
            for run_id in (ev.ci_run_id, ev.terraform_run_id):
                if run_id:
                    calls_by_run[run_id].append(ev)
            parsed = parse_subject(ev.federated_subject)
            if parsed and parsed["platform"] == "github_actions" and parsed.get("branch") and not ev.ci_run_id:
                for run in gh_runs:  # runs the identity does not approve are linked through the token subject
                    end = run.end or (run.start + self.runs.session)
                    if (run.repo.lower() == parsed["repo"].lower() and run.branch == parsed["branch"]
                            and run.start - tolerance <= ev.event_time <= end + self.runs.session):
                        calls_by_run[run.run_id].append(ev)
        for run in runs:
            if run.platform == "hcp_terraform" or not run.branch:
                continue
            calls = calls_by_run.get(run.run_id, [])
            protected = self.nctx.ref_is_protected(run.branch)
            if calls and protected is False and not self.nctx.excluded_bot_branch(run.branch):
                out.append(self._make("CI-PIPE-001", run.run_id, calls, FindingClass.SUSPICIOUS, "medium",
                                      [f"{run.platform} run {run.run_id} on branch {run.branch} made {len(calls)} cloud call(s)"],
                                      runs=[run]))
            if default_workflows and run.platform == "github_actions" and run.repo and run.workflow_path:
                known = default_workflows.get(run.repo) or default_workflows.get(run.repo.lower())
                path = run.workflow_path.split("@")[0]
                if known is not None and path not in known:
                    severity = "high" if calls else "medium"
                    out.append(self._make("CI-PIPE-002", run.run_id, calls, FindingClass.SUSPICIOUS,
                                          "high" if calls else "medium",
                                          [f"workflow {path} is not on the default branch of {run.repo}",
                                           f"run on branch {run.branch} made {len(calls)} cloud call(s)"],
                                          severity=severity, runs=[run]))
        return out

    # ------------------------------------------------------------------ NHI checks
    def nhi(self, events: list[UnifiedEvent]) -> list[Finding]:
        out = []
        by_identity: dict[str, list[UnifiedEvent]] = defaultdict(list)
        for ev in events:
            if ev.identity_key and ev.principal_class == "automation":
                by_identity[ev.identity_key].append(ev)
        period = self.cfg["baseline"].get("baseline_period") or {}
        if period.get("start") and period.get("end"):
            b_start, b_end = parse_ts(period["start"]), parse_ts(period["end"])
            providers_with_baseline = {e.provider for e in events if b_start <= e.event_time <= b_end}
            for key, evs in by_identity.items():
                ident = self.inventory.get(key)
                in_base = [e for e in evs if b_start <= e.event_time <= b_end]
                in_window = [e for e in evs if e.event_time >= self.window_start]
                if ident and not in_base and in_window and evs[0].provider in providers_with_baseline:
                    out.append(self._make("NHI-004", key, in_window[:20], FindingClass.SUSPICIOUS, "medium",
                                          [f"no activity between {b_start.date()} and {b_end.date()}; "
                                           f"{len(in_window)} event(s) in the window"]))
        for key, evs in by_identity.items():
            mechanisms = sorted({e.auth_mechanism for e in evs if e.auth_mechanism})
            if len(mechanisms) >= 2:
                sample = [next(e for e in evs if e.auth_mechanism == m) for m in mechanisms]
                out.append(self._make("NHI-005", key, sample, FindingClass.SUSPICIOUS, "medium",
                                      [f"authentication paths seen: {', '.join(mechanisms)}"]))
        return out

    # ------------------------------------------------------------------ Scenario J
    def cross_cloud(self, findings: list[Finding]) -> list[Finding]:
        window = timedelta(hours=self.cfg["correlation"].get("cross_cloud_window_hours", 6))
        out = []
        suspicious = [f for f in findings if f.classification == FindingClass.SUSPICIOUS and f.first_seen]
        for attr, rule_id in (("lineage", "XC-J-001"), ("source_ip", "XC-J-002")):
            groups: dict[str, list[Finding]] = defaultdict(list)
            for f in suspicious:
                value = getattr(f, attr)
                if value and f.rule_id not in ("XC-J-001", "XC-J-002"):
                    groups[value].append(f)
            for value, group in groups.items():
                group.sort(key=lambda f: f.first_seen)
                for i, anchor in enumerate(group):
                    near = [f for f in group[i:] if f.first_seen - anchor.first_seen <= window]
                    providers = {_family(f.provider) for f in near}
                    if len(providers) >= 2:
                        reasons = [f"{attr} {value} shared by suspicious findings in {', '.join(sorted(providers))} "
                                   f"within {window}", "linked findings: " + ", ".join(f.finding_id for f in near[:10])]
                        finding = self._make(rule_id, f"{value}|{anchor.finding_id}", [], FindingClass.SUSPICIOUS,
                                             "high" if rule_id == "XC-J-001" else "medium", reasons,
                                             extra_evidence=[{"finding_id": f.finding_id} for f in near[:20]])
                        finding.first_seen, finding.last_seen = near[0].first_seen, near[-1].last_seen
                        finding.lineage = value if attr == "lineage" else None
                        finding.provider = "multi"
                        out.append(finding)
                        break
        return out


def _family(provider: str | None) -> str:
    return {"entra": "azure"}.get(provider or "", provider or "unknown")


# ---------------------------------------------------------------------- telemetry gaps
def telemetry_gaps(cfg: dict, rules: dict[str, Rule], events: list[UnifiedEvent], inventory: IdentityInventory,
                   run_index: RunIndex, collection_log: list[dict], residency_skips: dict[str, int],
                   window: tuple[datetime, datetime], make) -> list[Finding]:
    out: list[Finding] = []
    scopes_seen = {(e.provider, e.scope) for e in events}
    mapping = {"aws_accounts": "aws", "azure_subscriptions": "azure", "gcp_projects": "gcp", "alibaba_accounts": "alibaba"}
    for cfg_key, provider in mapping.items():
        for scope in cfg["managed_scopes"].get(cfg_key, []) or []:
            if (provider, str(scope)) not in scopes_seen:
                out.append(make("GAP-001", f"{provider}|{scope}",
                                [f"no {provider} audit events loaded for in-scope {scope} between "
                                 f"{window[0].date()} and {window[1].date()}"]))
    for ident in inventory.identities:
        if not ident.run_sources:
            out.append(make("GAP-002", ident.key, [f"{ident.key} has no run_sources in the inventory; Scenario A cannot be evaluated"]))
            continue
        checkpoints = [window[0], window[1]]
        if not all(run_index.covered(ident, t) for t in checkpoints):
            out.append(make("GAP-002", ident.key, [f"run history for {ident.key} does not cover {window[0].date()} to "
                                                   f"{window[1].date()}; unattributed calls are reported as gaps"]))
    services = {(e.provider, (e.service or "").lower(), e.operation) for e in events}
    if cfg["state_backends"].get("aws_s3") and not any(p == "aws" and s == "s3.amazonaws.com" and o in ("GetObject", "PutObject")
                                                      for p, s, o in services):
        out.append(make("GAP-003", "aws_s3_data", ["no S3 data events for state buckets; state access is unobservable"]))
    if cfg["state_backends"].get("gcs") and not any(p == "gcp" and o.startswith("storage.objects.") for p, s, o in services):
        out.append(make("GAP-003", "gcs_data", ["no Cloud Storage Data Access logs for state buckets"]))
    gcp_events = [e for e in events if e.provider == "gcp"]
    if gcp_events and not any(e.attributes.get("log_type") == "data_access" for e in gcp_events):
        out.append(make("GAP-003", "gcp_data_access", ["no Data Access audit logs loaded; impersonation (GCP-IMP-*) and "
                                                       "secret access (GCP-SEC-001) cannot be assessed"]))
    if any(e.provider == "azure" for e in events) and not any(e.source_system == "azure_keyvault" for e in events):
        out.append(make("GAP-003", "azure_keyvault", ["no Key Vault diagnostic logs loaded; AZ-KV-002 cannot be assessed"]))
    if any(e.provider == "azure" for e in events) and not any(e.source_system == "entra_signin" for e in events):
        out.append(make("GAP-003", "entra_signin", ["no Entra service-principal sign-in logs loaded; Azure session "
                                                    "attribution falls back to time windows"]))
    gh = [e for e in events if e.provider == "github"]
    if gh and not any(e.source_ip for e in gh):
        out.append(make("GAP-003", "github_actor_ip", ["GitHub events carry no actor_ip; enable IP disclosure for "
                                                       "the enterprise or organization to assess IP-based rules"]))
    if not any(e.provider == "hcp_terraform" for e in events):
        out.append(make("GAP-003", "hcp_terraform_audit", ["no HCP Terraform audit trail loaded (service suspended, "
                                                           "edition without audit trails, or not yet collected)"]))
    for entry in collection_log:
        status = entry.get("status")
        if entry.get("type") == "error" or (isinstance(status, int) and status >= 400) or entry.get("truncated"):
            out.append(make("GAP-004", f"{entry.get('ts')}|{entry.get('action')}|{entry.get('target')}",
                            [f"{entry.get('collector')} {entry.get('action')} {entry.get('target')}: "
                             f"status {status} {entry.get('error') or ''}".strip()]))
    for region, count in sorted(residency_skips.items()):
        out.append(make("GAP-005", region, [f"{count} event(s) from {region} skipped: process them in region"]))
    return out
