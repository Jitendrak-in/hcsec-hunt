"""Offline analysis: evidence and imports in, findings and reports out. Never calls a platform API."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .baseline import ChangeRecords, IdentityInventory
from .config import window_bounds
from .correlate import Correlator, RunIndex
from .evidence import EvidenceStore
from .iocs import IOCSet
from .normalize import LoadResult, dedupe, load_file
from .normalize.context import NormalizeContext
from .normalize.github import runs_from_audit
from .privacy import Pseudonymizer, ResidencyGuard
from .report import (write_events, write_exec_summary, write_findings, write_gaps, write_identity_inventory,
                     write_timeline)
from .rules.engine import RuleEngine, lineage_for, load_catalog
from .scanners import review_file, review_inventory, scan_state_file
from .scenarios import ScenarioBuilder, telemetry_gaps
from .schema import Finding, FindingClass
from .score import score


@dataclass
class AnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    events: list = field(default_factory=list)
    runs: list = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


def analyze(cfg: dict, inputs: list[tuple[str, str | None]], evidence_dir: str | None = None,
            out_dir: str | None = None, exposure_inputs: dict[str, list[str]] | None = None,
            default_workflows: dict[str, list[str]] | None = None) -> AnalysisResult:
    nctx = NormalizeContext.from_config(cfg)
    pseudo = Pseudonymizer.from_config(cfg["privacy"])
    residency = ResidencyGuard(cfg["residency"]["run_location"])
    inventory = IdentityInventory.load(cfg["baseline"].get("identities"))
    changes = ChangeRecords.load(cfg["baseline"].get("change_records"), cfg["correlation"]["approved_change_states"])
    iocs = IOCSet.load(cfg["iocs"].get("file"), cfg["iocs"].get("include_third_party", True))
    rules = load_catalog()
    rule_map = {r.id: r for r in rules}

    loaded = LoadResult()
    collection_log: list[dict] = []
    files = list(inputs)
    if evidence_dir:
        store = EvidenceStore(evidence_dir, cfg["case_id"])
        collection_log = store.collection_log()
        for entry in store.manifest():
            if not entry.get("params", {}).get("inventory"):
                files.append((str(Path(evidence_dir) / entry["file"]), entry.get("params", {}).get("normalize_as")))
    for path, source in files:
        loaded.extend(load_file(path, nctx, source, cfg.get("change_ref_pattern")))

    events, cross_file_dupes = dedupe(loaded.events)
    residency_skips: dict[str, int] = {}
    kept = []
    for ev in events:
        if residency.allow_event(ev.provider, ev.region):
            kept.append(ev)
        else:
            residency_skips[ev.region] = residency_skips.get(ev.region, 0) + 1
    events = kept

    runs = loaded.runs + runs_from_audit(events)
    coverage = [c for c in collection_log if c.get("type") == "coverage"] + list(cfg["baseline"].get("run_history_coverage") or [])
    run_index = RunIndex(runs, cfg["correlation"]["run_tolerance_minutes"], cfg["correlation"]["session_default_minutes"],
                         coverage)
    Correlator(cfg, inventory, changes, run_index, iocs).run(events)

    start, end = window_bounds(cfg)
    in_window = [e for e in events if start <= e.event_time <= end]
    lineage_of = lineage_for(inventory)
    engine = RuleEngine(rules, cfg, pseudo, lineage_of)
    findings = engine.evaluate(in_window)

    builder = ScenarioBuilder(cfg, rule_map, inventory, run_index, pseudo, nctx, lineage_of)
    findings += builder.unattributed_sessions(in_window)
    findings += builder.unprotected_branch_tokens(in_window, run_index.runs)
    findings += builder.hcp_terraform_runs(run_index.runs)
    findings += builder.ci_runs(in_window, run_index.runs, default_workflows)
    findings += builder.nhi(events)
    findings += exposure_findings(exposure_inputs or {}, rule_map, cfg)
    findings += builder.cross_cloud(findings)

    def make_gap(rule_id: str, key: str, reasons: list[str]) -> Finding:
        rule = rule_map[rule_id]
        return Finding(finding_id=f"{rule_id}-{hashlib.sha1(key.encode()).hexdigest()[:10]}", rule_id=rule_id,
                       title=rule.title, severity=rule.severity, classification=FindingClass.TELEMETRY_GAP,
                       confidence="high", workstream=rule.workstream, scenarios=list(rule.scenarios or []),
                       attack=[], reasons=reasons, event_count=0)

    findings += telemetry_gaps(cfg, rule_map, events, inventory, run_index, collection_log, residency_skips,
                               (start, end), make_gap)
    for finding in findings:
        score(finding, inventory, cfg.get("asset_criticality") or [])

    stats = {"events": len(events), "events_in_window": len(in_window), "runs": len(run_index.runs),
             "skipped": loaded.skipped, "errors": len(loaded.errors), "duplicates": loaded.duplicates + cross_file_dupes,
             "residency_skipped": sum(residency_skips.values()), "source_counts": loaded.source_counts,
             "findings": len(findings)}
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        write_findings(findings, out)
        write_timeline(findings, out)
        write_identity_inventory(inventory, events, findings, out)
        write_gaps(findings, out)
        write_exec_summary(findings, events, cfg, stats, out)
        write_events(events, out, pseudo)
        (out / "load_errors.json").write_text(json.dumps(loaded.errors, indent=1), encoding="utf-8")
        (out / "stats.json").write_text(json.dumps(stats, indent=1), encoding="utf-8")
        if evidence_dir:
            EvidenceStore(evidence_dir, cfg["case_id"]).export_manifest_csv(out / "evidence_manifest.csv")
    return AnalysisResult(findings=findings, events=events, runs=run_index.runs, stats=stats)


def exposure_findings(inputs: dict[str, list[str]], rule_map: dict, cfg: dict) -> list[Finding]:
    """Turn scanner output into Unverified exposure findings (state secrets, stored credentials, wide trust)."""
    out: list[Finding] = []

    def add(rule_id: str, key: str, severity: str, detail: str, extra: dict) -> None:
        rule = rule_map[rule_id]
        out.append(Finding(
            finding_id=f"{rule_id}-{hashlib.sha1(key.encode()).hexdigest()[:10]}", rule_id=rule_id, title=rule.title,
            severity=severity, classification=FindingClass.UNVERIFIED_EXPOSURE, confidence="high",
            workstream=rule.workstream, scenarios=list(rule.scenarios or []), attack=list(rule.attack or []),
            provider=rule.platform, target=extra.get("resource") or extra.get("address") or extra.get("workspace"),
            reasons=[detail], evidence=[{k: v for k, v in extra.items() if k != "detail"}], event_count=0))

    for path in inputs.get("tfc_inventory", []):
        review = review_inventory(path)
        for row in review["findings"]:
            add("NHI-001", f"{row['workspace']}|{row['key']}", row["severity"], row["detail"], row)
    for path in inputs.get("state", []):
        for row in scan_state_file(path):
            add("NHI-002", f"{row['file']}|{row['address']}|{row['attribute']}", "high" if row["confidence"] == "high"
                else "medium", f"{row['address']}: {row['attribute']} ({row['reason']})", row)
    for path in inputs.get("trust", []):
        for row in review_file(path, cfg["hcp_terraform"].get("hostname", "app.terraform.io")):
            add("NHI-003", f"{row.get('resource')}|{row['detail']}", row["severity"], row["detail"], row)
    for path in inputs.get("repo_scan", []):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for row in data.get("findings", []):
            rule_id = row["rule_id"]
            if rule_id in rule_map:
                add(rule_id, f"{data.get('repo')}|{row.get('file')}|{row.get('detail')}", row.get("severity", "low"),
                    f"{data.get('repo')}/{row.get('file')}: {row.get('detail')}", row)
    return out
