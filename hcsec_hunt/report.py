"""Report writers: findings register, timeline, identity exposure inventory, telemetry gaps, evidence
manifest, executive summary and the threat-hunting matrix export."""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .baseline import IdentityInventory
from .rules.engine import Rule
from .schema import Finding, FindingClass, UnifiedEvent, dumps
from .timeutil import iso, now_utc

FINDING_COLUMNS = ["finding_id", "priority", "risk_score", "classification", "confidence", "severity", "rule_id",
                   "title", "workstream", "scenarios", "attack", "first_seen", "last_seen", "provider", "scope",
                   "identity_key", "principal", "operation", "target", "source_ip", "user_agent", "attribution",
                   "event_count", "lineage", "reasons", "limitations", "evidence", "score_factors"]
MATRIX_COLUMNS = ["id", "workstream", "platform", "title", "scenarios", "attack", "severity", "kind", "principal",
                  "log_source", "event_names", "logic", "key_fields", "expected_evidence", "false_positives",
                  "escalation", "telemetry", "queries", "basis"]
PROVIDERS = ["aws", "azure", "entra", "gcp", "alibaba", "github", "hcp_terraform"]


def _cell(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return "; ".join(json.dumps(v, sort_keys=True) if isinstance(v, dict) else str(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return value


def write_findings(findings: list[Finding], out_dir: Path) -> None:
    rows = [f.to_dict() for f in sorted(findings, key=lambda f: (-f.risk_score, f.first_seen or now_utc()))]
    (out_dir / "findings_register.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    with open(out_dir / "findings_register.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FINDING_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _cell(row.get(k)) for k in FINDING_COLUMNS})


def write_timeline(findings: list[Finding], out_dir: Path) -> None:
    rows = sorted((f for f in findings if f.first_seen), key=lambda f: f.first_seen)
    with open(out_dir / "timeline.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["time_utc", "last_seen_utc", "finding_id", "priority", "classification", "provider",
                         "identity_key", "operation", "title"])
        for f in rows:
            writer.writerow([iso(f.first_seen), iso(f.last_seen), f.finding_id, f.priority, f.classification.value,
                             f.provider, f.identity_key, f.operation, f.title])


def write_identity_inventory(inventory: IdentityInventory, events: list[UnifiedEvent], findings: list[Finding],
                             out_dir: Path) -> None:
    by_identity: dict[str, list[UnifiedEvent]] = defaultdict(list)
    for ev in events:
        if ev.identity_key:
            by_identity[ev.identity_key].append(ev)
    finding_counts: dict[str, Counter] = defaultdict(Counter)
    new_creds: Counter = Counter()
    for f in findings:
        if f.identity_key:
            finding_counts[f.identity_key][f.classification.value] += 1
            if "F" in f.scenarios and f.classification == FindingClass.SUSPICIOUS:
                new_creds[f.identity_key] += 1
    with open(out_dir / "identity_exposure_inventory.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["identity_key", "platform", "owner", "privilege_tier", "credential", "issuer",
                         "held_in_hcp_terraform", "events_in_dataset", "first_seen", "last_seen", "auth_mechanisms",
                         "source_ips", "suspicious_findings", "legitimate_unusual", "telemetry_gaps",
                         "persistence_findings", "lineage"])
        for ident in inventory.identities:
            evs = sorted(by_identity.get(ident.key, []), key=lambda e: e.event_time)
            counts = finding_counts.get(ident.key, Counter())
            writer.writerow([
                ident.key, ident.platform, ident.owner, ident.privilege_tier, ident.credential, ident.issuer,
                ident.held_in_hcp_terraform, len(evs), iso(evs[0].event_time) if evs else "",
                iso(evs[-1].event_time) if evs else "",
                ";".join(sorted({e.auth_mechanism for e in evs if e.auth_mechanism})),
                ";".join(sorted({e.source_ip for e in evs if e.source_ip})[:20]),
                counts.get("suspicious", 0), counts.get("legitimate_unusual", 0), counts.get("telemetry_gap", 0),
                new_creds.get(ident.key, 0), ident.lineage or "",
            ])


def write_gaps(findings: list[Finding], out_dir: Path) -> None:
    gaps = [f for f in findings if f.classification == FindingClass.TELEMETRY_GAP]
    with open(out_dir / "telemetry_gaps.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["finding_id", "rule_id", "provider", "identity_key", "detail", "limitations", "event_count"])
        for f in gaps:
            writer.writerow([f.finding_id, f.rule_id, f.provider, f.identity_key, "; ".join(f.reasons),
                             "; ".join(f.limitations), f.event_count])


def provider_statements(findings: list[Finding], events: list[UnifiedEvent]) -> dict[str, str]:
    """Negative findings are worded by what the telemetry could support, never as proof of safety."""
    loaded = Counter(e.provider for e in events)
    statements = {}
    for provider in PROVIDERS:
        mine = [f for f in findings if f.provider == provider]
        suspicious = [f for f in mine if f.classification == FindingClass.SUSPICIOUS]
        gaps = [f for f in findings if f.classification == FindingClass.TELEMETRY_GAP
                and (f.provider in (provider, None) or provider in " ".join(f.reasons).lower())]
        if loaded.get(provider, 0) == 0:
            statements[provider] = "Not assessed: no telemetry loaded."
        elif suspicious:
            statements[provider] = f"{len(suspicious)} suspicious finding(s) require investigation."
        else:
            text = "No suspicious activity observed within available telemetry"
            statements[provider] = text + (f"; {len(gaps)} telemetry gap(s) limit this statement." if gaps else
                                           "; confirm scope coverage before relying on this statement.")
    return statements


def write_exec_summary(findings: list[Finding], events: list[UnifiedEvent], cfg: dict, stats: dict,
                       out_dir: Path) -> None:
    counts = Counter(f.classification.value for f in findings)
    priorities = Counter(f.priority for f in findings if f.classification == FindingClass.SUSPICIOUS)
    top = [f for f in sorted(findings, key=lambda f: -f.risk_score) if f.classification == FindingClass.SUSPICIOUS][:15]
    lines = [
        f"# {cfg['case_id']}: investigation summary",
        "",
        f"Generated {iso(now_utc())} by hcsec-hunt from {stats.get('events', 0)} normalized events and "
        f"{stats.get('runs', 0)} run records. Window {cfg['window']['start']} to {cfg['window'].get('end') or 'run date'}.",
        "",
        "Classifications are produced by rules and correlation. None of them is a confirmed compromise: that "
        "decision belongs to the incident lead, on two independent lines of evidence.",
        "",
        "## Counts",
        "",
        "| Class | Findings |",
        "| --- | --- |",
    ]
    for klass in FindingClass:
        lines.append(f"| {klass.value} | {counts.get(klass.value, 0)} |")
    lines += ["", "Suspicious findings by priority: " + ", ".join(f"{p} {priorities.get(p, 0)}" for p in ("P1", "P2", "P3", "P4")),
              "", "## Statement per platform", "", "| Platform | Statement |", "| --- | --- |"]
    for provider, text in provider_statements(findings, events).items():
        lines.append(f"| {provider} | {text} |")
    lines += ["", "## Highest-priority suspicious findings", "",
              "| Priority | Score | Finding | Identity | First seen | Why |", "| --- | --- | --- | --- | --- | --- |"]
    for f in top:
        why = (f.reasons[0] if f.reasons else "").replace("|", "/")[:140]
        lines.append(f"| {f.priority} | {f.risk_score} | {f.rule_id}: {f.title} | {f.identity_key or f.principal or ''} | "
                     f"{iso(f.first_seen) or ''} | {why} |")
    lines += ["", "## Data quality", "",
              f"- Records skipped as unrecognised: {stats.get('skipped', 0)}",
              f"- Malformed records: {stats.get('errors', 0)}",
              f"- Duplicate records removed: {stats.get('duplicates', 0)}",
              f"- Mainland-China events skipped for in-region processing: {stats.get('residency_skipped', 0)}",
              "", "See telemetry_gaps.csv for every limitation that bounds a negative statement."]
    (out_dir / "executive_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def export_matrix(rules: list[Rule], out_path: Path) -> Path:
    rows = []
    for rule in rules:
        spec = rule.spec
        match = spec.get("match") or {}
        names = match.get("operations") or ([match["operation_regex"]] if match.get("operation_regex") else [])
        row = {k: spec.get(k) for k in MATRIX_COLUMNS}
        row["event_names"] = names
        rows.append(row)
    if out_path.suffix == ".json":
        out_path.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    else:
        with open(out_path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=MATRIX_COLUMNS)
            writer.writeheader()
            for row in rows:
                writer.writerow({k: _cell(v) for k, v in row.items()})
    return out_path


def write_events(events: list[UnifiedEvent], out_dir: Path, pseudo) -> None:
    """Normalized events for analysts; human principals and their IPs follow the privacy mode."""
    with open(out_dir / "normalized_events.jsonl", "w", encoding="utf-8") as handle:
        for ev in events:
            row = ev.to_dict()
            if ev.principal_class != "automation":
                row["principal_id"] = pseudo.principal(ev.principal_id, ev.principal_class)
                row["principal_display"] = pseudo.principal(ev.principal_display, ev.principal_class)
                row["source_ip"] = pseudo.ip(ev.source_ip, ev.principal_class)
                row["attributes"].pop("token_ip", None)
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
