"""Declarative rule evaluation over enriched UnifiedEvents.

Classification never asserts compromise. It combines what the rule matched with what correlation
established about authorization (attribution) and with independent anomaly signals (contexts).
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..correlate import parse_subject
from ..privacy import Pseudonymizer
from ..schema import SEVERITY_ORDER, Attribution, Finding, FindingClass, UnifiedEvent
from ..timeutil import hour_bucket

CATALOG = Path(__file__).with_name("catalog.yaml")
EVENT_KINDS = {"sensitive", "routine", "anomaly", "aggregate"}
ANOMALY_CONTEXTS = {
    "unexpected_ip": "source IP outside the identity's allowed networks",
    "unexpected_region": "region outside the identity's allowed regions",
    "unexpected_user_agent": "client user agent not in the identity's expected list",
    "unexpected_subject": "token subject outside the allowed subject patterns",
    "unexpected_auth": "authentication path differs from the inventoried credential type",
    "unexpected_caller": "caller not in the allowed callers or dispatchers",
    "unexpected_runner": "runner group outside the repository's allowed runners",
    "outside_window": "outside the identity's deployment windows",
    "suspension": "during the HCP Terraform suspension window, when no legitimate run could exist",
    "new_credential_key": "credential key ID not in the identity's known keys",
}
MAX_EVIDENCE = 50


class CatalogError(ValueError):
    pass


@dataclass
class Rule:
    spec: dict[str, Any]
    _ops: set[str] = field(default_factory=set)
    _services: set[str] = field(default_factory=set)
    _sources: set[str] = field(default_factory=set)
    _regex: re.Pattern | None = None

    def __post_init__(self) -> None:
        match = self.spec.get("match") or {}
        self._ops = {o.lower() for o in match.get("operations", [])}
        self._services = {s.lower() for s in match.get("service", [])}
        self._sources = set(match.get("source", []))
        self._regex = re.compile(match["operation_regex"]) if match.get("operation_regex") else None
        for pred in self.spec.get("where", []) or []:
            if "regex" in pred:
                re.compile(pred["regex"])

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return self.spec.get(name)

    @property
    def sources(self) -> set[str]:
        return self._sources

    def matches(self, ev: UnifiedEvent) -> bool:
        if self._sources and ev.source_system not in self._sources:
            return False
        if self._services and (ev.service or "").lower() not in self._services:
            return False
        if self._ops and ev.operation.lower() not in self._ops:
            return False
        if self._regex and not self._regex.search(ev.operation or ""):
            return False
        result = (self.spec.get("match") or {}).get("result", "any")
        if result != "any" and ev.result != result:
            return False
        principal = self.spec.get("principal", "any")
        if principal == "automation" and ev.principal_class != "automation":
            return False
        if principal == "automation_or_target" and not (ev.principal_class == "automation" or ev.target_identity_key):
            return False
        if principal == "human" and ev.principal_class != "human":
            return False
        if not all(evaluate_predicate(p, ev) for p in self.spec.get("where", []) or []):
            return False
        return all(ev.contexts.get(ctx) for ctx in self.spec.get("requires", []) or [])


def load_catalog(path: str | Path | None = None) -> list[Rule]:
    with open(path or CATALOG, encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    rules = [Rule(spec) for spec in data.get("rules", [])]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise CatalogError("duplicate rule IDs in catalogue")
    for rule in rules:
        if rule.severity not in SEVERITY_ORDER:
            raise CatalogError(f"{rule.id}: bad severity {rule.severity}")
        if rule.kind in EVENT_KINDS and not rule.spec.get("match"):
            raise CatalogError(f"{rule.id}: event rule without match block")
    return rules


def resolve(ev: UnifiedEvent, path: str) -> Any:
    if path.startswith("attributes."):
        return ev.attributes.get(path.split(".", 1)[1])
    if path.startswith("contexts."):
        return ev.contexts.get(path.split(".", 1)[1])
    return getattr(ev, path, None)


def evaluate_predicate(pred: dict[str, Any], ev: UnifiedEvent) -> bool:
    value = resolve(ev, pred["field"])
    if "equals" in pred:
        return value == pred["equals"]
    if "in" in pred:
        return value in pred["in"] or (isinstance(value, str) and value.lower() in [str(v).lower() for v in pred["in"]])
    if "not_in" in pred:
        return value not in pred["not_in"]
    if "regex" in pred:
        return value is not None and re.search(pred["regex"], str(value)) is not None
    if "contains" in pred:
        return value is not None and str(pred["contains"]).lower() in str(value).lower()
    if "any_in" in pred:
        return bool(value) and bool(set(value) & set(pred["any_in"]))
    if "truthy" in pred:
        return bool(value) is bool(pred["truthy"])
    if "exists" in pred:
        return (value is not None) is bool(pred["exists"])
    if "gt" in pred:
        return isinstance(value, (int, float)) and value > pred["gt"]
    if "lt" in pred:
        return isinstance(value, (int, float)) and value < pred["lt"]
    raise CatalogError(f"unsupported predicate: {pred}")


class RuleEngine:
    def __init__(self, rules: list[Rule], cfg: dict, pseudonymizer: Pseudonymizer, lineage_of=None):
        self.rules = rules
        self.cfg = cfg
        self.pseudo = pseudonymizer
        self.thresholds = cfg.get("thresholds") or {}
        self.lineage_of = lineage_of or (lambda ev: None)
        self._by_source: dict[str, list[Rule]] = defaultdict(list)
        self._unsourced: list[Rule] = []
        for rule in rules:
            if rule.kind not in EVENT_KINDS:
                continue
            if rule.sources:
                for src in rule.sources:
                    self._by_source[src].append(rule)
            else:
                self._unsourced.append(rule)

    # ------------------------------------------------------------------ evaluation
    def evaluate(self, events: list[UnifiedEvent]) -> list[Finding]:
        findings: list[Finding] = []
        aggregates: dict[tuple, list[UnifiedEvent]] = defaultdict(list)
        gaps: dict[tuple, list[UnifiedEvent]] = defaultdict(list)
        rule_map = {r.id: r for r in self.rules}
        for ev in events:
            for rule in self._by_source.get(ev.source_system, []) + self._unsourced:
                if not rule.matches(ev):
                    continue
                if rule.aggregate:
                    aggregates[(rule.id,) + self._group_key(rule, ev)].append(ev)
                    continue
                verdict = self.classify(rule, ev)
                if verdict is None:
                    continue
                if verdict[0] == FindingClass.TELEMETRY_GAP:
                    gaps[(rule.id, ev.identity_key or ev.principal_id)].append(ev)
                    continue
                findings.append(self._finding(rule, [ev], *verdict))
        for key, evs in aggregates.items():
            rule = rule_map[key[0]]
            threshold = int(self.thresholds.get(rule.id, (rule.aggregate or {}).get("threshold", 1)))
            if len(evs) < threshold:
                continue
            klass, confidence, reasons, limits = self.classify_group(rule, evs, threshold)
            findings.append(self._finding(rule, evs, klass, confidence, reasons, limits, group=key[1:]))
        for (rule_id, who), evs in gaps.items():
            rule = rule_map[rule_id]
            findings.append(self._finding(
                rule, evs, FindingClass.TELEMETRY_GAP, "low",
                [f"{len(evs)} matching event(s) could not be checked against a run"],
                ["run history coverage incomplete for this identity; collect it or declare coverage"],
                group=("gap", who)))
        findings.extend(self._ioc_findings(events))
        return findings

    def classify(self, rule: Rule, ev: UnifiedEvent):
        anomalies = [k for k in ANOMALY_CONTEXTS if ev.contexts.get(k)]
        ioc = ev.contexts.get("ioc") or []
        att = ev.attribution
        reasons = [ANOMALY_CONTEXTS[a] for a in anomalies]
        if ioc:
            reasons.append("indicator match: " + ", ".join(sorted({h["indicator"] for h in ioc})))
        reasons.extend(ev.attribution_basis)
        limits: list[str] = []
        strong = bool(anomalies or ioc)
        kind = rule.kind
        if kind == "anomaly":
            high = ev.contexts.get("suspension") or ioc or att == Attribution.UNATTRIBUTED
            return FindingClass.SUSPICIOUS, "high" if high else "medium", reasons, limits
        if kind == "routine":
            if att == Attribution.ATTRIBUTED_APPROVED and not strong:
                return None
            if att == Attribution.ATTRIBUTED_NO_CHANGE and not strong:
                return FindingClass.SUSPICIOUS, "medium", reasons + ["run found but no change record covers it"], limits
            if att == Attribution.UNATTRIBUTED:
                return FindingClass.SUSPICIOUS, "high" if strong else "medium", reasons, limits
            if att == Attribution.INSUFFICIENT_EVIDENCE:
                if not strong:
                    return FindingClass.TELEMETRY_GAP, "low", reasons, limits
                limits.append("run history incomplete; absence of a run is not established")
                return FindingClass.SUSPICIOUS, "medium", reasons, limits
            if att == Attribution.NOT_APPLICABLE:
                limits.append("principal is not an inventoried automation identity")
                return FindingClass.SUSPICIOUS, "medium" if strong else "low", reasons, limits
            return FindingClass.SUSPICIOUS, "medium", reasons, limits  # attributed but anomalous
        # sensitive
        if att == Attribution.ATTRIBUTED_APPROVED and not strong:
            note = ["authorized by run or change record; review for intent"]
            return FindingClass.LEGITIMATE_UNUSUAL, "medium", reasons + note, limits
        if att == Attribution.ATTRIBUTED_APPROVED:
            return FindingClass.SUSPICIOUS, "medium", reasons + ["authorized run, but anomaly signals present"], limits
        if att == Attribution.ATTRIBUTED_NO_CHANGE:
            return FindingClass.SUSPICIOUS, "medium", reasons + ["run found but no change record covers it"], limits
        if att == Attribution.UNATTRIBUTED:
            return FindingClass.SUSPICIOUS, "high", reasons, limits
        if att == Attribution.INSUFFICIENT_EVIDENCE:
            limits.append("run history incomplete; absence of a run is not established")
            return FindingClass.SUSPICIOUS, "medium" if strong else "low", reasons, limits
        limits.append("no run or change record links this action to an approved workflow")
        return FindingClass.SUSPICIOUS, "medium" if strong else "low", reasons, limits

    def classify_group(self, rule: Rule, evs: list[UnifiedEvent], threshold: int):
        reasons = [f"{len(evs)} matching events (threshold {threshold})"]
        anomalies = sorted({a for ev in evs for a in ANOMALY_CONTEXTS if ev.contexts.get(a)})
        reasons += [ANOMALY_CONTEXTS[a] for a in anomalies]
        attributed = sum(1 for ev in evs if ev.attribution == Attribution.ATTRIBUTED_APPROVED)
        if attributed == len(evs) and rule.kind == "aggregate":
            reasons.append("all events fall inside authorized runs")
            return FindingClass.LEGITIMATE_UNUSUAL, "low", reasons, []
        high = any(ev.contexts.get("suspension") or ev.contexts.get("ioc") for ev in evs)
        return FindingClass.SUSPICIOUS, "high" if high else "medium", reasons, []

    # ------------------------------------------------------------------ helpers
    def _group_key(self, rule: Rule, ev: UnifiedEvent) -> tuple:
        parts = []
        for name in rule.aggregate.get("by", []):
            if name == "hour":
                parts.append(hour_bucket(ev.event_time))
            else:
                parts.append(str(resolve(ev, name)))
        return tuple(parts)

    def _severity(self, rule: Rule, evs: list[UnifiedEvent]) -> str:
        sev = rule.severity
        for esc in rule.escalate or []:
            cond = esc["when"]
            hit = any(ev.contexts.get(cond) for ev in evs) if isinstance(cond, str) else any(
                evaluate_predicate(cond, ev) for ev in evs)
            if hit and SEVERITY_ORDER[esc["severity"]] > SEVERITY_ORDER[sev]:
                sev = esc["severity"]
        if any(ev.contexts.get("ioc") or ev.contexts.get("suspension") for ev in evs):
            sev = "critical"
        return sev

    def _finding(self, rule: Rule, evs: list[UnifiedEvent], klass: FindingClass, confidence: str,
                 reasons: list[str], limits: list[str], group: tuple | None = None) -> Finding:
        evs = sorted(evs, key=lambda e: e.event_time)
        head = evs[0]
        key = "|".join([rule.id] + ([str(g) for g in group] if group else [head.source_system, head.record_id]))
        principal = self.pseudo.principal(head.principal_id, head.principal_class)
        source_ip = self.pseudo.ip(head.source_ip, head.principal_class)
        return Finding(
            finding_id=f"{rule.id}-{hashlib.sha1(key.encode()).hexdigest()[:10]}",
            rule_id=rule.id,
            title=rule.title,
            severity=self._severity(rule, evs),
            classification=klass,
            confidence=confidence,
            workstream=rule.workstream,
            scenarios=list(rule.scenarios or []),
            attack=list(rule.attack or []),
            first_seen=evs[0].event_time,
            last_seen=evs[-1].event_time,
            provider=head.provider,
            scope=head.scope,
            principal=principal,
            identity_key=head.identity_key or head.target_identity_key,
            operation=head.operation if len({e.operation for e in evs}) == 1 else f"{len({e.operation for e in evs})} operations",
            target=head.target_resource,
            source_ip=source_ip,
            user_agent=head.user_agent,
            attribution=head.attribution.value,
            reasons=_dedupe(reasons),
            limitations=_dedupe(limits),
            evidence=[e.evidence_ref() for e in evs[:MAX_EVIDENCE]],
            event_count=len(evs),
            lineage=self.lineage_of(head),
        )

    def _ioc_findings(self, events: list[UnifiedEvent]) -> list[Finding]:
        rule_map = {r.id: r for r in self.rules}
        groups: dict[tuple, list[UnifiedEvent]] = defaultdict(list)
        for ev in events:
            for hit in ev.contexts.get("ioc") or []:
                rule_id = "IOC-001" if hit.get("official") else "IOC-002"
                groups[(rule_id, hit["indicator"], ev.source_system, ev.identity_key or ev.principal_id)].append(ev)
        findings = []
        for (rule_id, indicator, source, who), evs in groups.items():
            rule = rule_map.get(rule_id)
            if rule is None:
                continue
            weak = sorted({h["indicator"] for ev in evs for h in ev.contexts.get("ioc_weak") or []})
            reasons = [f"{indicator} matched in {source} ({len(evs)} event(s))"]
            if weak:
                reasons.append("also matched weak indicator(s): " + ", ".join(weak))
            confidence = "high" if rule_id == "IOC-001" else "medium"
            findings.append(self._finding(rule, evs, FindingClass.SUSPICIOUS, confidence, reasons, [],
                                          group=(indicator, source, who)))
        return findings


def lineage_for(inventory):
    """Lineage used for cross-cloud grouping: subject-derived first, then the inventory's lineage tag."""
    def _lineage(ev: UnifiedEvent) -> str | None:
        parsed = parse_subject(ev.federated_subject)
        if parsed:
            return parsed["lineage"]
        ident = inventory.get(ev.identity_key) or inventory.get(ev.target_identity_key)
        return ident.lineage if ident else None
    return _lineage


def _dedupe(items: list[str]) -> list[str]:
    seen, out = set(), []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out
