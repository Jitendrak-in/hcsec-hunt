"""Risk prioritization. A score orders the work queue; it is never evidence of compromise."""
from __future__ import annotations

import fnmatch

from .baseline import IdentityInventory
from .rules.engine import ANOMALY_CONTEXTS
from .schema import Finding, FindingClass

SEVERITY_POINTS = {"critical": 40, "high": 30, "medium": 20, "low": 10, "info": 0}
TIER_POINTS = {0: 20, 1: 10, 2: 0}
ASSET_POINTS = {"critical": 15, "high": 8, "medium": 4, "low": 0}
AUTH_POINTS = {"unattributed": 15, "attributed_no_change": 5, "not_applicable": 5, "insufficient_evidence": 0,
               "attributed_approved": -20}
CLASS_POINTS = {FindingClass.LEGITIMATE_UNUSUAL: -15, FindingClass.TELEMETRY_GAP: -10,
                FindingClass.UNVERIFIED_EXPOSURE: 0, FindingClass.SUSPICIOUS: 0, FindingClass.CONFIRMED_MALICIOUS: 30}
CONFIDENCE_POINTS = {"high": 5, "medium": 0, "low": -5}
_SIGNAL_TEXT = set(ANOMALY_CONTEXTS.values())


def asset_level(finding: Finding, rules: list[dict]) -> str | None:
    haystack = " ".join(str(v) for v in (finding.scope, finding.target, finding.identity_key) if v)
    best = None
    for rule in rules:
        if fnmatch.fnmatch(haystack, f"*{rule['pattern']}*"):
            level = rule["level"]
            if best is None or ASSET_POINTS[level] > ASSET_POINTS[best]:
                best = level
    return best


def score(finding: Finding, inventory: IdentityInventory, asset_rules: list[dict]) -> Finding:
    factors: dict[str, int] = {"severity": SEVERITY_POINTS.get(finding.severity, 0)}
    ident = inventory.get(finding.identity_key)
    if ident is not None:
        factors["privilege_tier"] = TIER_POINTS.get(ident.privilege_tier, 0)
    level = asset_level(finding, asset_rules)
    if level:
        factors["asset_criticality"] = ASSET_POINTS[level]
    signals = sum(1 for r in finding.reasons if r in _SIGNAL_TEXT)
    if signals:
        factors["deviation_signals"] = min(signals, 3) * 8
    if finding.attribution in AUTH_POINTS:
        factors["authorization"] = AUTH_POINTS[finding.attribution]
    if finding.rule_id.startswith("IOC-") or any(r.startswith("indicator match") for r in finding.reasons):
        factors["indicator_match"] = 25
    if CLASS_POINTS.get(finding.classification):
        factors["classification"] = CLASS_POINTS[finding.classification]
    if ident is not None and ident.privilege_tier == 0 and {"E", "F"} & set(finding.scenarios) \
            and finding.classification == FindingClass.SUSPICIOUS:
        factors["persistence_on_tier0"] = 15
    if CONFIDENCE_POINTS.get(finding.confidence):
        factors["confidence"] = CONFIDENCE_POINTS[finding.confidence]
    if any("incomplete" in limit or "not established" in limit for limit in finding.limitations):
        factors["evidence_completeness"] = -5
    total = max(0, min(100, sum(factors.values())))
    finding.risk_score = total
    finding.score_factors = factors
    finding.priority = "P1" if total >= 70 else "P2" if total >= 50 else "P3" if total >= 30 else "P4"
    return finding
