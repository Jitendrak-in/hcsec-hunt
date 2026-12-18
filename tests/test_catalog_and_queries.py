"""Catalogue integrity, one synthetic positive and negative test per detection rule, and syntax checks
for every query pack (sqlglot for SQL, Microsoft's Kusto.Language parser for KQL, bash and shellcheck)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import sqlglot

from hcsec_hunt.privacy import Pseudonymizer
from hcsec_hunt.rules.engine import EVENT_KINDS, load_catalog, RuleEngine
from hcsec_hunt.schema import Attribution, SEVERITY_ORDER, UnifiedEvent

ROOT = Path(__file__).resolve().parents[1]
RULES = load_catalog()
EVENT_RULES = [r for r in RULES if r.kind in EVENT_KINDS]
SCENARIOS = set("ABCDEFGHIJ")
SAMPLE_OPS = {
    "AZ-ENTRA-001": "Add service principal credentials", "AZ-ENTRA-002": "Update application",
    "GCP-IAM-002": "SetIamPolicy", "GCP-IAM-004": "google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider",
    "GCP-LOG-001": "google.logging.v2.ConfigServiceV2.DeleteSink", "GCP-ORG-001": "google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy",
    "GCP-NET-001": "v1.compute.firewalls.insert", "GCP-CMP-001": "v1.compute.projects.setCommonInstanceMetadata",
    "ALI-RAM-004": "CreateOIDCProvider", "TFC-VAR-001": "var.update", "TFC-TOK-001": "authentication_token.create",
    "TFC-VCS-001": "notification_configuration.create", "TFC-REG-001": "registry_module.update",
}
REGEX_SAMPLES = {
    "attributes.policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
    "attributes.modified_properties_text": "FederatedIdentityCredentials=[issuer]",
    ("AWS-REC-001", "error_code"): "AccessDenied", ("ALI-REC-001", "error_code"): "NoPermission",
}
CFG = {"thresholds": {}}


def synth(rule, operation=None, contexts_true=True, when=None) -> UnifiedEvent:
    match = rule.spec.get("match") or {}
    op = operation or (match.get("operations") or [SAMPLE_OPS.get(rule.id, "AnyOperation")])[0]
    result = match.get("result", "any")
    ev = UnifiedEvent(event_time=when or datetime(2026, 12, 6, 3, 0, tzinfo=timezone.utc), provider=rule.platform,
                      source_system=(match.get("source") or ["cloudtrail"])[0], record_id=f"{rule.id}-{op}-{when}",
                      operation=op, service=(match.get("service") or [None])[0],
                      result="failure" if result == "failure" else "success", principal_id="principal-x")
    principal = rule.spec.get("principal", "any")
    if principal in ("automation", "automation_or_target"):
        ev.principal_class, ev.identity_key = "automation", "test-identity"
    else:
        ev.principal_class = "human"
    ev.attribution = Attribution.UNATTRIBUTED
    for pred in rule.spec.get("where") or []:
        field, value = pred["field"], None
        if "equals" in pred:
            value = pred["equals"]
        elif "in" in pred:
            value = pred["in"][0]
        elif "any_in" in pred:
            value = [pred["any_in"][0]]
        elif "truthy" in pred:
            value = bool(pred["truthy"])
        elif "gt" in pred:
            value = pred["gt"] + 1
        elif "regex" in pred:
            value = REGEX_SAMPLES.get((rule.id, field), REGEX_SAMPLES.get(field))
        elif "contains" in pred:
            value = pred["contains"]
        if field.startswith("attributes."):
            ev.attributes[field.split(".", 1)[1]] = value
        else:
            setattr(ev, field, value)
    for ctx in rule.spec.get("requires") or []:
        ev.contexts[ctx] = contexts_true
    return ev


def run_rule(rule, events):
    engine = RuleEngine([rule], CFG, Pseudonymizer(mode="redact"))
    return [f for f in engine.evaluate(events) if f.rule_id == rule.id]


# ------------------------------------------------------------------------------ catalogue integrity
def test_catalogue_fields_and_values():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert rule.severity in SEVERITY_ORDER, rule.id
        assert set(rule.scenarios or []) <= SCENARIOS, rule.id
        assert rule.workstream in {"W1", "W2", "W3", "W4", "W5", "W6", "W7", "X"}, rule.id
        assert rule.basis in {"verified_doc", "needs_live"}, rule.id
        for op in (rule.spec.get("match") or {}).get("operations", []):
            assert op == op.strip() and op, rule.id
        for attack in rule.attack or []:
            assert re.fullmatch(r"T\d{4}(\.\d{3})?", attack), (rule.id, attack)


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_query_references_resolve(rule):
    for ref in rule.queries or []:
        path, _, anchor = ref.partition("#")
        text = (ROOT / "queries" / path).read_text(encoding="utf-8")
        assert re.search(rf"@rule {re.escape(anchor)}\b", text), f"{rule.id}: {ref} anchor missing"


# ------------------------------------------------------------------------------ per-rule synthetic tests
@pytest.mark.parametrize("rule", EVENT_RULES, ids=lambda r: r.id)
def test_rule_fires_on_synthetic_positive(rule):
    count = int((rule.aggregate or {}).get("threshold", 1))
    base = datetime(2026, 12, 6, 3, 0, tzinfo=timezone.utc)
    events = [synth(rule, when=base + timedelta(minutes=i)) for i in range(count)]
    findings = run_rule(rule, events)
    assert findings, f"{rule.id} did not fire"
    assert findings[0].classification.value in ("suspicious", "legitimate_unusual", "telemetry_gap")


@pytest.mark.parametrize("rule", EVENT_RULES, ids=lambda r: r.id)
def test_rule_quiet_on_synthetic_negative(rule):
    match = rule.spec.get("match") or {}
    count = int((rule.aggregate or {}).get("threshold", 1))
    base = datetime(2026, 12, 6, 3, 0, tzinfo=timezone.utc)
    if match.get("operations") or match.get("operation_regex"):
        events = [synth(rule, operation="Zz_NotAnOperation", when=base + timedelta(minutes=i)) for i in range(count)]
    elif rule.spec.get("requires"):
        events = [synth(rule, contexts_true=False, when=base + timedelta(minutes=i)) for i in range(count)]
    elif rule.kind == "routine":
        events = [synth(rule)]
        events[0].attribution = Attribution.ATTRIBUTED_APPROVED
    elif rule.aggregate:
        events = [synth(rule, when=base + timedelta(minutes=i)) for i in range(max(count - 1, 0))]
    else:
        events = [synth(rule)]
        for pred in rule.spec.get("where") or []:
            value = (not pred["truthy"]) if "truthy" in pred else "something-else"
            field = pred["field"]
            if field.startswith("attributes."):
                events[0].attributes[field.split(".", 1)[1]] = value
            else:
                setattr(events[0], field, value)
    assert not run_rule(rule, events), f"{rule.id} fired on a negative sample"


def test_routine_rule_is_quiet_when_run_attributed():
    rule = next(r for r in RULES if r.id == "AWS-SEC-001")
    ev = synth(rule)
    ev.attribution = Attribution.ATTRIBUTED_APPROVED
    assert not run_rule(rule, [ev])


def test_sensitive_rule_is_legitimate_unusual_when_attributed():
    rule = next(r for r in RULES if r.id == "AWS-IAM-001")
    ev = synth(rule)
    ev.attribution = Attribution.ATTRIBUTED_APPROVED
    findings = run_rule(rule, [ev])
    assert findings and findings[0].classification.value == "legitimate_unusual"


def test_routine_rule_with_incomplete_history_is_aggregated_gap():
    rule = next(r for r in RULES if r.id == "AWS-SEC-001")
    events = [synth(rule, when=datetime(2026, 12, 6, 3, i, tzinfo=timezone.utc)) for i in range(5)]
    for ev in events:
        ev.attribution = Attribution.INSUFFICIENT_EVIDENCE
    findings = run_rule(rule, events)
    assert len(findings) == 1 and findings[0].classification.value == "telemetry_gap" and findings[0].event_count == 5


# ------------------------------------------------------------------------------ query syntax
def _sql_blocks(path: Path):
    text = path.read_text(encoding="utf-8")
    for block in re.split(r"\n(?=-- @rule )", text):
        m = re.search(r"^-- @rule (\S+)", block, re.M)
        if m:
            sql = "\n".join(l for l in block.splitlines() if not l.strip().startswith("--")).strip()
            yield m.group(1), sql


@pytest.mark.parametrize("path,dialect", [("aws/athena_cloudtrail.sql", "trino"), ("gcp/bigquery.sql", "bigquery")])
def test_sql_packs_parse(path, dialect):
    blocks = list(_sql_blocks(ROOT / "queries" / path))
    assert blocks
    for rule_id, sql in blocks:
        try:
            parsed = sqlglot.parse(sql, read=dialect, error_level=sqlglot.ErrorLevel.RAISE)
        except sqlglot.errors.ParseError as exc:
            pytest.fail(f"{path} {rule_id}: {exc}")
        assert parsed and parsed[0] is not None, rule_id


def test_corrected_operation_names():
    """Names corrected after the vendor-documentation re-check of 14 Dec 2026."""
    rules = {r.id: r for r in RULES}
    rx = lambda rid: re.compile(rules[rid].spec["match"]["operation_regex"])
    assert rx("GCP-ORG-001").search("cloudresourcemanager.v1.projects.setOrgPolicy")
    assert rx("GCP-ORG-001").search("google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy")
    assert not rx("TFC-VAR-001").search("varset.update")
    assert rx("TFC-TOK-001").search("authentication_token.create") and not rx("TFC-TOK-001").search("agent_token.create")
    assert rx("TFC-VCS-001").search("workspace_task.create") and not rx("TFC-VCS-001").search("run_task.create")
    assert rx("TFC-REG-001").search("registry_provider_version.create") and not rx("TFC-REG-001").search("registry_module.create")
    assert not rx("AZ-ENTRA-002").search("Add federated identity credential")
    assert "ims" in rules["ALI-RAM-004"].spec["match"]["service"]
    assert "org.update_repo_self_hosted_runners_policy" not in rules["GH-RUN-001"].spec["match"]["operations"]


def test_sls_sql_part_parses():
    """SLS statements are `search | SQL`. The SQL half is Presto-like and parsed here; the search half is not."""
    blocks = list(_sql_blocks(ROOT / "queries" / "alibaba" / "sls_actiontrail.sql"))
    assert len(blocks) >= 13
    for rule_id, statement in blocks:
        assert statement.count("|") >= 1, rule_id
        sql = statement.split("|", 1)[1].strip()
        try:
            parsed = sqlglot.parse(sql, read="presto", error_level=sqlglot.ErrorLevel.RAISE)
        except sqlglot.errors.ParseError as exc:
            pytest.fail(f"sls {rule_id}: {exc}")
        assert parsed and parsed[0] is not None, rule_id


def _kusto_modules() -> str | None:
    for candidate in (os.environ.get("KUSTO_NODE_MODULES"), "/tmp/kql/node_modules", str(ROOT / "node_modules")):
        if candidate and (Path(candidate) / "@kusto" / "language-service-next").exists():
            return candidate
    return None


@pytest.mark.skipif(shutil.which("node") is None or _kusto_modules() is None,
                    reason="node and @kusto/language-service-next are needed for KQL parsing")
@pytest.mark.parametrize("path", ["azure/sentinel.kql", "azure/resource_graph.kql"])
def test_kql_packs_parse_with_kusto_language(path):
    proc = subprocess.run(["node", str(ROOT / "tests" / "tools" / "parse_kql.js"), str(ROOT / "queries" / path)],
                          capture_output=True, text=True, env={**os.environ, "NODE_PATH": _kusto_modules()}, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "0 with syntax errors" in proc.stdout


@pytest.mark.parametrize("script", sorted((ROOT / "queries").glob("*/*.sh")), ids=lambda p: p.name)
def test_shell_scripts_parse_and_lint(script):
    assert subprocess.run(["bash", "-n", str(script)], capture_output=True).returncode == 0
    if shutil.which("shellcheck"):
        proc = subprocess.run(["shellcheck", "-S", "warning", str(script)], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stdout


@pytest.mark.parametrize("script", sorted((ROOT / "queries").glob("*/*.sh")), ids=lambda p: p.name)
def test_shell_scripts_contain_no_write_verbs(script):
    text = script.read_text(encoding="utf-8")
    forbidden = [r"--method\s+(post|put|patch|delete)", r"--request\s+(POST|PUT|PATCH|DELETE)", r"\bcreate-",
                 r"\bdelete-", r"\bput-", r"\bupdate-", r"\bstop-logging\b", r"\baz\s+\S+\s+(create|delete|update)\b"]
    for pattern in forbidden:
        assert not re.search(pattern, text, re.I), f"{script.name}: {pattern}"
