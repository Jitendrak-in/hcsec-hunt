"""Scanners (state, repository, trust, HCP Terraform inventory), evidence integrity, privacy guards and CLI."""
from __future__ import annotations

import json
import os
import stat
import subprocess
from datetime import datetime, timezone

import pytest

from conftest import write_json
from hcsec_hunt.cli import main
from hcsec_hunt.evidence import EvidenceExistsError, EvidenceStore, record_hash
from hcsec_hunt.privacy import Pseudonymizer, PrivacyConfigError, ResidencyGuard, is_mainland_china_region
from hcsec_hunt.scanners import review_file, review_inventory, scan_repo, scan_state_file
from hcsec_hunt.scanners.trust_review import classify_subject


# ------------------------------------------------------------------------------ state scan
def test_state_scan_lists_paths_never_values(tmp_path):
    state = {"version": 4, "outputs": {"db_password": {"value": "hunter2-output", "sensitive": True}},
             "resources": [
                 {"mode": "managed", "type": "aws_iam_access_key", "name": "ci",
                  "instances": [{"attributes": {"id": "AKIAEXAMPLE", "secret": "very-secret-key-material"}}]},
                 {"mode": "managed", "type": "aws_ssm_parameter", "name": "plain",
                  "instances": [{"attributes": {"type": "String", "value": "not-secret"}}]},
                 {"mode": "managed", "type": "aws_db_instance", "name": "db", "module": "module.data",
                  "instances": [{"index_key": "eu", "attributes": {"password": "db-pass"},
                                 "sensitive_attributes": [[{"type": "get_attr", "value": "password"}],
                                                          [{"type": "get_attr", "value": "master_user_secret"}]]}]},
             ]}
    path = write_json(tmp_path / "terraform.tfstate", state)
    rows = scan_state_file(path)
    text = json.dumps(rows)
    for secret in ("hunter2-output", "very-secret-key-material", "db-pass", "not-secret"):
        assert secret not in text
    addresses = {(r["address"], r["attribute"]) for r in rows}
    assert ("aws_iam_access_key.ci", "secret") in addresses
    assert ('module.data.aws_db_instance.db["eu"]', "password") in addresses
    assert ('module.data.aws_db_instance.db["eu"]', "master_user_secret") in addresses
    assert ("output.db_password", "value") in addresses
    assert not any(a[0].startswith("aws_ssm_parameter") for a in addresses)


# ------------------------------------------------------------------------------ repository scan
def test_repo_scan_pinning_triggers_and_lock_files(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "deploy.yml").write_text(
        "on: [push]\npermissions:\n  id-token: write\njobs:\n  plan:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@" + "a" * 40 + "\n      - uses: hashicorp/setup-terraform@v3\n"
        "      - uses: ./local-action\n", encoding="utf-8")
    (wf / "pr.yml").write_text(
        "on:\n  pull_request_target:\n    types: [opened]\npermissions:\n  id-token: write\njobs:\n  x:\n"
        "    uses: example-org/shared/.github/workflows/w.yml@main\n    secrets: inherit\n", encoding="utf-8")
    env = tmp_path / "envs" / "prod"
    env.mkdir(parents=True)
    (env / "main.tf").write_text('terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws" }\n  }\n}\n')
    (env / ".terraform.lock.hcl").write_text(
        '# This file is maintained automatically by "terraform init".\n'
        'provider "registry.terraform.io/hashicorp/aws" {\n  version     = "6.20.0"\n  constraints = "~> 6.0"\n'
        '  hashes = [\n    "h1:abc=",\n    "zh:0123",\n  ]\n}\n\n'
        'provider "registry.terraform.io/examplevendor/thing" {\n  version = "1.2.3"\n  hashes = [\n    "h1:def=",\n  ]\n}\n\n'
        'provider "mirror.example.invalid/hashicorp/random" {\n  version = "3.6.0"\n  hashes = [\n    "h1:ghi=",\n  ]\n}\n')
    other = tmp_path / "envs" / "dev"
    other.mkdir(parents=True)
    (other / "main.tf").write_text('terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws" }\n  }\n}\n')
    result = scan_repo(tmp_path)
    details = [f["detail"] for f in result["findings"]]
    assert any("HashiCorp action pinned by mutable ref 'v3'" in d for d in details)
    assert not any("actions/checkout" in f.get("uses", "") for f in result["findings"])
    assert any("pull_request_target" in d for d in details)
    assert any("secrets: inherit" in d for d in details)
    assert any("mirror.example.invalid/hashicorp/random not from registry.terraform.io" in d for d in details)
    assert any("examplevendor/thing" in d and "outside HashiCorp's verified scope" in d for d in details)
    assert any("no committed .terraform.lock.hcl" in d and "envs/dev" in f["file"] for d, f in zip(details, result["findings"]))
    assert {p["source"] for p in result["providers"]} >= {"registry.terraform.io/hashicorp/aws"}
    assert ".github/workflows/deploy.yml" in result["default_branch_workflows"]


def test_repo_scan_git_history_window(tmp_path):
    repo = tmp_path / "r"
    (repo / ".github" / "workflows").mkdir(parents=True)
    env = {**os.environ, "GIT_AUTHOR_DATE": "2026-12-05T14:00:00Z", "GIT_COMMITTER_DATE": "2026-12-05T14:00:00Z",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".github" / "workflows" / "x.yml").write_text("on: [push]\njobs: {}\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "add workflow"], check=True, env=env)
    result = scan_repo(repo, "2026-12-01", "2026-12-14")
    changes = [f for f in result["findings"] if f["rule_id"] == "CI-SUP-002"]
    assert changes and changes[0]["kind"] == "workflow" and changes[0]["file"] == ".github/workflows/x.yml"


# ------------------------------------------------------------------------------ trust review
@pytest.mark.parametrize("platform,pattern,severity", [
    ("hcp_terraform", "*", "critical"),
    ("hcp_terraform", "organization:*:project:*:workspace:*:run_phase:*", "critical"),
    ("hcp_terraform", "organization:EXAMPLE-ORG:*", "medium"),
    ("hcp_terraform", "organization:EXAMPLE-ORG:project:p:workspace:*:run_phase:*", "medium"),
    ("hcp_terraform", "organization:EXAMPLE-ORG:project:p:workspace:w:run_phase:apply", None),
    ("github_actions", "repo:*", "critical"),
    ("github_actions", "repo:example-org/*", "medium"),
    ("github_actions", "repo:example-org/infra:*", "medium"),
    ("github_actions", "repo:example-org/infra:ref:refs/heads/main", None),
])
def test_subject_classification(platform, pattern, severity):
    verdict = classify_subject(platform, pattern)
    assert (verdict[0] if verdict else None) == severity


def test_trust_review_aws_fic_and_wif(tmp_path):
    roles = {"Roles": [
        {"RoleName": "no-sub", "Arn": "arn:aws:iam::111111111111:role/no-sub", "AssumeRolePolicyDocument": {"Statement": [
            {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/app.terraform.io"},
             "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"app.terraform.io:aud": "aws.workload.identity"}}}]}},
        {"RoleName": "tight", "Arn": "arn:aws:iam::111111111111:role/tight", "AssumeRolePolicyDocument": {"Statement": [
            {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},
             "Action": "sts:AssumeRoleWithWebIdentity",
             "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                                            "token.actions.githubusercontent.com:sub": "repo:example-org/infra:ref:refs/heads/main"}}}]}},
    ]}
    rows = review_file(write_json(tmp_path / "roles.json", roles))
    assert [r["severity"] for r in rows] == ["critical"] and rows[0]["resource"].endswith("no-sub")
    fic = review_file(write_json(tmp_path / "fic.json", {"value": [
        {"name": "tfc", "issuer": "https://app.terraform.io", "subject": "organization:EXAMPLE-ORG:*", "audiences": ["api://AzureADTokenExchange"]}]}))
    assert fic and fic[0]["severity"] == "medium"
    wif = review_file(write_json(tmp_path / "wif.json", {"name": "projects/1/locations/global/workloadIdentityPools/p/providers/hcp",
                                                         "oidc": {"issuerUri": "https://app.terraform.io"}}))
    assert wif and wif[0]["severity"] == "critical"


def test_tfc_inventory_review(tmp_path):
    inv = {"organization": "EXAMPLE-ORG", "variables": [
        {"workspace": "prod", "key": "AWS_SECRET_ACCESS_KEY", "category": "env", "sensitive": True, "value": "[REDACTED by hcsec-hunt]"},
        {"workspace": "prod", "key": "ARM_CLIENT_SECRET", "category": "env", "sensitive": False, "value": "[REDACTED by hcsec-hunt]"},
        {"workspace": "prod", "key": "TFC_AWS_RUN_ROLE_ARN", "category": "env", "sensitive": False},
        {"workspace": "prod", "key": "region", "category": "terraform", "sensitive": False}],
        "varsets": [{"name": "shared", "global": True, "variables": [{"key": "GOOGLE_CREDENTIALS", "sensitive": True}]}]}
    review = review_inventory(write_json(tmp_path / "inv.json", inv))
    keys = {(r["key"], r["severity"]) for r in review["findings"]}
    assert ("AWS_SECRET_ACCESS_KEY", "high") in keys and ("ARM_CLIENT_SECRET", "critical") in keys
    assert ("GOOGLE_CREDENTIALS", "high") in keys and review["dynamic_credentials"] == {"prod": ["TFC_AWS_RUN_ROLE_ARN"]}


# ------------------------------------------------------------------------------ evidence integrity
def test_evidence_write_once_chain_and_tamper_detection(tmp_path):
    store = EvidenceStore(tmp_path / "ev", "CASE")
    p1 = store.write_bytes("src", "a.json", b'{"a":1}', params={"x": 1})
    store.write_bytes("src", "b.json", b'{"b":2}')
    assert stat.S_IMODE(os.stat(p1).st_mode) & stat.S_IWUSR == 0
    with pytest.raises(EvidenceExistsError):
        store.write_bytes("src", "a.json", b"overwrite")
    assert all(r["ok"] for r in store.verify())
    os.chmod(p1, 0o644)
    p1.write_bytes(b'{"a":2}')
    results = store.verify()
    assert not results[0]["ok"] and results[1]["ok"]
    lines = store.manifest_path.read_text().splitlines()
    lines[0] = lines[0].replace('"bytes": 7', '"bytes": 8')
    store.manifest_path.write_text("\n".join(lines) + "\n")
    assert not store.verify()[1]["chain_ok"], "editing an earlier manifest line breaks the chain"


def test_record_hash_is_order_independent():
    assert record_hash({"a": 1, "b": [1, 2]}) == record_hash({"b": [1, 2], "a": 1})


# ------------------------------------------------------------------------------ privacy and residency
def test_pseudonymizer_modes():
    p = Pseudonymizer(mode="pseudonymize", key=b"0123456789abcdef0123")
    a, b = p.principal("jane@example.invalid", "human"), p.principal("jane@example.invalid", "human")
    assert a == b and a.startswith("person:") and "jane" not in a
    assert p.principal("arn:aws:iam::1:role/tfc", "automation") == "arn:aws:iam::1:role/tfc"
    assert Pseudonymizer(mode="redact").principal("x", "human") == "[person:redacted]"
    with pytest.raises(PrivacyConfigError):
        Pseudonymizer(mode="clear")
    assert Pseudonymizer(mode="clear", dpia_reference="DPIA-0001").principal("x", "human") == "x"
    with pytest.raises(PrivacyConfigError):
        Pseudonymizer(mode="pseudonymize", key=b"short")


@pytest.mark.parametrize("region,mainland", [("cn-hangzhou", True), ("cn-shanghai-finance-1", True),
                                             ("cn-hongkong", False), ("eu-central-1", False), (None, False)])
def test_mainland_region_detection(region, mainland):
    assert is_mainland_china_region(region) is mainland
    assert ResidencyGuard("global").allow_event("alibaba", region) is (not mainland)
    assert ResidencyGuard("cn-mainland").allow_event("alibaba", region) is True


# ------------------------------------------------------------------------------ CLI
def test_cli_matrix_identities_verify_and_analyze(tmp_path, base_cfg, capsys):
    cfg_path = tmp_path / "config.yaml"
    assert main(["export-matrix", "--out", str(tmp_path / "matrix.csv")]) == 0
    header = (tmp_path / "matrix.csv").read_text(encoding="utf-8").splitlines()[0]
    assert header.startswith("id,workstream,platform,title")
    assert main(["export-identities", "--config", str(cfg_path), "--out", str(tmp_path / "ids.csv")]) == 0
    ids = (tmp_path / "ids.csv").read_text(encoding="utf-8")
    assert "tfc-aws-apply,aws,arn:aws:iam::111111111111:role/tfc-network-apply,oidc_federation,0,app.terraform.io" in ids
    assert "az-tfc-sp,azure,00000000-0000-4000-8000-000000000001" in ids
    store = EvidenceStore(tmp_path / "ev", "CASE")
    store.write_bytes("cloudtrail", "x.json", json.dumps({"Records": []}).encode(), params={"normalize_as": "cloudtrail"})
    assert main(["verify-evidence", "--evidence", str(tmp_path / "ev")]) == 0
    assert main(["validate-config", "--config", str(cfg_path)]) == 0
    assert main(["analyze", "--config", str(cfg_path), "--evidence", str(tmp_path / "ev"), "--out", str(tmp_path / "out")]) == 0
    assert (tmp_path / "out" / "evidence_manifest.csv").exists()
    summary = (tmp_path / "out" / "executive_summary.md").read_text(encoding="utf-8")
    assert "| aws | Not assessed: no telemetry loaded. |" in summary


def test_cli_reports_config_errors_without_traceback(monkeypatch, capsys):
    from pathlib import Path
    from hcsec_hunt.cli import main
    monkeypatch.delenv("HCSEC_PSEUDONYM_KEY", raising=False)
    example = Path(__file__).resolve().parents[1] / "config" / "investigation.example.yaml"
    assert main(["validate-config", "--config", str(example)]) == 2
    assert "HCSEC_PSEUDONYM_KEY" in capsys.readouterr().err
