"""Correlation details: clock-skew tolerance, subject parsing, session expiry and run merging."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from conftest import ACCOUNT, OIDC_TFC, SUB_APPLY, TFC_ROLE, ct, ct_web_identity, tfc_run, write_json
from hcsec_hunt.baseline import ChangeRecords, IdentityInventory
from hcsec_hunt.correlate import Correlator, RunIndex, merge_runs, parse_subject
from hcsec_hunt.iocs import IOCSet
from hcsec_hunt.normalize import load_file
from hcsec_hunt.normalize.context import NormalizeContext
from hcsec_hunt.schema import Attribution, RunRecord

UTC = timezone.utc


def correlate(base_cfg, tmp_path, records, runs):
    ctx = NormalizeContext.from_config(base_cfg)
    events = load_file(write_json(tmp_path / "ct.json", {"Records": records}), ctx).events
    run_records = load_file(write_json(tmp_path / "runs.json", runs), ctx).runs
    index = RunIndex(run_records, 15, 60, base_cfg["baseline"]["run_history_coverage"])
    inventory = IdentityInventory.load(base_cfg["baseline"]["identities"])
    changes = ChangeRecords.load(base_cfg["baseline"]["change_records"], base_cfg["correlation"]["approved_change_states"])
    Correlator(base_cfg, inventory, changes, index, IOCSet.load()).run(events)
    return {e.record_id: e for e in events}


RUN = [tfc_run("run-B", "prod-network", "networking", "2026-12-02T10:00:00Z",
               plan=("2026-12-02T10:00:30Z", "2026-12-02T10:05:00Z"), apply=("2026-12-02T10:06:00Z", "2026-12-02T10:12:00Z"))]


@pytest.mark.parametrize("when,expected", [
    ("2026-12-02T10:26:00Z", Attribution.ATTRIBUTED_APPROVED),   # 14 min after the apply ends: inside tolerance
    ("2026-12-02T10:28:00Z", Attribution.UNATTRIBUTED),         # 16 min after: outside tolerance
    ("2026-12-02T09:46:00Z", Attribution.ATTRIBUTED_APPROVED),   # 14 min before the plan starts
])
def test_clock_skew_tolerance_on_phase_window(base_cfg, tmp_path, when, expected):
    base_cfg["correlation"]["require_change_for_routine"] = False  # this test is about timing, not change policy
    phase_sub = SUB_APPLY if when > "2026-12-02T10:05" else SUB_APPLY.replace("run_phase:apply", "run_phase:plan")
    events = correlate(base_cfg, tmp_path, [ct_web_identity(when, TFC_ROLE, phase_sub, "ASIAX", event_id="f")], RUN)
    assert events["f"].attribution == expected


def test_wrong_phase_is_not_attributed(base_cfg, tmp_path):
    plan_sub = SUB_APPLY.replace("run_phase:apply", "run_phase:plan")
    events = correlate(base_cfg, tmp_path, [ct_web_identity("2026-12-02T10:40:00Z", TFC_ROLE, plan_sub, "ASIAX", event_id="f")], RUN)
    assert events["f"].attribution == Attribution.UNATTRIBUTED


def test_session_expiry_limits_inheritance(base_cfg, tmp_path):
    base_cfg["correlation"]["require_change_for_routine"] = False  # this test is about session expiry
    fed = ct_web_identity("2026-12-02T10:07:00Z", TFC_ROLE, SUB_APPLY, "ASIAEXP", event_id="f")
    fed["responseElements"]["credentials"]["expiration"] = "2026-12-02T11:07:00Z"
    later = ct("ListBuckets", "s3.amazonaws.com", "2026-12-02T13:00:00Z", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/tfc-network-apply/s",
               issuer_arn=TFC_ROLE, key="ASIAEXP", event_id="late", web_fed=OIDC_TFC)
    inside = ct("ListBuckets", "s3.amazonaws.com", "2026-12-02T10:50:00Z", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/tfc-network-apply/s",
                issuer_arn=TFC_ROLE, key="ASIAEXP", event_id="inside", web_fed=OIDC_TFC)
    events = correlate(base_cfg, tmp_path, [fed, inside, later], RUN)
    assert events["inside"].attribution == Attribution.ATTRIBUTED_APPROVED
    assert events["inside"].terraform_run_id == "run-B"
    assert events["late"].attribution == Attribution.UNATTRIBUTED


def test_run_without_change_record_is_not_approval_by_default(base_cfg, tmp_path):
    """A stolen HCP Terraform token can start a run, so by default a run alone does not approve activity."""
    fed = ct_web_identity("2026-12-02T10:07:00Z", TFC_ROLE, SUB_APPLY, "ASIANC", event_id="f")
    events = correlate(base_cfg, tmp_path, [fed], RUN)
    assert events["f"].attribution == Attribution.ATTRIBUTED_NO_CHANGE
    assert events["f"].terraform_run_id == "run-B"


def test_run_only_approval_when_configured(base_cfg, tmp_path):
    base_cfg["correlation"]["require_change_for_routine"] = False
    fed = ct_web_identity("2026-12-02T10:07:00Z", TFC_ROLE, SUB_APPLY, "ASIARO", event_id="f")
    events = correlate(base_cfg, tmp_path, [fed], RUN)
    assert events["f"].attribution == Attribution.ATTRIBUTED_APPROVED
    assert events["f"].attributes.get("no_change_record") is True


def test_rejected_change_does_not_authorize(base_cfg, tmp_path):
    rec = ct("AttachUserPolicy", "iam.amazonaws.com", "2026-12-06T12:00:00Z", arn=f"arn:aws:iam::{ACCOUNT}:user/legacy-ci",
             utype="IAMUser", key="AKIALEGACY", event_id="x")
    events = correlate(base_cfg, tmp_path, [rec], RUN)
    assert events["x"].attribution == Attribution.UNATTRIBUTED  # CHG3003 is rejected and names another identity


@pytest.mark.parametrize("subject,expected", [
    (SUB_APPLY, {"platform": "hcp_terraform", "workspace": "prod-network", "phase": "apply"}),
    ("repo:example-org/infra:ref:refs/heads/main", {"platform": "github_actions", "branch": "main"}),
    ("repo:example-org/infra:environment:prod", {"platform": "github_actions", "environment": "prod"}),
    ("repo:example-org/infra:pull_request", {"platform": "github_actions", "pull_request": True}),
    ("something-else", None),
])
def test_parse_subject(subject, expected):
    parsed = parse_subject(subject)
    if expected is None:
        assert parsed is None
    else:
        for key, value in expected.items():
            assert parsed[key] == value


def test_merge_runs_combines_jobs():
    start = datetime(2026, 12, 2, 9, tzinfo=UTC)
    run = RunRecord(platform="github_actions", run_id="1", start=start, repo="example-org/infra", branch="main")
    job = RunRecord(platform="github_actions", run_id="1", start=start, end=datetime(2026, 12, 2, 9, 30, tzinfo=UTC),
                    runner_name="self-hosted-1", runner_group="prod")
    merged = merge_runs([run, job])
    assert len(merged) == 1 and merged[0].runner_group == "prod" and merged[0].end.minute == 30
