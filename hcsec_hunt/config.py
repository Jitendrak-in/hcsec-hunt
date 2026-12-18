"""Investigation configuration: defaults, deep merge and path resolution."""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml

from .timeutil import now_utc, parse_ts

DEFAULTS: dict[str, Any] = {
    "case_id": "HCSEC-2026-64",
    "window": {"start": "2026-11-01T00:00:00Z", "end": None, "focus_windows": []},
    "hcp_terraform": {
        "hostname": "app.terraform.io",
        "organizations": [],
        "suspension": {"start": "2026-12-09T16:13:00Z", "end": None},
    },
    "correlation": {
        "run_tolerance_minutes": 15,
        "session_default_minutes": 60,
        "require_change_for_routine": True,
        "cross_cloud_window_hours": 6,
        "approved_change_states": ["approved", "scheduled", "implement", "implemented", "review", "closed"],
    },
    "baseline": {
        "identities": None,
        "change_records": None,
        "baseline_period": None,
        "run_history_coverage": [],
    },
    "state_backends": {"aws_s3": [], "gcs": [], "azure_blob": [], "alibaba_oss": []},
    "managed_scopes": {"aws_accounts": [], "azure_subscriptions": [], "gcp_projects": [], "alibaba_accounts": []},
    "asset_criticality": [],
    "iocs": {"file": None, "include_third_party": True},
    "privacy": {"human_principal_mode": "pseudonymize", "dpia_reference": None,
                "pseudonym_key_env": "HCSEC_PSEUDONYM_KEY"},
    "residency": {"run_location": "global"},
    "github": {
        "protected_branches": ["main", "master"],
        "allowed_dispatchers": [],
        "hcp_terraform_integration_actors": [],
        "excluded_bot_branch_prefixes": ["dependabot/", "renovate/"],
        "allowed_runner_groups": {},
    },
    "hcp_terraform_baseline": {"expected_run_sources": {}, "expected_run_creators": {}},
    "thresholds": {},
    "change_ref_pattern": r"\b(?:CHG|CR|RFC)[-_ ]?\d{4,}\b",
}


class ConfigError(ValueError):
    pass


def deep_merge(base: dict, override: dict) -> dict:
    merged = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def load_config(path: str | Path | None) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULTS)
    base_dir = Path.cwd()
    if path:
        p = Path(path)
        with open(p, encoding="utf-8") as handle:
            user = yaml.safe_load(handle) or {}
        if not isinstance(user, dict):
            raise ConfigError("configuration root must be a mapping")
        cfg = deep_merge(cfg, user)
        base_dir = p.parent
    for key in ("identities", "change_records"):
        value = cfg["baseline"].get(key)
        if value:
            cfg["baseline"][key] = str((base_dir / value).resolve())
    if cfg["iocs"].get("file"):
        cfg["iocs"]["file"] = str((base_dir / cfg["iocs"]["file"]).resolve())
    validate(cfg)
    return cfg


def window_bounds(cfg: dict) -> tuple:
    start = parse_ts(cfg["window"]["start"])
    end = parse_ts(cfg["window"]["end"]) if cfg["window"].get("end") else now_utc()
    return start, end


def suspension_bounds(cfg: dict) -> tuple:
    sus = cfg["hcp_terraform"].get("suspension") or {}
    if not sus.get("start"):
        return None, None
    start = parse_ts(sus["start"])
    end = parse_ts(sus["end"]) if sus.get("end") else None
    return start, end


def validate(cfg: dict) -> None:
    start, end = window_bounds(cfg)
    if end <= start:
        raise ConfigError("window.end must be after window.start")
    if cfg["residency"]["run_location"] not in ("global", "cn-mainland"):
        raise ConfigError("residency.run_location must be 'global' or 'cn-mainland'")
    if cfg["correlation"]["run_tolerance_minutes"] < 0:
        raise ConfigError("correlation.run_tolerance_minutes must be >= 0")
    for item in cfg.get("asset_criticality", []):
        if item.get("level") not in ("critical", "high", "medium", "low"):
            raise ConfigError(f"asset_criticality level invalid: {item}")
