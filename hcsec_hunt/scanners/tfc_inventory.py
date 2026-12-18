"""HCP Terraform inventory review (NHI-001): credentials stored as workspace variables or variable sets.

Input: the inventory JSON written by `hcsec-hunt collect hcp-terraform --inventory`. Values are never
collected; non-sensitive values are replaced by the collector before the file is written.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

CREDENTIAL_KEYS = re.compile(
    r"^(AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN|ARM_CLIENT_SECRET|ARM_CLIENT_CERTIFICATE.*|"
    r"ARM_ACCESS_KEY|AZURE_CLIENT_SECRET|GOOGLE_CREDENTIALS|GOOGLE_APPLICATION_CREDENTIALS|GOOGLE_OAUTH_ACCESS_TOKEN|"
    r"ALICLOUD_ACCESS_KEY|ALICLOUD_SECRET_KEY|ALIBABA_CLOUD_ACCESS_KEY_.*|VAULT_TOKEN|TFE_TOKEN|TF_TOKEN_.*|"
    r"GITHUB_TOKEN|GITLAB_TOKEN|.*_PRIVATE_KEY|.*_PASSWORD|.*_API_KEY|.*_SECRET)$",
    re.IGNORECASE,
)
DYNAMIC_KEYS = re.compile(r"^TFC_(AWS|AZURE|GCP|VAULT|KUBERNETES|HCP)_(PROVIDER_AUTH|RUN_ROLE_ARN|PLAN_ROLE_ARN|"
                          r"APPLY_ROLE_ARN|RUN_CLIENT_ID|RUN_SERVICE_ACCOUNT_EMAIL|WORKLOAD_PROVIDER_NAME)", re.I)


def review_inventory(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = []
    dynamic: dict[str, list[str]] = {}
    variables = list(data.get("variables", []))
    for varset in data.get("varsets", []):
        for var in varset.get("variables", []):
            variables.append({**var, "workspace": f"varset:{varset.get('name')}",
                              "applies_to": varset.get("workspaces") or ("global" if varset.get("global") else [])})
    for var in variables:
        key = var.get("key") or ""
        where = var.get("workspace")
        if DYNAMIC_KEYS.match(key):
            dynamic.setdefault(where, []).append(key)
            continue
        if CREDENTIAL_KEYS.match(key):
            sensitive = bool(var.get("sensitive"))
            rows.append({
                "rule_id": "NHI-001", "workspace": where, "key": key, "category": var.get("category"),
                "sensitive": sensitive, "applies_to": var.get("applies_to"),
                "severity": "high" if sensitive else "critical",
                "detail": ("credential stored as a sensitive variable in HCP Terraform" if sensitive else
                           "credential stored as a NON-sensitive variable: readable by anyone with variable read access"),
            })
    return {"organization": data.get("organization"), "findings": rows, "dynamic_credentials": dynamic,
            "agent_pools": data.get("agent_pools", []), "oauth_clients": data.get("oauth_clients", [])}
