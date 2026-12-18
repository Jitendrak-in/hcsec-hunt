"""Terraform state scanner: which resources and attributes put secrets in state. Values are never read
into output: the report carries resource addresses and attribute paths only."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# resource type -> attributes that hold secret material when set
SECRET_ATTRIBUTES: dict[str, list[str]] = {
    "aws_iam_access_key": ["secret", "ses_smtp_password_v4", "encrypted_secret"],
    "aws_iam_user_login_profile": ["password", "encrypted_password"],
    "aws_db_instance": ["password"],
    "aws_rds_cluster": ["master_password"],
    "aws_secretsmanager_secret_version": ["secret_string", "secret_binary"],
    "aws_ssm_parameter": ["value"],
    "tls_private_key": ["private_key_pem", "private_key_openssh", "private_key_pem_pkcs8"],
    "random_password": ["result", "bcrypt_hash"],
    "azuread_application_password": ["value"],
    "azuread_service_principal_password": ["value"],
    "azuread_application_certificate": ["value"],
    "azurerm_key_vault_secret": ["value"],
    "azurerm_storage_account": ["primary_access_key", "secondary_access_key", "primary_connection_string",
                                "secondary_connection_string"],
    "google_service_account_key": ["private_key"],
    "google_sql_user": ["password"],
    "google_secret_manager_secret_version": ["secret_data"],
    "alicloud_ram_access_key": ["secret", "encrypted_secret"],
    "alicloud_ram_login_profile": ["password"],
    "alicloud_kms_secret": ["secret_data"],
    "vault_token": ["client_token"],
    "kubernetes_secret": ["data", "binary_data"],
    "kubernetes_secret_v1": ["data", "binary_data"],
    "github_actions_secret": ["plaintext_value", "encrypted_value"],
    "tfe_team_token": ["token"],
    "tfe_organization_token": ["token"],
    "tfe_agent_token": ["token"],
}
POSSIBLE_SECRET_TYPES = {"random_string": ["result"]}


def scan_state_file(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    with open(p, encoding="utf-8") as handle:
        state = json.load(handle)
    rows: list[dict[str, Any]] = []
    for name, output in (state.get("outputs") or {}).items():
        if output.get("sensitive"):
            rows.append({"file": str(p), "address": f"output.{name}", "type": "output", "attribute": "value",
                         "reason": "output marked sensitive", "confidence": "high"})
    for res in state.get("resources") or []:
        if res.get("mode") != "managed" and res.get("mode") != "data":
            continue
        rtype = res.get("type", "")
        base = ".".join(filter(None, [res.get("module"), ("data." if res.get("mode") == "data" else "") + rtype,
                                      res.get("name")]))
        for inst in res.get("instances") or []:
            address = base + (f"[{json.dumps(inst['index_key'])}]" if "index_key" in inst else "")
            attrs = inst.get("attributes") or {}
            flagged: set[str] = set()
            for attr in SECRET_ATTRIBUTES.get(rtype, []):
                if attrs.get(attr) not in (None, "", [], {}):
                    if rtype == "aws_ssm_parameter" and attrs.get("type") != "SecureString":
                        continue
                    flagged.add(attr)
                    rows.append({"file": str(p), "address": address, "type": rtype, "attribute": attr,
                                 "reason": "resource type stores secret material in state", "confidence": "high"})
            for attr in POSSIBLE_SECRET_TYPES.get(rtype, []):
                if attrs.get(attr):
                    rows.append({"file": str(p), "address": address, "type": rtype, "attribute": attr,
                                 "reason": "often used as a secret", "confidence": "medium"})
            for path_items in inst.get("sensitive_attributes") or []:
                attr_path = _path_text(path_items)
                if attr_path and attr_path.split(".")[0] not in flagged:
                    rows.append({"file": str(p), "address": address, "type": rtype, "attribute": attr_path,
                                 "reason": "attribute marked sensitive by the provider", "confidence": "high"})
    return rows


def _path_text(items: Any) -> str:
    if isinstance(items, dict) and "path" in items:  # newer state format wraps the path
        items = items["path"]
    parts = []
    for step in items or []:
        if isinstance(step, dict):
            value = step.get("value")
            parts.append(str(value))
    return ".".join(parts)
