"""Workload-identity trust review (NHI-003) for AWS role trust policies, Entra federated identity
credentials and Google Cloud workload identity providers. Input is JSON exported with read-only CLI
calls (see queries/aws/cli.sh and queries/azure/cli.sh)."""
from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

ISSUERS = {"app.terraform.io": "hcp_terraform", "token.actions.githubusercontent.com": "github_actions"}


def review_file(path: str | Path, hcp_hostname: str = "app.terraform.io") -> list[dict[str, Any]]:
    issuers = dict(ISSUERS)
    issuers[hcp_hostname] = "hcp_terraform"
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = []
    for item in _roles(data):
        rows.extend(_review_aws_role(item, issuers))
    for item in _list(data, ("federatedIdentityCredentials", "value")):
        if isinstance(item, dict) and "issuer" in item and "subject" in item:
            rows.extend(_review_fic(item, issuers))
    if isinstance(data, dict) and "oidc" in data and "name" in data:
        rows.extend(_review_wif_provider(data))
    for item in _list(data, ("workloadIdentityPoolProviders",)):
        rows.extend(_review_wif_provider(item))
    return rows


def _roles(data: Any) -> list[dict]:
    if isinstance(data, dict) and "Role" in data:
        return [data["Role"]]
    if isinstance(data, dict) and "Roles" in data:
        return data["Roles"]
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict) and "AssumeRolePolicyDocument" in d]
    return []


def _list(data: Any, keys: tuple[str, ...]) -> list:
    if isinstance(data, list):
        return data
    for key in keys:
        if isinstance(data, dict) and isinstance(data.get(key), list):
            return data[key]
    return []


def _review_aws_role(role: dict, issuers: dict[str, str]) -> list[dict[str, Any]]:
    doc = role.get("AssumeRolePolicyDocument") or {}
    if isinstance(doc, str):
        doc = json.loads(urllib.parse.unquote(doc))
    rows = []
    for stmt in doc.get("Statement", []) if isinstance(doc.get("Statement"), list) else [doc.get("Statement", {})]:
        if stmt.get("Effect") != "Allow":
            continue
        federated = (stmt.get("Principal") or {}).get("Federated")
        federated = federated if isinstance(federated, list) else [federated]
        for provider in filter(None, federated):
            host = next((h for h in issuers if provider.endswith(f"oidc-provider/{h}")), None)
            if not host:
                continue
            platform = issuers[host]
            cond = stmt.get("Condition") or {}
            aud = _cond_values(cond, f"{host}:aud")
            sub = _cond_values(cond, f"{host}:sub")
            base = {"rule_id": "NHI-003", "resource": role.get("Arn") or role.get("RoleName"), "issuer": host}
            if not aud:
                rows.append({**base, "severity": "high", "detail": "no aud condition"})
            if not sub:
                rows.append({**base, "severity": "critical", "detail": "no sub condition: any subject from this issuer can assume the role"})
                continue
            for pattern in sub:
                verdict = classify_subject(platform, pattern)
                if verdict:
                    rows.append({**base, "severity": verdict[0], "detail": f"sub '{pattern}': {verdict[1]}"})
    return rows


def _cond_values(cond: dict, key: str) -> list[str]:
    values: list[str] = []
    for operator, block in cond.items():
        if not isinstance(block, dict):
            continue
        for k, v in block.items():
            if k.lower() == key.lower():
                values.extend(v if isinstance(v, list) else [v])
    return values


def classify_subject(platform: str, pattern: str) -> tuple[str, str] | None:
    if pattern.strip() in ("*", ""):
        return "critical", "wildcard subject"
    if platform == "hcp_terraform":
        parts = pattern.split(":")
        if len(parts) < 2 or parts[0] != "organization" or "*" in parts[1]:
            return "critical", "organization not pinned, so other HCP Terraform organizations may match"
        if pattern.endswith(":*") and len(parts) <= 3:
            return "medium", "organization-wide: every project and workspace in the organization"
        if len(parts) >= 6 and "*" in parts[5]:
            return "medium", "workspace wildcard"
        if len(parts) >= 4 and "*" in parts[3]:
            return "medium", "project wildcard"
        return None
    if platform == "github_actions":
        if not pattern.startswith("repo:") or "*" in pattern.split(":")[1].split("/")[0]:
            return "critical", "repository owner not pinned"
        repo = pattern.split(":")[1]
        if repo.endswith("/*"):
            return "medium", "every repository in the organization"
        if pattern.endswith(":*") or ":ref:refs/heads/*" in pattern:
            return "medium", "any branch, including unprotected ones"
        return None
    return None


def _review_fic(fic: dict, issuers: dict[str, str]) -> list[dict[str, Any]]:
    issuer = (fic.get("issuer") or "").replace("https://", "").rstrip("/")
    platform = issuers.get(issuer)
    if not platform:
        return [{"rule_id": "NHI-003", "resource": fic.get("name"), "issuer": issuer, "severity": "info",
                 "detail": "issuer outside HCP Terraform and GitHub; confirm it is expected"}]
    verdict = classify_subject(platform, fic.get("subject") or "")
    if verdict:
        return [{"rule_id": "NHI-003", "resource": fic.get("name"), "issuer": issuer, "severity": verdict[0],
                 "detail": f"subject '{fic.get('subject')}': {verdict[1]}"}]
    return []


def _review_wif_provider(provider: dict) -> list[dict[str, Any]]:
    issuer = ((provider.get("oidc") or {}).get("issuerUri") or "").replace("https://", "").rstrip("/")
    condition = provider.get("attributeCondition")
    rows = []
    if not condition:
        rows.append({"rule_id": "NHI-003", "resource": provider.get("name"), "issuer": issuer, "severity": "critical",
                     "detail": "no attributeCondition: any token from this issuer can federate"})
    elif issuer in ISSUERS and "organization" not in condition and "repository_owner" not in condition \
            and "repository" not in condition and "terraform_organization" not in condition:
        rows.append({"rule_id": "NHI-003", "resource": provider.get("name"), "issuer": issuer, "severity": "high",
                     "detail": f"attributeCondition does not pin an organization or repository owner: {condition}"})
    return rows
