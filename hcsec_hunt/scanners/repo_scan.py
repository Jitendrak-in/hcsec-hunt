"""Repository scanner: workflow pinning and triggers, Terraform lock files, and git history in the window.

Read-only: files are parsed in place and git is invoked only with `log` and `ls-files`.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

SHA_PIN = re.compile(r"^[0-9a-f]{40}$")
_LOCK_PROVIDER = re.compile(r'provider\s+"(?P<source>[^"]+)"\s*\{(?P<body>.*?)\n\}', re.S)
_LOCK_VERSION = re.compile(r'version\s*=\s*"(?P<v>[^"]+)"')
_LOCK_HASHES = re.compile(r'"(?P<h>(?:h1|zh):[^"]+)"')
OFFICIAL_REGISTRY = "registry.terraform.io"
GIT_READ_COMMANDS = {"log", "ls-files", "rev-parse"}


def _uses_entries(node: Any, path: str = "") -> list[tuple[str, str]]:
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                found.append((path, value))
            else:
                found.extend(_uses_entries(value, f"{path}.{key}" if path else str(key)))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            found.extend(_uses_entries(value, f"{path}[{i}]"))
    return found


def scan_workflow(path: Path, repo_root: Path) -> list[dict[str, Any]]:
    rel = str(path.relative_to(repo_root))
    text = path.read_text(encoding="utf-8", errors="replace")
    rows: list[dict[str, Any]] = []
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        return [{"rule_id": "CI-SUP-001", "file": rel, "severity": "info", "detail": f"unparseable workflow: {exc}"}]
    if not isinstance(doc, dict):
        return rows
    # PyYAML reads the bare key `on` as boolean True.
    triggers = doc.get("on", doc.get(True, {}))
    trigger_names = set(triggers) if isinstance(triggers, (dict, list)) else {triggers} if triggers else set()
    for where, ref in _uses_entries(doc):
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        action, _, version = ref.partition("@")
        pinned = bool(SHA_PIN.match(version))
        if not pinned:
            hashicorp = action.lower().startswith("hashicorp/")
            rows.append({"rule_id": "CI-SUP-001", "file": rel, "location": where, "uses": ref,
                         "severity": "medium" if hashicorp else "low",
                         "detail": ("HashiCorp action pinned by mutable ref" if hashicorp else
                                    "action pinned by mutable ref") + f" '{version or '(none)'}'"})
    perms = _collect_permissions(doc)
    uses_secrets = "secrets." in text
    risky = trigger_names & {"pull_request_target", "workflow_run"}
    if risky and (perms.get("id-token") == "write" or uses_secrets):
        rows.append({"rule_id": "CI-SUP-003", "file": rel, "severity": "medium",
                     "detail": f"trigger {sorted(risky)} with "
                               f"{'id-token: write' if perms.get('id-token') == 'write' else 'secrets usage'}"})
    if re.search(r"secrets:\s*inherit", text):
        rows.append({"rule_id": "CI-SUP-003", "file": rel, "severity": "low",
                     "detail": "secrets: inherit passes every secret to a reusable workflow"})
    return rows


def _collect_permissions(doc: dict) -> dict[str, str]:
    perms: dict[str, str] = {}
    def merge(block: Any) -> None:
        if isinstance(block, dict):
            for k, v in block.items():
                if v == "write" or perms.get(k) != "write":
                    perms[str(k)] = str(v)
        elif block == "write-all":
            perms["id-token"] = "write"
    merge(doc.get("permissions"))
    for job in (doc.get("jobs") or {}).values():
        if isinstance(job, dict):
            merge(job.get("permissions"))
    return perms


def parse_lock_file(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    providers = []
    for match in _LOCK_PROVIDER.finditer(text):
        body = match.group("body")
        version = _LOCK_VERSION.search(body)
        providers.append({"source": match.group("source"), "version": version.group("v") if version else None,
                          "hashes": len(_LOCK_HASHES.findall(body))})
    return providers


def scan_lock_files(repo_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    inventory, rows = [], []
    lock_dirs = set()
    for lock in repo_root.rglob(".terraform.lock.hcl"):
        if ".terraform" in lock.parts[:-1]:
            continue
        lock_dirs.add(lock.parent)
        for prov in parse_lock_file(lock):
            entry = {"file": str(lock.relative_to(repo_root)), **prov}
            inventory.append(entry)
            if not prov["source"].startswith(OFFICIAL_REGISTRY + "/"):
                rows.append({"rule_id": "CI-SUP-001", "file": entry["file"], "severity": "medium",
                             "detail": f"provider {prov['source']} not from {OFFICIAL_REGISTRY}"})
            elif not prov["source"].startswith(f"{OFFICIAL_REGISTRY}/hashicorp/"):
                rows.append({"rule_id": "CI-SUP-001", "file": entry["file"], "severity": "info",
                             "detail": f"provider {prov['source']} {prov['version']} is outside HashiCorp's "
                                       "verified scope (third-party, community or partner)"})
    for tf in repo_root.rglob("*.tf"):
        if ".terraform" in tf.parts:
            continue
        text = tf.read_text(encoding="utf-8", errors="replace")
        if "required_providers" in text and tf.parent not in lock_dirs and not _is_child_module(tf.parent, repo_root):
            rows.append({"rule_id": "CI-SUP-001", "file": str(tf.relative_to(repo_root)), "severity": "low",
                         "detail": "root module declares providers but has no committed .terraform.lock.hcl"})
            lock_dirs.add(tf.parent)
    return inventory, rows


def _is_child_module(directory: Path, root: Path) -> bool:
    return "modules" in directory.relative_to(root).parts


def _git(repo_root: Path, *args: str) -> str | None:
    if args[0] not in GIT_READ_COMMANDS:
        raise PermissionError(f"git {args[0]} is not a read-only command")
    if shutil.which("git") is None or not (repo_root / ".git").exists():
        return None
    proc = subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, text=True, timeout=120)
    return proc.stdout if proc.returncode == 0 else None


def git_changes(repo_root: Path, since: str, until: str) -> list[dict[str, Any]]:
    out = _git(repo_root, "log", f"--since={since}", f"--until={until}", "--name-only",
               "--format=@@%H|%aI|%an|%s", "--", ".github/workflows", "*.terraform.lock.hcl", "*.tf")
    rows: list[dict[str, Any]] = []
    if not out:
        return rows
    commit = None
    for line in out.splitlines():
        if line.startswith("@@"):
            sha, date, author, subject = (line[2:].split("|", 3) + ["", "", ""])[:4]
            commit = {"commit": sha, "date": date, "author": author, "subject": subject}
        elif line.strip() and commit:
            kind = "workflow" if line.startswith(".github/workflows") else (
                "lock_file" if line.endswith(".terraform.lock.hcl") else "terraform")
            if kind == "terraform" and "required_version" not in (_git(repo_root, "log", "-1", "-p", "--format=",
                                                                       commit["commit"], "--", line) or ""):
                continue
            rows.append({"rule_id": "CI-SUP-002", **commit, "file": line, "kind": kind, "severity": "medium",
                         "detail": f"{kind} changed inside the investigation window"})
    return rows


def scan_repo(repo_root: str | Path, since: str | None = None, until: str | None = None) -> dict[str, Any]:
    root = Path(repo_root)
    findings: list[dict[str, Any]] = []
    workflows = sorted((root / ".github" / "workflows").glob("*.y*ml")) if (root / ".github" / "workflows").exists() else []
    for wf in workflows:
        findings.extend(scan_workflow(wf, root))
    lock_inventory, lock_rows = scan_lock_files(root)
    findings.extend(lock_rows)
    if since and until:
        findings.extend(git_changes(root, since, until))
    return {"repo": root.name, "default_branch_workflows": [str(w.relative_to(root)) for w in workflows],
            "providers": lock_inventory, "findings": findings}
