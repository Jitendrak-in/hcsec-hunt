"""Configuration the normalizers need: state backends, protected branches and integration actors."""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any


@dataclass
class NormalizeContext:
    state_backends: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    protected_branches: list[str] = field(default_factory=lambda: ["main", "master"])
    hcp_terraform_hostname: str = "app.terraform.io"
    integration_actors: list[str] = field(default_factory=list)
    excluded_bot_branch_prefixes: list[str] = field(default_factory=lambda: ["dependabot/", "renovate/"])

    @classmethod
    def from_config(cls, cfg: dict[str, Any]) -> "NormalizeContext":
        gh = cfg.get("github", {})
        return cls(
            state_backends=cfg.get("state_backends", {}),
            protected_branches=gh.get("protected_branches", ["main", "master"]),
            hcp_terraform_hostname=cfg.get("hcp_terraform", {}).get("hostname", "app.terraform.io"),
            integration_actors=gh.get("hcp_terraform_integration_actors", []),
            excluded_bot_branch_prefixes=gh.get("excluded_bot_branch_prefixes", []),
        )

    def is_state_object(self, kind: str, bucket: str, key: str) -> bool:
        for backend in self.state_backends.get(kind, []) or []:
            if backend.get("bucket") and backend["bucket"] != bucket:
                continue
            if backend.get("account") and backend["account"] != bucket:
                continue
            prefix = backend.get("key_prefix") or backend.get("container") or ""
            if not prefix or key.startswith(prefix):
                return True
        return False

    def ref_is_protected(self, ref: str | None) -> bool | None:
        """'refs/heads/main', 'main', 'org/repo/.github/workflows/x.yml@refs/heads/main' -> True/False."""
        if not ref:
            return None
        if "@" in ref:
            ref = ref.rsplit("@", 1)[1]
        if ref.startswith("refs/tags/"):
            return True
        branch = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref
        if ref.startswith("refs/pull/"):
            return False
        return any(fnmatch.fnmatchcase(branch, pattern) for pattern in self.protected_branches)

    def excluded_bot_branch(self, branch: str | None) -> bool:
        return bool(branch) and any(branch.startswith(p) for p in self.excluded_bot_branch_prefixes)
