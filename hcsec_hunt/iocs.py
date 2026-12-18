"""Indicator matching for HCSEC-2026-64 (official) and related third-party research."""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path

from .schema import UnifiedEvent

DEFAULT_FILE = Path(__file__).parent / "data" / "iocs.csv"


@dataclass
class IOCSet:
    ips: dict[str, dict] = field(default_factory=dict)
    domains: dict[str, dict] = field(default_factory=dict)
    accounts: dict[str, dict] = field(default_factory=dict)
    branch_patterns: list[tuple[re.Pattern, dict]] = field(default_factory=list)
    workflow_patterns: list[tuple[re.Pattern, dict]] = field(default_factory=list)
    user_agents: dict[str, dict] = field(default_factory=dict)
    hashes: dict[str, dict] = field(default_factory=dict)
    pr_titles: dict[str, dict] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path | None = None, include_third_party: bool = True) -> "IOCSet":
        iocs = cls()
        with open(path or DEFAULT_FILE, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                official = row.get("official", "").strip().lower() == "yes"
                if not official and not include_third_party:
                    continue
                meta = {"indicator": row["indicator"], "source": row.get("source"), "official": official,
                        "notes": row.get("notes")}
                kind, value = row["type"].strip(), row["indicator"].strip()
                if kind == "ip":
                    iocs.ips[value] = meta
                elif kind == "domain":
                    iocs.domains[value.lower()] = meta
                elif kind == "account":
                    iocs.accounts[value.lower()] = meta
                elif kind == "branch_regex":
                    iocs.branch_patterns.append((re.compile(value), meta))
                elif kind == "workflow_file_regex":
                    iocs.workflow_patterns.append((re.compile(value), meta))
                elif kind == "user_agent":
                    iocs.user_agents[value.lower()] = meta
                elif kind == "sha256":
                    iocs.hashes[value.lower()] = meta
                elif kind == "pr_title":
                    iocs.pr_titles[value.lower()] = meta
        return iocs

    def match_domain(self, host: str | None) -> dict | None:
        if not host:
            return None
        host = host.lower().rstrip(".")
        for domain, meta in self.domains.items():
            if host == domain or host.endswith("." + domain):
                return meta
        return None

    def match_event(self, ev: UnifiedEvent) -> list[dict]:
        """Strong matches (IP, account, branch, workflow file) and weak ones (user agent) for one event."""
        hits: list[dict] = []
        if ev.source_ip and ev.source_ip in self.ips:
            hits.append({**self.ips[ev.source_ip], "field": "source_ip", "strength": "strong"})
        token_ip = ev.attributes.get("token_ip")
        if token_ip and token_ip in self.ips:
            hits.append({**self.ips[token_ip], "field": "token_ip", "strength": "strong"})
        if ev.principal_id and ev.principal_id.lower() in self.accounts:
            hits.append({**self.accounts[ev.principal_id.lower()], "field": "actor", "strength": "strong"})
        for branch_field in ("head_branch", "ref_branch", "branch"):
            branch = ev.attributes.get(branch_field)
            if branch:
                for pattern, meta in self.branch_patterns:
                    if pattern.search(branch):
                        hits.append({**meta, "field": branch_field, "strength": "strong"})
                        break
        ref = ev.attributes.get("job_workflow_ref") or ""
        workflow_file = ref.split("@")[0].rsplit("/", 1)[-1] if ref else ev.attributes.get("workflow_file")
        if workflow_file:
            for pattern, meta in self.workflow_patterns:
                if pattern.search(workflow_file):
                    hits.append({**meta, "field": "workflow_file", "strength": "strong"})
                    break
        if ev.user_agent and ev.user_agent.lower() in self.user_agents:
            hits.append({**self.user_agents[ev.user_agent.lower()], "field": "user_agent", "strength": "weak"})
        return hits
