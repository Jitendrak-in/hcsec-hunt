"""Approved-automation baseline: identity inventory, deployment windows and change records."""
from __future__ import annotations

import csv
import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

import yaml

from .schema import UnifiedEvent
from .timeutil import parse_ts

DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
_WINDOW = re.compile(
    r"^(?P<days>daily|[A-Za-z]{3}(?:-[A-Za-z]{3})?(?:,[A-Za-z]{3}(?:-[A-Za-z]{3})?)*)\s+"
    r"(?P<start>\d{2}:\d{2})-(?P<end>\d{2}:\d{2})(?:\s+UTC)?$"
)


class BaselineError(ValueError):
    pass


@dataclass
class Identity:
    key: str
    platform: str
    owner: str | None = None
    privilege_tier: int = 2
    description: str | None = None
    principal_patterns: list[str] = field(default_factory=list)
    app_ids: list[str] = field(default_factory=list)
    object_ids: list[str] = field(default_factory=list)
    logins: list[str] = field(default_factory=list)
    credential: str = "unknown"
    issuer: str | None = None
    allowed_subjects: list[str] = field(default_factory=list)
    allowed_callers: list[str] = field(default_factory=list)
    run_sources: list[dict[str, Any]] = field(default_factory=list)
    allowed_source_cidrs: list[str] = field(default_factory=list)
    allowed_regions: list[str] = field(default_factory=list)
    expected_user_agents: list[str] = field(default_factory=list)
    deployment_windows: list[str] = field(default_factory=list)
    known_key_ids: list[str] = field(default_factory=list)
    held_in_hcp_terraform: bool = False
    lineage: str | None = None
    allowed_runner_groups: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._networks = [ipaddress.ip_network(c, strict=False) for c in self.allowed_source_cidrs]
        self._windows = [parse_window(w) for w in self.deployment_windows]

    # ---------------------------------------------------------------- checks used as rule contexts
    def ip_allowed(self, ip: str | None) -> bool | None:
        """None when not enforced or not checkable (service principals, internal callers)."""
        if not self._networks or not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None  # AWS service names, 'private', 'gce-internal-ip'
        return any(addr in net for net in self._networks)

    def region_allowed(self, region: str | None) -> bool | None:
        if not self.allowed_regions or not region:
            return None
        return region in self.allowed_regions or region == "global"

    def user_agent_allowed(self, ua: str | None) -> bool | None:
        if not self.expected_user_agents or not ua:
            return None
        if ua.startswith("AWS Internal") or ua.endswith(".amazonaws.com"):
            return None
        return any(token.lower() in ua.lower() for token in self.expected_user_agents)

    def in_window(self, when: datetime) -> bool | None:
        if not self._windows:
            return None
        return any(w(when) for w in self._windows)

    def subject_allowed(self, subject: str | None) -> bool | None:
        if not self.allowed_subjects or not subject:
            return None
        return any(fnmatch.fnmatchcase(subject, pattern) for pattern in self.allowed_subjects)

    def caller_allowed(self, caller: str | None) -> bool | None:
        if not self.allowed_callers or not caller:
            return None
        return any(fnmatch.fnmatch(caller.lower(), p.lower()) for p in self.allowed_callers)


def parse_window(spec: str):
    """'Mon-Fri 06:00-20:00 UTC', 'Sat,Sun 10:00-12:00', 'daily 00:00-23:59' -> predicate(datetime)."""
    match = _WINDOW.match(spec.strip())
    if not match:
        raise BaselineError(f"bad deployment window: {spec!r}")
    days: set[int] = set()
    if match.group("days").lower() == "daily":
        days = set(range(7))
    else:
        for part in match.group("days").lower().split(","):
            if "-" in part:
                a, b = part.split("-")
                ia, ib = DAYS.index(a), DAYS.index(b)
                days.update(range(ia, ib + 1) if ia <= ib else list(range(ia, 7)) + list(range(0, ib + 1)))
            else:
                days.add(DAYS.index(part))
    start = tuple(int(x) for x in match.group("start").split(":"))
    end = tuple(int(x) for x in match.group("end").split(":"))

    def predicate(when: datetime) -> bool:
        hm = (when.hour, when.minute)
        if when.weekday() not in days:
            return False
        return start <= hm <= end if start <= end else (hm >= start or hm <= end)

    return predicate


class IdentityInventory:
    def __init__(self, identities: Iterable[Identity] = ()):
        self.identities: list[Identity] = list(identities)
        self.by_key = {i.key: i for i in self.identities}
        if len(self.by_key) != len(self.identities):
            raise BaselineError("duplicate identity keys in inventory")

    @classmethod
    def load(cls, path: str | Path | None) -> "IdentityInventory":
        if not path:
            return cls([])
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        items = data.get("identities", [])
        known = set(Identity.__dataclass_fields__)
        identities = []
        for item in items:
            unknown = set(item) - known
            if unknown:
                raise BaselineError(f"identity {item.get('key')}: unknown fields {sorted(unknown)}")
            identities.append(Identity(**item))
        return cls(identities)

    def get(self, key: str | None) -> Identity | None:
        return self.by_key.get(key) if key else None

    def match_principal(self, event: UnifiedEvent) -> Identity | None:
        candidates = [event.principal_id, event.principal_display]
        app_id = event.attributes.get("app_id")
        object_id = event.attributes.get("object_id")
        for ident in self.identities:
            if app_id and app_id.lower() in (a.lower() for a in ident.app_ids):
                return ident
            if object_id and object_id.lower() in (o.lower() for o in ident.object_ids):
                return ident
            if event.provider == "github" and event.principal_id and event.principal_id in ident.logins:
                return ident
            for value in candidates:
                if value and _match_any(value, ident.principal_patterns):
                    return ident
        return None

    def match_target(self, event: UnifiedEvent) -> Identity | None:
        """Identity acted upon: the role being assumed, the app receiving a credential, the SA impersonated."""
        attrs = event.attributes
        targets: list[str] = []
        for key in ("target_role_arn", "target_service_account", "target_principal"):
            if attrs.get(key):
                targets.append(attrs[key])
        targets.extend(attrs.get("target_ids") or [])
        for ident in self.identities:
            for target in targets:
                if _match_any(target, ident.principal_patterns):
                    return ident
                if target.lower() in (a.lower() for a in ident.app_ids + ident.object_ids):
                    return ident
        return None


def _match_any(value: str, patterns: list[str]) -> bool:
    low = value.lower()
    return any(fnmatch.fnmatch(low, p.lower()) for p in patterns)


@dataclass
class ChangeRecord:
    change_id: str
    state: str
    change_type: str
    start: datetime
    end: datetime
    identities: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)
    workspaces: list[str] = field(default_factory=list)
    repos: list[str] = field(default_factory=list)
    principals: list[str] = field(default_factory=list)
    approver: str | None = None

    def covers_time(self, when: datetime) -> bool:
        return self.start <= when <= self.end


class ChangeRecords:
    """ITSM export. Columns: change_id,state,type,start_utc,end_utc,identities,scopes,workspaces,repos,principals,approver.
    List cells are semicolon-separated glob patterns."""

    def __init__(self, records: Iterable[ChangeRecord] = (), approved_states: Iterable[str] = ()):
        self.records = list(records)
        self.approved_states = {s.lower() for s in approved_states}

    @classmethod
    def load(cls, path: str | Path | None, approved_states: Iterable[str]) -> "ChangeRecords":
        if not path:
            return cls([], approved_states)
        records = []
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                try:
                    records.append(ChangeRecord(
                        change_id=row["change_id"].strip(),
                        state=row.get("state", "").strip().lower(),
                        change_type=row.get("type", "normal").strip().lower(),
                        start=parse_ts(row["start_utc"]),
                        end=parse_ts(row["end_utc"]),
                        identities=_split(row.get("identities")),
                        scopes=_split(row.get("scopes")),
                        workspaces=_split(row.get("workspaces")),
                        repos=_split(row.get("repos")),
                        principals=_split(row.get("principals")),
                        approver=(row.get("approver") or "").strip() or None,
                    ))
                except (KeyError, ValueError) as exc:
                    raise BaselineError(f"change record row invalid: {row}: {exc}") from exc
        return cls(records, approved_states)

    def covering(self, when: datetime, identity_key: str | None = None, principal: str | None = None,
                 scope: str | None = None, workspace: str | None = None, repo: str | None = None) -> ChangeRecord | None:
        for rec in self.records:
            if rec.state not in self.approved_states or not rec.covers_time(when):
                continue
            hits = [
                identity_key and _match_any(identity_key, rec.identities),
                principal and _match_any(principal, rec.principals),
                workspace and _match_any(workspace, rec.workspaces),
                repo and _match_any(repo, rec.repos),
            ]
            scope_ok = not rec.scopes or (scope is not None and _match_any(scope, rec.scopes))
            if any(hits) and scope_ok:
                return rec
        return None


def _split(cell: str | None) -> list[str]:
    return [p.strip() for p in (cell or "").split(";") if p.strip()]
