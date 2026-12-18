"""Privacy and data-residency guards.

Human principals in report output are pseudonymised by default with a keyed HMAC, so analysts can
follow one person's activity across sources without the report naming them. Clear names need a DPIA
reference in the configuration. Raw evidence is never altered.

Mainland-China regions: events from those regions are processed only when the toolkit runs in region
(residency.run_location: cn-mainland). Elsewhere they are skipped and counted as a telemetry gap.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass

MODES = ("pseudonymize", "redact", "clear")
_MAINLAND = re.compile(r"^cn-(?!hongkong)", re.IGNORECASE)


class PrivacyConfigError(ValueError):
    pass


class ResidencyError(RuntimeError):
    pass


@dataclass
class Pseudonymizer:
    mode: str = "pseudonymize"
    key: bytes = b""
    dpia_reference: str | None = None

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise PrivacyConfigError(f"human_principal_mode must be one of {MODES}")
        if self.mode == "clear" and not (self.dpia_reference or "").strip():
            raise PrivacyConfigError(
                "human_principal_mode 'clear' needs privacy.dpia_reference: cross-source correlation of "
                "human identities is high-risk processing and requires an approved DPIA first"
            )
        if self.mode == "pseudonymize" and len(self.key) < 16:
            raise PrivacyConfigError("pseudonymisation key must be at least 16 bytes (set HCSEC_PSEUDONYM_KEY)")

    @classmethod
    def from_config(cls, privacy_cfg: dict) -> "Pseudonymizer":
        mode = privacy_cfg.get("human_principal_mode", "pseudonymize")
        key_env = privacy_cfg.get("pseudonym_key_env", "HCSEC_PSEUDONYM_KEY")
        key = os.environ.get(key_env, "").encode("utf-8")
        return cls(mode=mode, key=key, dpia_reference=privacy_cfg.get("dpia_reference"))

    def principal(self, value: str | None, principal_class: str) -> str | None:
        """Automation identities stay in clear; human and unknown principals follow the mode."""
        if value is None or principal_class == "automation":
            return value
        return self._mask(value, "person")

    def ip(self, value: str | None, principal_class: str) -> str | None:
        if value is None or principal_class == "automation":
            return value
        return self._mask(value, "ip")

    def _mask(self, value: str, label: str) -> str:
        if self.mode == "clear":
            return value
        if self.mode == "redact":
            return f"[{label}:redacted]"
        digest = hmac.new(self.key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        return f"{label}:{digest}"


def is_mainland_china_region(region: str | None) -> bool:
    return bool(region) and bool(_MAINLAND.match(region))


@dataclass
class ResidencyGuard:
    run_location: str = "global"  # global | cn-mainland

    def allow_event(self, provider: str, region: str | None) -> bool:
        if provider == "alibaba" and is_mainland_china_region(region):
            return self.run_location == "cn-mainland"
        return True

    def check_collection(self, provider: str, regions: list[str]) -> None:
        blocked = [r for r in regions if provider == "alibaba" and is_mainland_china_region(r)]
        if blocked and self.run_location != "cn-mainland":
            raise ResidencyError(
                "refusing to collect mainland-China regions "
                f"{', '.join(blocked)} outside China; run this collector in region with "
                "residency.run_location: cn-mainland"
            )
