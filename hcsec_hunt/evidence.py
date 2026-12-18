"""Write-once evidence store with a hash-chained manifest.

Layout under the evidence root:
  raw/<source>/<file>        original bytes as collected, written once, then made read-only
  manifest.jsonl             one line per raw file: SHA-256, size, source, parameters, redactions,
                             plus `chain`, the SHA-256 of the previous manifest line (tamper evidence)
  collection_log.jsonl       API calls, errors, permission failures, result caps and coverage records
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .timeutil import iso, now_utc

GENESIS = "0" * 64


class EvidenceError(RuntimeError):
    pass


class EvidenceExistsError(EvidenceError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def record_hash(obj: Any) -> str:
    """SHA-256 of a record's canonical JSON, cited by findings at record level."""
    return sha256_bytes(canonical_json(obj))


class EvidenceStore:
    def __init__(self, root: str | Path, case_id: str, collector: str = "manual"):
        self.root = Path(root)
        self.case_id = case_id
        self.collector = collector
        (self.root / "raw").mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.root / "manifest.jsonl"
        self.log_path = self.root / "collection_log.jsonl"

    # ------------------------------------------------------------------ writing
    def write_bytes(
        self,
        source: str,
        name: str,
        data: bytes,
        params: dict[str, Any] | None = None,
        redactions: list[str] | None = None,
        notes: str | None = None,
    ) -> Path:
        safe_source = _safe(source)
        target_dir = self.root / "raw" / safe_source
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / _safe(name)
        try:
            with open(path, "xb") as handle:  # 'x' = fail if the file exists: evidence is written once
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except FileExistsError as exc:
            raise EvidenceExistsError(f"evidence file already exists, refusing to overwrite: {path}") from exc
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        self._append_manifest(
            {
                "case_id": self.case_id,
                "file": str(path.relative_to(self.root)),
                "sha256": sha256_bytes(data),
                "bytes": len(data),
                "source": source,
                "collected_at": iso(now_utc()),
                "collector": self.collector,
                "toolkit_version": __version__,
                "params": params or {},
                "redactions": redactions or [],
                "notes": notes,
            }
        )
        return path

    def write_json(self, source: str, name: str, obj: Any, **kwargs) -> Path:
        data = json.dumps(obj, ensure_ascii=False, indent=1, default=str).encode("utf-8")
        return self.write_bytes(source, name, data, **kwargs)

    def write_jsonl(self, source: str, name: str, records: Iterable[Any], **kwargs) -> Path:
        data = b"".join(canonical_json(r) + b"\n" for r in records)
        return self.write_bytes(source, name, data, **kwargs)

    def log(self, entry: dict[str, Any]) -> None:
        line = {"ts": iso(now_utc()), "collector": self.collector, **entry}
        with open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(line, sort_keys=True, default=str) + "\n")

    def coverage(self, source: str, key: str, start: datetime, end: datetime, complete: bool, notes: str = "") -> None:
        """Record that `source` was collected for `key` over [start, end]. Negative findings depend on this."""
        self.log({"type": "coverage", "source": source, "key": key, "start": iso(start), "end": iso(end),
                  "complete": bool(complete), "notes": notes})

    # ------------------------------------------------------------------ reading and verification
    def manifest(self) -> list[dict[str, Any]]:
        return _read_jsonl(self.manifest_path)

    def collection_log(self) -> list[dict[str, Any]]:
        return _read_jsonl(self.log_path)

    def raw_files(self) -> list[Path]:
        return [self.root / m["file"] for m in self.manifest()]

    def verify(self) -> list[dict[str, Any]]:
        """Re-hash every file and re-check the manifest chain."""
        results = []
        previous = GENESIS
        for line_no, raw_line in enumerate(_read_lines(self.manifest_path), start=1):
            entry = json.loads(raw_line)
            chain_ok = entry.get("chain") == previous
            previous = sha256_bytes(raw_line.encode("utf-8"))
            path = self.root / entry["file"]
            if not path.exists():
                results.append({"file": entry["file"], "ok": False, "chain_ok": chain_ok, "error": "missing"})
                continue
            actual = sha256_file(path)
            results.append({"file": entry["file"], "expected": entry["sha256"], "actual": actual,
                            "ok": actual == entry["sha256"] and chain_ok, "chain_ok": chain_ok, "line": line_no})
        return results

    def export_manifest_csv(self, out_path: str | Path) -> Path:
        out = Path(out_path)
        rows = self.manifest()
        fields = ["file", "sha256", "bytes", "source", "collected_at", "collector", "toolkit_version",
                  "redactions", "notes", "chain"]
        with open(out, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for row in rows:
                row = dict(row)
                row["redactions"] = ";".join(row.get("redactions") or [])
                writer.writerow(row)
        return out

    def _append_manifest(self, entry: dict[str, Any]) -> None:
        lines = _read_lines(self.manifest_path)
        entry["chain"] = sha256_bytes(lines[-1].encode("utf-8")) if lines else GENESIS
        with open(self.manifest_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True, default=str) + "\n")


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as handle:
        return [line.rstrip("\n") for line in handle if line.strip()]


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in _read_lines(path)]


def _safe(name: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    if not cleaned or cleaned in (".", ".."):
        raise EvidenceError(f"unsafe evidence name: {name!r}")
    return cleaned
