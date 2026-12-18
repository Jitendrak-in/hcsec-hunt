"""Shared normalizer helpers: loading raw files, record references and field access."""
from __future__ import annotations

import csv
import gzip
import io
import json
from pathlib import Path
from typing import Any, Iterator

from ..evidence import record_hash
from ..schema import RawRef

WORLD_CIDRS = ("0.0.0.0/0", "::/0")


class NormalizeError(ValueError):
    pass


def open_text(path: Path) -> io.TextIOBase:
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8")
    return open(path, encoding="utf-8")


def iter_records(path: str | Path) -> Iterator[tuple[int, dict[str, Any]]]:
    """Yield (index, record) from JSON, JSON Lines, gzip variants or CSV.

    JSON containers are unwrapped from the keys the platforms use: Records (CloudTrail files), Events
    (CloudTrail and ActionTrail lookups), value (Azure and Graph), entries (Cloud Logging), data
    (HCP Terraform), workflow_runs and jobs (GitHub). Malformed lines in JSON Lines are reported as
    records with a `_parse_error` key so the caller can count them instead of crashing.
    """
    p = Path(path)
    name = p.name.lower()
    if name.endswith(".csv") or name.endswith(".csv.gz"):
        with open_text(p) as handle:
            for index, row in enumerate(csv.DictReader(handle)):
                yield index, dict(row)
        return
    with open_text(p) as handle:
        text = handle.read()
    stripped = text.lstrip()
    if not stripped:
        return
    if name.endswith(".jsonl") or name.endswith(".jsonl.gz") or name.endswith(".ndjson"):
        yield from _iter_lines(text)
        return
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        yield from _iter_lines(text)  # concatenated objects, one per line
        return
    yield from enumerate(unwrap(doc))


def _iter_lines(text: str) -> Iterator[tuple[int, dict[str, Any]]]:
    for index, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            yield index, {"_parse_error": str(exc), "_line": line[:200]}
            continue
        for item in unwrap(obj):
            yield index, item


def unwrap(doc: Any) -> list[dict[str, Any]]:
    if isinstance(doc, list):
        return [d for d in doc if isinstance(d, dict)]
    if not isinstance(doc, dict):
        return []
    for key in ("Records", "Events", "value", "entries", "workflow_runs", "jobs", "records"):
        if isinstance(doc.get(key), list):
            return [d for d in doc[key] if isinstance(d, dict)]
    if isinstance(doc.get("data"), list):
        return [d for d in doc["data"] if isinstance(d, dict)]
    return [doc]


def raw_ref(path: str | Path, index: int, record: dict[str, Any]) -> RawRef:
    return RawRef(file=str(path), index=index, sha256=record_hash(record))


def dig(obj: Any, *path: str, default: Any = None) -> Any:
    cur = obj
    for key in path:
        if isinstance(cur, dict):
            cur = cur.get(key)
        else:
            return default
        if cur is None:
            return default
    return cur


def dig_ci(obj: Any, *path: str, default: Any = None) -> Any:
    """Like dig, but matches keys case-insensitively (Azure request bodies arrive as camelCase or PascalCase)."""
    cur = obj
    for key in path:
        if not isinstance(cur, dict):
            return default
        if key in cur:
            cur = cur[key]
        else:
            low = key.lower()
            cur = next((v for k, v in cur.items() if isinstance(k, str) and k.lower() == low), None)
        if cur is None:
            return default
    return cur


def lower_keys(obj: Any) -> Any:
    """Recursively lower-case dict keys, for bodies whose key casing depends on the client."""
    if isinstance(obj, dict):
        return {(k.lower() if isinstance(k, str) else k): lower_keys(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [lower_keys(v) for v in obj]
    return obj


def first(*values: Any) -> Any:
    for value in values:
        if value not in (None, "", [], {}):
            return value
    return None


def as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    if isinstance(value, (int, float)):
        return bool(value)
    return None


def maybe_json(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in ("{", "["):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def contains_world_cidr(value: Any) -> bool:
    text = json.dumps(value, default=str) if not isinstance(value, str) else value
    return any(cidr in text for cidr in WORLD_CIDRS)
