"""Append-only hash-chained audit log."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .util import data_dir, now_iso


def _audit_path() -> Path:
    p = data_dir() / "logs"
    p.mkdir(parents=True, exist_ok=True)
    return p / "audit.jsonl"


def _last_hash(path: Path) -> str:
    if not path.exists():
        return "GENESIS"
    try:
        with path.open("rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 8192))
            lines = f.read().splitlines()
        if not lines:
            return "GENESIS"
        return json.loads(lines[-1].decode("utf-8", "replace")).get("hash", "GENESIS")
    except Exception:
        return "GENESIS"


def record(action: str, target: str = "", result: str = "", meta: dict | None = None, actor: str = "cli") -> dict:
    """Append one audit entry; returns the stored entry."""
    path = _audit_path()
    prev = _last_hash(path)
    entry = {
        "ts": now_iso(), "actor": actor, "action": action, "target": target,
        "result": result, "meta": meta or {}, "prev": prev,
    }
    raw = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    entry["hash"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def verify_chain() -> tuple[bool, int, str]:
    """Return (ok, count, error_message)."""
    path = _audit_path()
    if not path.exists():
        return True, 0, ""
    prev = "GENESIS"
    count = 0
    try:
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                e = json.loads(line)
                if e.get("prev") != prev:
                    return False, count, "prev hash mismatch"
                h = e.pop("hash", None)
                calc = hashlib.sha256(json.dumps(e, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
                if h != calc:
                    return False, count, "entry hash mismatch"
                prev = h
                count += 1
    except Exception as exc:
        return False, count, str(exc)
    return True, count, ""
