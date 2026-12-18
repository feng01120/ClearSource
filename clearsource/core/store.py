"""Lightweight SQLite session store with schema versioning."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .util import data_dir, now_iso

SCHEMA_VERSION = 2

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    started_at TEXT,
    ended_at TEXT,
    kind TEXT,
    summary TEXT,
    report_path TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT,
    session_id TEXT,
    domain TEXT,
    severity TEXT,
    title TEXT,
    detail TEXT,
    evidence TEXT,
    app_id TEXT
);
CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY,
    txn_id TEXT,
    item_type TEXT,
    original_path TEXT,
    vault_path TEXT,
    sha256 TEXT,
    metadata TEXT,
    created_at TEXT,
    restored_at TEXT,
    purged_at TEXT
);
"""


class Store:
    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path) if db_path else data_dir() / "clear.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version',?)", (str(SCHEMA_VERSION),))

    def schema_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            return int(row[0]) if row else 0

    def save_session(self, session: dict, kind: str = "doctor", report_path: str = "") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO sessions(id,started_at,ended_at,kind,summary,report_path) VALUES(?,?,?,?,?,?)",
                (session["id"], session.get("started_at", ""), session.get("ended_at", ""), kind,
                 json.dumps(session.get("counts", {}), ensure_ascii=False), report_path),
            )
            for f in session.get("findings", []):
                conn.execute(
                    "INSERT INTO findings(id,session_id,domain,severity,title,detail,evidence,app_id) VALUES(?,?,?,?,?,?,?,?)",
                    (f.get("id", ""), session["id"], f.get("domain", ""), f.get("severity", ""),
                     f.get("title", ""), f.get("detail", ""),
                     json.dumps(f.get("evidence", []), ensure_ascii=False), f.get("app_id") or ""),
                )

    def last_session(self) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT id, started_at, ended_at, kind, summary, report_path FROM sessions ORDER BY started_at DESC LIMIT 1").fetchone()
            if not row:
                return None
            return {"id": row[0], "started_at": row[1], "ended_at": row[2], "kind": row[3],
                    "counts": json.loads(row[4] or "{}"), "report_path": row[5]}
