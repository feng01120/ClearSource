"""Afterburn: reboot pending job queue (safe JSON storage; optional MoveFileEx hook)."""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path

from ..core.util import data_dir, ensure_dir, now_iso


class Afterburn:
    def __init__(self):
        self.dir = ensure_dir(data_dir() / "afterburn")
        self.job_path = self.dir / "job.json"

    def load(self) -> list[dict]:
        if not self.job_path.exists():
            return []
        try:
            data = json.loads(self.job_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def save(self, jobs: list[dict]) -> None:
        self.job_path.write_text(json.dumps(jobs, ensure_ascii=False, indent=2), encoding="utf-8")

    def add_delete(self, path: str, note: str = "") -> dict:
        jobs = self.load()
        job = {"id": f"ab-{len(jobs)+1:04d}", "op": "delete_on_reboot", "path": path,
               "note": note, "created_at": now_iso(), "result": ""}
        jobs.append(job)
        self.save(jobs)
        return job

    def schedule_movefile_delete(self, path: str) -> bool:
        """Ask Windows to delete the file on next reboot (MoveFileExW)."""
        MOVEFILE_DELAY_UNTIL_REBOOT = 0x4
        try:
            return bool(ctypes.windll.kernel32.MoveFileExW(str(path), None, MOVEFILE_DELAY_UNTIL_REBOOT))
        except Exception:
            return False

    def status(self) -> dict:
        jobs = self.load()
        return {"job_path": str(self.job_path), "count": len(jobs), "jobs": jobs}

    def clear(self) -> int:
        jobs = self.load()
        self.save([])
        return len(jobs)
