"""PowerShell helper: encoded script, UTF-8 output, JSON parsing."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
from pathlib import Path

from ..core.util import sys32_path

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def run_ps(script: str, timeout: int = 60, extra_env: dict | None = None) -> str:
    """Execute a PowerShell script and return UTF-8 stdout (stripped)."""
    prelude = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$ProgressPreference='SilentlyContinue';"
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
        "$OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
    )
    full = prelude + script
    enc = base64.b64encode(full.encode("utf-16le")).decode("ascii")
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    if extra_env:
        env.update(extra_env)
    exe = sys32_path(r"WindowsPowerShell\v1.0\powershell.exe")
    if not os.path.isfile(exe):
        exe = sys32_path("powershell.exe")
    proc = subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-NoLogo", "-ExecutionPolicy", "Bypass",
         "-EncodedCommand", enc],
        capture_output=True, timeout=timeout, env=env, creationflags=_CREATE_NO_WINDOW,
    )
    out = proc.stdout.decode("utf-8-sig", "replace")
    if not out.strip():
        err = proc.stderr.decode("utf-8-sig", "replace").strip()
        if proc.returncode != 0 and err:
            raise RuntimeError(err[:500])
    return out.strip()


def run_ps_json(script: str, timeout: int = 60, extra_env: dict | None = None):
    """Run PowerShell that emits objects; return Python data (may be None)."""
    out = run_ps(script, timeout=timeout, extra_env=extra_env)
    if not out:
        return None
    # Strip a UTF-8 BOM if the host added one despite OutputEncoding.
    out = out.lstrip("\ufeff")
    # Find first JSON bracket in case PowerShell wrote a leading warning.
    for i, ch in enumerate(out):
        if ch in "[{":
            out = out[i:]
            break
    try:
        return json.loads(out)
    except Exception:
        # Try last JSON line (common when ConvertTo-Json -Compress of array written one per line)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        for ln in reversed(lines):
            if ln.lstrip()[:1] in "[{":
                try:
                    return json.loads(ln)
                except Exception:
                    continue
        raise


def ps_json_file(script: str, payload, timeout: int = 60):
    """Pass a JSON payload via temp file (env CS_INPUT) and parse JSON output."""
    fd, path = tempfile.mkstemp(prefix="cs_ps_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        return run_ps_json(script, timeout=timeout, extra_env={"CS_INPUT": path})
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
