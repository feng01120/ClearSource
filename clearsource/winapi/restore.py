"""System restore point creation (best effort, requires administrator)."""
from __future__ import annotations

import winreg

from ..core.util import now_iso
from .powershell import run_ps


def system_restore_enabled() -> bool | None:
    """True/False when the policy can be read; None when unknown."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore") as k:
            try:
                return int(winreg.QueryValueEx(k, "DisableSR")[0]) == 0
            except OSError:
                return True
    except OSError:
        return None


def create(description: str = "ClearSource", timeout: int = 120) -> dict:
    """Create a MODIFY_SETTINGS restore point. Never raises.

    Checkpoint-Computer is throttled to once per 24h by default
    (SystemRestorePointCreationFrequency); a throttled call returns an error
    that we surface instead of pretending a point exists.
    """
    stamp = now_iso()
    script = (
        "$ErrorActionPreference='Stop'; "
        f"Checkpoint-Computer -Description '{description}' "
        "-RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop; 'ok'"
    )
    try:
        out = (run_ps(script, timeout=timeout) or "").strip()
    except Exception as exc:
        return {"ok": False, "created_at": stamp, "error": str(exc)[:300]}
    if out.splitlines()[-1:] == ["ok"]:
        return {"ok": True, "created_at": stamp, "description": description}
    return {"ok": False, "created_at": stamp, "error": out[:300] or "unknown error"}


def latest() -> list[dict]:
    """List recent restore points via WQA (read-only); empty list on failure."""
    script = (
        "Get-ComputerRestorePoint | Sort-Object CreationTime -Descending | "
        "Select-Object -First 5 SequenceNumber, Description, "
        "@{n='CreationTime';e={$_.ConvertToDateTime($_.CreationTime).ToString('s')}} | "
        "ConvertTo-Json -Compress"
    )
    try:
        from .powershell import run_ps_json
        data = run_ps_json(script, timeout=30)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    return [d for d in data or [] if isinstance(d, dict)]
