"""Runtime capability detection: what this Windows box lets ClearSource do.

Every probe is read-only, cheap and cached. Engines consult these flags to
degrade gracefully (and tell the user why) instead of throwing.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import winreg

from .util import sys32_path

_cache: dict[str, object] = {}


def _probe(key: str, fn):
    if key not in _cache:
        try:
            _cache[key] = fn()
        except Exception:
            _cache[key] = None
    return _cache[key]


def is_admin() -> bool:
    def _fn():
        try:
            return bool(os.getuid() == 0)  # not on Windows
        except AttributeError:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\.ClearSourceAdminProbe",
                                0, winreg.KEY_READ) as k:
                winreg.CloseKey(k)
            return False
        except OSError:
            pass
        try:
            k = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\ClearSourceProbe")
            winreg.CloseKey(k)
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\ClearSourceProbe")
            return True
        except OSError:
            return False
    return bool(_probe("admin", _fn))


def powershell_available() -> bool:
    def _fn():
        exe = sys32_path(r"WindowsPowerShell\v1.0\powershell.exe")
        if not os.path.isfile(exe):
            exe = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
        if not exe:
            return False
        proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-NoLogo", "-Command", "1"],
                              capture_output=True, timeout=20)
        return proc.returncode == 0 and b"1" in proc.stdout
    return bool(_probe("ps", _fn))


def appx_available() -> bool:
    def _fn():
        if not powershell_available():
            return False
        from ..winapi.powershell import run_ps
        out = run_ps("if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {'1'} else {'0'}",
                     timeout=30)
        return out.strip().endswith("1")
    return bool(_probe("appx", _fn))


def system_restore_available() -> bool | None:
    def _fn():
        from ..winapi.restore import system_restore_enabled
        enabled = system_restore_enabled()
        return None if enabled is None else enabled
    return _probe("restore", _fn)


def tasks_dir_readable() -> bool:
    def _fn():
        base = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Tasks")
        with os.scandir(base) as it:
            next(it, None)
        return True
    return bool(_probe("tasks_dir", _fn))


def long_paths_enabled() -> bool:
    def _fn():
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SYSTEM\CurrentControlSet\Control\FileSystem") as k:
                return int(winreg.QueryValueEx(k, "LongPathsEnabled")[0]) == 1
        except OSError:
            return False
    return bool(_probe("longpath", _fn))


def windows_version() -> str:
    def _fn():
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                maj = winreg.QueryValueEx(k, "CurrentMajorVersionNumber")[0]
                mino = winreg.QueryValueEx(k, "CurrentMinorVersionNumber")[0]
                build = winreg.QueryValueEx(k, "CurrentBuildNumber")[0]
                return f"{maj}.{mino}.{build}"
        except OSError:
            return platform_fallback()
    return str(_probe("winver", _fn))


def platform_fallback() -> str:
    import platform
    return platform.version() or platform.release()


def console_codepage() -> str:
    def _fn():
        proc = subprocess.run(["chcp.com"], capture_output=True, timeout=5)
        return (proc.stdout.decode("mbcs", "replace").strip() or "").split(":")[-1].strip()
    return str(_probe("cp", _fn) or "")


def summary() -> dict:
    return {
        "windows_version": windows_version(),
        "python": sys.version.split()[0],
        "admin": is_admin(),
        "powershell": powershell_available(),
        "appx": appx_available(),
        "system_restore": system_restore_available(),
        "tasks_dir_readable": tasks_dir_readable(),
        "long_paths": long_paths_enabled(),
        "console_codepage": console_codepage(),
        "psutil": bool(_probe("psutil", lambda: __import__("psutil") is not None)),
    }
