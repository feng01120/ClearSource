"""Inventory engine: enumerate installed software from registry + Appx."""
from __future__ import annotations

import os
import winreg

from ..core.models import AppEntry
from ..core.util import short_hash, extract_command_path
from ..winapi.powershell import run_ps_json

_UNINSTALL_PATHS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "machine"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "machine"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "user"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "user"),
]

_SKIP_RELEASE_TYPES = {"update", "security update", "hotfix", "update rollup"}


def _q(key, name, default=None):
    try:
        v, _ = winreg.QueryValueEx(key, name)
        return v
    except OSError:
        return default


def _to_int(v) -> int:
    try:
        return int(v)
    except Exception:
        return 0


def _iter_uninstall(hive, subpath: str, scope: str) -> list[AppEntry]:
    out: list[AppEntry] = []
    try:
        root = winreg.OpenKey(hive, subpath, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except OSError:
        return out
    with root:
        i = 0
        while True:
            try:
                subname = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                sk = winreg.OpenKey(root, subname)
            except OSError:
                continue
            with sk:
                name = _q(sk, "DisplayName")
                if not name or not str(name).strip():
                    continue
                name = str(name).strip()
                if _to_int(_q(sk, "SystemComponent", 0)) == 1:
                    continue
                release = str(_q(sk, "ReleaseType", "") or "").lower()
                if release in _SKIP_RELEASE_TYPES:
                    continue
                if _q(sk, "ParentKeyName") and _q(sk, "ParentDisplayName"):
                    continue
                # Repair entries that are child updates only (KB patches etc.)
                if name.upper().startswith("KB") and _q(sk, "ParentKeyName"):
                    continue
                uninstall = str(_q(sk, "UninstallString", "") or "")
                quiet = str(_q(sk, "QuietUninstallString", "") or "")
                loc = str(_q(sk, "InstallLocation", "") or "").strip().strip('"')
                key_path = f"{subpath}\\{subname}"
                is_msi = _to_int(_q(sk, "WindowsInstaller", 0)) == 1 or (
                    subname.startswith("{") and subname.endswith("}")
                )
                kind = "msi" if is_msi else "registry"
                entry = AppEntry(
                    id="app-" + short_hash(f"{hive}|{key_path}"),
                    name=name,
                    version=str(_q(sk, "DisplayVersion", "") or ""),
                    publisher=str(_q(sk, "Publisher", "") or ""),
                    install_location=loc,
                    uninstall_string=uninstall,
                    quiet_uninstall_string=quiet,
                    install_date=str(_q(sk, "InstallDate", "") or ""),
                    estimated_size_kb=_to_int(_q(sk, "EstimatedSize", 0)),
                    kind=kind,
                    scope=scope,
                    source_key=("HKLM\\" if hive == winreg.HKEY_LOCAL_MACHINE else "HKCU\\") + key_path,
                    is_system=bool(_to_int(_q(sk, "NoRemove", 0))),
                    protected=bool(_to_int(_q(sk, "NoRemove", 0))),
                    raw={
                        "uninstall_exe": extract_command_path(quiet or uninstall),
                        "display_icon": str(_q(sk, "DisplayIcon", "") or ""),
                        "subkey": subname,
                    },
                )
                out.append(entry)
    return out


def enum_registry_apps() -> list[AppEntry]:
    apps: list[AppEntry] = []
    for hive, sub, scope in _UNINSTALL_PATHS:
        apps.extend(_iter_uninstall(hive, sub, scope))
    return apps


def enum_appx_apps() -> list[AppEntry]:
    script = r"""
    Get-AppxPackage | ForEach-Object {
      [pscustomobject]@{
        Name = $_.Name; Version = [string]$_.Version; Publisher = [string]$_.Publisher;
        PackageFullName = [string]$_.PackageFullName; InstallLocation = [string]$_.InstallLocation;
        NonRemovable = [bool]$_.NonRemovable
      }
    } | ConvertTo-Json -Depth 3 -Compress
    """
    try:
        data = run_ps_json(script, timeout=35)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    out: list[AppEntry] = []
    for item in data or []:
        if not isinstance(item, dict):
            continue
        pfn = str(item.get("PackageFullName") or "")
        name = str(item.get("Name") or "")
        if not name or not pfn:
            continue
        nonrem = bool(item.get("NonRemovable"))
        out.append(AppEntry(
            id="app-" + short_hash("appx|" + pfn),
            name=name,
            version=str(item.get("Version") or ""),
            publisher=str(item.get("Publisher") or ""),
            install_location=str(item.get("InstallLocation") or ""),
            uninstall_string=pfn,
            quiet_uninstall_string="",
            kind="appx",
            scope="user",
            source_key=pfn,
            is_system=nonrem,
            protected=nonrem,
            raw={"NonRemovable": nonrem},
        ))
    return out


def scan_apps(include_appx: bool = True) -> list[AppEntry]:
    apps = enum_registry_apps()
    if include_appx:
        apps.extend(enum_appx_apps())
    # de-dupe by (name, version, source_key) keeping first
    seen = set()
    out = []
    for a in apps:
        k = (a.name.lower(), a.version.lower(), a.source_key.lower())
        if k in seen:
            continue
        seen.add(k)
        out.append(a)
    out.sort(key=lambda a: (a.name.lower(), a.version))
    return out


def match_apps(apps: list[AppEntry], query: str) -> list[AppEntry]:
    q = (query or "").strip().lower()
    if not q:
        return []
    exact = [a for a in apps if a.id.lower() == q]
    if exact:
        return exact
    pref = [a for a in apps if a.id.lower().startswith(q)]
    if pref:
        return pref
    name_exact = [a for a in apps if a.name.lower() == q]
    if name_exact:
        return name_exact
    # 宽松归一化匹配：7zip ↔ "7-Zip 26.04 (x64 edition)"
    qn = "".join(ch for ch in q if ch.isalnum())
    if qn:
        loose = [a for a in apps if qn in "".join(ch for ch in a.name.lower() if ch.isalnum())]
        if loose:
            return loose
    return [a for a in apps if q in a.name.lower() or q in a.id.lower()]
