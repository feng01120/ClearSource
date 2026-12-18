"""Hard safety policy: protected paths, registry keys and processes.

Policy is checked immediately before any destructive operation. It is intentionally
simple, explicit and conservative. Rules packs cannot override it.
"""
from __future__ import annotations

import ntpath
import os
from typing import Iterable


# Paths that ClearSource will never delete/quarantine/modify. Built from
# %SystemRoot% so a non-C: Windows install is protected as well.
_WR = os.environ.get("SystemRoot") or r"C:\Windows"
_PROTECTED_DIRS = [
    _WR,
    ntpath.join(_WR, "System32"),
    ntpath.join(_WR, "SysWOW64"),
    ntpath.join(_WR, "WinSxS"),
    ntpath.join(_WR, "Boot"),
    ntpath.join(_WR, "servicing"),
    ntpath.join(_WR, "SystemApps"),
    ntpath.join(_WR, "System32", "drivers"),
    ntpath.join(_WR, "System32", "DriverStore"),
    ntpath.join(_WR, "System32", "config"),
    ntpath.join(_WR, "Installer"),
    ntpath.join(_WR, "Logs"),
    ntpath.join(_WR, "Prefetch"),
    ntpath.join(_WR, "SoftwareDistribution"),
    r"C:\Program Files\WindowsApps",
    r"C:\ProgramData\Microsoft\Windows",
    r"C:\$Recycle.Bin",
    r"C:\System Volume Information",
    r"C:\Recovery",
    r"C:\EFI",
    r"C:\PerfLogs",
]
if ntpath.normcase(_WR) != ntpath.normcase(r"C:\Windows"):
    # Replace the C:\ProgramData entries with the actual program-data root.
    _pd = os.environ.get("ProgramData") or r"C:\ProgramData"
    _PROTECTED_DIRS = [p.replace(r"C:\ProgramData", _pd, 1) for p in _PROTECTED_DIRS]

_PROTECTED_DIRS_NORM = [ntpath.normcase(ntpath.normpath(p)) for p in _PROTECTED_DIRS]
# Files that must never be touched wherever they sit at a volume root.
_PROTECTED_ROOT_FILES = {
    "bootmgr", "bootnxt", "hiberfil.sys", "pagefile.sys", "swapfile.sys",
    "bootstat.dat", "ntldr", "boot.ini",
}
# Only the exact root is protected; children (e.g. Program Files\7-Zip) are allowed
# unless another protected tree above them matches.
_PROTECTED_ROOTS = {
    ntpath.normcase(ntpath.normpath(p))
    for p in (
        r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData", r"C:\Users",
        os.path.expanduser("~") if os.path.expanduser("~") else r"C:\Users",
    )
}

# Registry hives/keys never touched by deletion code.
_PROTECTED_REG = [
    r"hklm\sam",
    r"hklm\security",
    r"hklm\system",
    r"hklm\bcd00000000",
    r"hkcu\software\microsoft\windows\currentversion\policies",
]

PROTECTED_PROCESSES = {
    "system", "system idle process", "registry", "memory compression", "secure system",
    "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "winlogon.exe", "fontdrvhost.exe", "dwm.exe", "explorer.exe",
}


def _norm_path(path: str) -> str:
    p = path
    if p.startswith("\\\\?\\"):
        p = p[4:]
    return ntpath.normcase(ntpath.normpath(ntpath.abspath(p)))


def _is_drive_root(p: str) -> bool:
    drive, rest = ntpath.splitdrive(p)
    return bool(drive) and rest.strip("\\/") == ""


def is_protected_path(path: str | os.PathLike | None) -> tuple[bool, str]:
    """Return (is_protected, reason)."""
    if not path:
        return True, "空路径"
    try:
        p = _norm_path(str(path))
    except Exception:
        return True, "路径无法规范化"
    if _is_drive_root(p):
        return True, "磁盘根目录受保护"
    if os.path.basename(p).lower() in _PROTECTED_ROOT_FILES and \
            os.path.dirname(p).lower().rstrip("\\") == ntpath.splitdrive(p)[0].lower():
        return True, "系统引导/页面文件受保护"
    if p in _PROTECTED_ROOTS:
        return True, "顶层根目录受保护"
    for prot in _PROTECTED_DIRS_NORM:
        if p == prot or p.startswith(prot.rstrip("\\") + "\\"):
            return True, f"位于系统保护路径 {prot}"
    return False, ""


def is_dead_service_key(key_path: str) -> bool:
    """True only for HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name> whose image is gone.

    This is the single deliberate exception to the HKLM\\SYSTEM red line: a
    service whose binary no longer exists cannot run, so its registration is a
    residue. Boot-start (Start=0) and critical services never qualify.
    """
    k = (key_path or "").strip().strip("\\").lower()
    prefix = r"hklm\system\currentcontrolset\services" + "\\"
    if not k.startswith(prefix) or "\\" in k[len(prefix):]:
        return False
    name = k[len(prefix):]
    if not name or name in {"rpcss", "dcomlaunch", "plugplay", "eventlog", "lsm", "samss",
                            "winmgmt", "schedule", "brokerinfrastructure"}:
        return False
    try:
        import winreg
        from .util import extract_command_path
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services\\" + name,
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as sk:
            start = winreg.QueryValueEx(sk, "Start")[0]
            image = winreg.QueryValueEx(sk, "ImagePath")[0]
        if not isinstance(image, str):
            return False
        try:
            if int(start) == 0:
                return False
        except (TypeError, ValueError):
            return False
        exe = extract_command_path(image)
        if not exe or ":" not in exe:
            return False
        import os
        return not os.path.isfile(exe)
    except OSError:
        return False
    except Exception:
        return False


def is_protected_registry(key_path: str) -> tuple[bool, str]:
    k = (key_path or "").strip().strip("\\").lower()
    if is_dead_service_key(k):
        return False, ""
    for prot in _PROTECTED_REG:
        if k == prot or k.startswith(prot + "\\"):
            return True, f"受保护的注册表根 {prot}"
    # Refuse deleting whole hives or very broad roots.
    if k in {"hklm", "hkcu", "hkcr", "hku", "hkcc", "hklm\\software", "hkcu\\software", "hklm\\system\\currentcontrolset\\services"}:
        return True, "过宽的注册表键"
    if k.startswith("hklm\\system\\currentcontrolset\\services\\"):
        svc = k.split("\\", 4)[4].lower()
        if svc in {"rpcss", "dcomlaunch", "plugplay", "eventlog", "lsm", "samss", "winmgmt", "schedule", "brokerinfrastructure"}:
            return True, f"系统关键服务 {svc}"
    return False, ""


def is_protected_process(name: str | None) -> bool:
    return (name or "").strip().lower() in PROTECTED_PROCESSES


def path_within(child: str, parent: str) -> bool:
    """Case-insensitive containment using normalized Windows paths."""
    c = _norm_path(child)
    p = _norm_path(parent)
    return c == p or c.startswith(p.rstrip("\\") + "\\")
