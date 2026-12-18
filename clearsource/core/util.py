"""Core utilities shared across ClearSource engines."""
from __future__ import annotations

import datetime as _dt
import hashlib
import os
import re
import sys
import uuid
from pathlib import Path
from typing import Iterable


APP_NAME = "清源 ClearSource"


def data_dir() -> Path:
    """Per-user writable data root. Override with CLEARSOURCE_DATA."""
    root = os.environ.get("CLEARSOURCE_DATA")
    if root:
        p = Path(root).expanduser()
    else:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        p = Path(base) / "ClearSource"
    p.mkdir(parents=True, exist_ok=True)
    return p


def sys32_path(name: str) -> str:
    """Absolute System32 path for a Windows tool (avoids PATH hijacking)."""
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, "System32", name)


def long_path(path: str) -> str:
    """Prefix long absolute paths with \\\\?\\ so Win32 APIs accept them.

    Python's manifest usually enables long paths, but the policy may be off;
    the extended-length prefix works regardless. Existing prefixes are kept.
    """
    raw = str(path or "")
    if not raw or raw.startswith(("\\\\?\\", "\\\\.\\", "\\??\\")):
        return raw
    if len(raw) < 248 or not os.path.isabs(raw):
        return raw
    if raw.startswith("\\\\"):  # UNC -> \\?\UNC\server\share
        return "\\\\?\\UNC\\" + raw[2:]
    return "\\\\?\\" + raw


def ensure_dir(path: str | os.PathLike) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def now_iso() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def stamp() -> str:
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def short_hash(text: str, n: int = 10) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:n]


def slugify(name: str) -> str:
    s = re.sub(r"[^\w\u4e00-\u9fff.-]+", "-", name.strip(), flags=re.UNICODE)
    return s.strip("-._") or "item"


def new_txn_id() -> str:
    return "txn-" + _dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def expand(path: str) -> str:
    return os.path.expandvars(os.path.expanduser((path or "").strip().strip('"')))


def format_bytes(n: int | float | None) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def extract_command_path(command: str | None) -> str | None:
    """Extract the executable path from a Windows command line without executing it.

    Returns an expanded absolute path when one can be identified, else the raw
    first token when it looks like a command. Never uses a shell.
    """
    if not command:
        return None
    cmd = command.strip()
    if not cmd:
        return None
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        raw = cmd[1:end] if end != -1 else cmd[1:]
    else:
        m = re.search(r"^(.*?\.(?:exe|com|bat|cmd|ps1|dll|sys))(?=\s|$)", cmd, flags=re.I)
        if m:
            raw = m.group(1)
        else:
            raw = cmd.split()[0]
    raw = raw.strip().strip('"')
    # NT paths used in services / registry
    low = raw.lower()
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    if low.startswith("\\systemroot\\"):
        raw = sysroot + raw[len("\\systemroot"):]
    elif low.startswith("system32\\") or low.startswith("syswow64\\"):
        raw = os.path.join(sysroot, raw)
    elif raw.startswith("\\??\\"):
        raw = raw[4:]
    elif raw.startswith("\\\\?\\"):
        raw = raw[4:]
    raw = expand(raw)
    # Relative bare commands like "MsiExec.exe /X{...}" -> resolve via System32
    if raw and not os.path.isabs(raw) and ("\\" not in raw and "/" not in raw):
        sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / raw
        if sys32.exists():
            return str(sys32)
    return raw


# UninstallString is untrusted registry input. These hosts execute arbitrary
# script text, so they are never launched as "official uninstallers". Note:
# rundll32/regsvr32 are intentionally allowed (legitimate uninstallers use them).
_BLOCKED_UNINSTALL_HOSTS = {
    "cmd.exe", "command.com", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe",
}


def uninstall_exe_blocked(exe: str | None) -> str:
    """Return a block reason when the resolved uninstaller must not be launched."""
    if not exe:
        return "卸载命令为空"
    base = os.path.basename(exe.replace("/", "\\")).lower()
    if base in _BLOCKED_UNINSTALL_HOSTS:
        return f"拒绝启动脚本宿主作为卸载器：{base}"
    if not os.path.isabs(exe):
        return "卸载器不是绝对路径"
    return ""


def uninstall_exe_warnings(exe: str | None) -> list[str]:
    """Non-blocking observations shown in the uninstall plan."""
    if not exe:
        return []
    out = []
    temp = os.environ.get("TEMP", "")
    if temp and os.path.normcase(exe).startswith(os.path.normcase(temp + "\\")):
        out.append("卸载器位于用户临时目录，建议先核对来源")
    return out


def parse_version_tuple(text: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", text or "")
    return tuple(int(x) for x in nums[:5])


def human_severity(sev: str) -> str:
    return {"high": "严重", "medium": "中等", "info": "提示"}.get(sev, sev)


def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def to_jsonable(value):
    """Best-effort conversion for json.dump."""
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    return value


def print_table(rows: Iterable[Iterable], headers: list[str] | None = None) -> None:
    """Small dependency-free table printer that tolerates CJK width."""
    import unicodedata

    def width(s: str) -> int:
        return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in str(s))

    def pad(s: str, w: int) -> str:
        s = str(s)
        return s + " " * max(0, w - width(s))

    rows = [[str(c) for c in r] for r in rows]
    all_rows = ([headers] if headers else []) + rows
    if not all_rows:
        return
    ncol = max(len(r) for r in all_rows)
    widths = [0] * ncol
    for r in all_rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], width(c))
    for r in all_rows:
        print("  ".join(pad(c, widths[i]) for i, c in enumerate(r)).rstrip())


def print_err(msg: str) -> None:
    print(msg, file=sys.stderr)
