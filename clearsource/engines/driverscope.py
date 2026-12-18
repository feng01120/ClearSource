"""DriverScope: enumerate DriverStore packages via pnputil + Win32_PnPSignedDriver."""
from __future__ import annotations

import os
import re
import subprocess
from collections import defaultdict

from ..core.util import long_path, now_iso, parse_version_tuple, sys32_path
from ..winapi.powershell import run_ps_json

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_OEM_RE = re.compile(r"^oem\d+\.inf$", re.I)


def _new_pkg(published: str) -> dict:
    return {"published_name": published, "original_name": "", "provider": "", "class_name": "",
            "driver_version": "", "signer": "", "attributes": "", "size": 0,
            "version_tuple": (), "in_use": False, "old_candidate": False,
            "unused": False, "boot_critical": False, "folder": ""}


def _parse_positional(blocks: list[str]) -> list[dict]:
    """Locale-independent fallback: pnputil prints fields in a fixed order."""
    packages: list[dict] = []
    for block in blocks:
        vals = [ln.split(":", 1)[1].strip() for ln in block.split("\n") if ":" in ln]
        if not vals or not _OEM_RE.match(vals[0] or ""):
            continue
        p = _new_pkg(vals[0])
        if len(vals) > 1:
            p["original_name"] = vals[1]
        if len(vals) > 2:
            p["provider"] = vals[2]
        if len(vals) > 3:
            p["class_name"] = vals[3]
        if len(vals) > 5:
            p["driver_version"] = vals[5]
        if len(vals) > 6:
            p["signer"] = vals[6]
        if len(vals) > 7:
            p["attributes"] = vals[7]
        packages.append(p)
    return packages


def parse_pnputil_drivers(text: str) -> list[dict]:
    blocks = re.split(r"\r?\n\s*\r?\n", text.replace("\r\n", "\n"))
    packages: list[dict] = []
    cur: dict | None = None
    keymap = {
        "published name": "published_name", "original name": "original_name",
        "provider name": "provider", "class name": "class_name", "class guid": "class_guid",
        "driver version": "driver_version", "signer name": "signer", "attributes": "attributes",
        # 中文 Windows 的本地化标签（pnputil 跟随控制台代码页）
        "发布名称": "published_name", "原始名称": "original_name",
        "提供程序名称": "provider", "类名": "class_name", "类 guid": "class_guid",
        "驱动程序版本": "driver_version", "签名者姓名": "signer", "属性": "attributes",
    }
    published_keys = ("published name", "发布名称")
    for block in blocks:
        cur = None
        for line in block.split("\n"):
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            # Label match, or a bare oemNN.inf value in an unknown locale.
            if k in published_keys or (cur is None and _OEM_RE.match(v)):
                cur = _new_pkg(v)
                packages.append(cur)
            elif cur is not None and k in keymap:
                cur[keymap[k]] = v
    if not packages:
        packages = _parse_positional(blocks)
    for p in packages:
        toks = (p.get("driver_version") or "").split()
        nums = toks[-1] if toks else (p.get("driver_version") or "")
        p["version_tuple"] = list(parse_version_tuple(nums))
        attr = (p.get("attributes") or "").lower()
        p["boot_critical"] = ("boot critical" in attr) or ("bootcritical" in attr) or ("启动关键" in attr)
    return packages


def enum_pnputil() -> tuple[list[dict], str]:
    try:
        proc = subprocess.run([sys32_path("pnputil.exe"), "/enum-drivers"], capture_output=True,
                              timeout=30, creationflags=_CREATE_NO_WINDOW)
        if proc.returncode != 0:
            return [], f"pnputil exit {proc.returncode}"
        raw = proc.stdout or b""
        text = raw.decode("mbcs", "replace")
        if "Published Name" not in text and "发布名称" not in text and "oem" not in text.lower():
            text = raw.decode("utf-8", "replace")
        return parse_pnputil_drivers(text), ""
    except Exception as exc:
        return [], str(exc)


def driverstore_root() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        "System32", "DriverStore", "FileRepository")


def driverstore_sizes() -> dict[str, int]:
    """One pass over FileRepository; map top-level folder name (lowercase) -> bytes."""
    base = long_path(driverstore_root())
    sizes: dict[str, int] = {}
    try:
        with os.scandir(base) as it:
            top = [e for e in it if e.is_dir(follow_symlinks=False)]
    except OSError:
        return sizes
    for entry in top:
        total = 0
        stack = [entry.path]
        while stack:
            p = stack.pop()
            try:
                with os.scandir(p) as dit:
                    for e in dit:
                        try:
                            if e.is_symlink():
                                continue
                            if e.is_dir(follow_symlinks=False):
                                stack.append(e.path)
                            elif e.is_file(follow_symlinks=False):
                                total += e.stat(follow_symlinks=False).st_size
                        except OSError:
                            continue
            except OSError:
                continue
        sizes[entry.name.lower()] = total
    return sizes


def _folder_for(stem: str, sizes: dict[str, int]) -> tuple[str, int]:
    if not stem:
        return "", 0
    key = stem.lower()
    if key in sizes:
        return os.path.join(driverstore_root(), stem), sizes[key]
    prefix = key + "_"
    for name, size in sizes.items():
        if name.startswith(prefix):
            return os.path.join(driverstore_root(), name), size
    return "", 0


def _current_driver_map() -> dict[str, list[dict]]:
    script = r"""
    Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.InfName } | ForEach-Object {
      [pscustomobject]@{ InfName=[string]$_.InfName; DeviceName=[string]$_.DeviceName;
        DriverVersion=[string]$_.DriverVersion; DriverProviderName=[string]$_.DriverProviderName }
    } | ConvertTo-Json -Depth 2 -Compress
    """
    try:
        data = run_ps_json(script, timeout=35)
    except Exception:
        return {}
    if isinstance(data, dict):
        data = [data]
    out: dict[str, list[dict]] = defaultdict(list)
    for item in data or []:
        if isinstance(item, dict) and item.get("InfName"):
            out[str(item["InfName"]).lower()].append(item)
    return out


def scan(include_sizes: bool = True) -> dict:
    started = now_iso()
    packages, err = enum_pnputil()
    if err:
        return {"started_at": started, "finished_at": now_iso(), "error": err, "packages": [],
                "counts": {"total": 0, "in_use": 0, "old_candidates": 0, "unused_candidates": 0, "with_size": 0}}
    current = _current_driver_map() if packages else {}
    sizes = driverstore_sizes() if (include_sizes and packages) else {}
    used_inf = set(current.keys())
    for p in packages:
        pub = (p.get("published_name") or "").lower()
        orig = (p.get("original_name") or "").lower()
        p["in_use"] = pub in used_inf or (orig and orig in used_inf)
        if include_sizes and orig:
            p["folder"], p["size"] = _folder_for(orig, sizes)
    # Mark old version candidates: same provider + class group, lower version than max present.
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for p in packages:
        groups[((p.get("provider") or "").lower(), (p.get("class_name") or "").lower())].append(p)
    for items in groups.values():
        if len(items) < 2:
            continue
        max_v = max(tuple(p.get("version_tuple") or []) for p in items)
        if not max_v:
            continue
        for p in items:
            if not p["in_use"] and tuple(p.get("version_tuple") or []) and tuple(p["version_tuple"]) < max_v:
                p["old_candidate"] = True
    for p in packages:
        p["unused"] = not p["in_use"]
    counts = {
        "total": len(packages),
        "in_use": sum(1 for p in packages if p["in_use"]),
        "old_candidates": sum(1 for p in packages if p["old_candidate"]),
        "unused_candidates": sum(1 for p in packages if p["unused"]),
        "with_size": sum(1 for p in packages if p.get("size")),
    }
    return {"started_at": started, "finished_at": now_iso(), "error": "", "packages": packages,
            "counts": counts, "sizes_included": include_sizes}


def remove_driver(published_name: str, packages: list[dict], *, apply: bool = False) -> dict:
    """Refuse in-use/boot-critical; otherwise plan or run pnputil delete (needs admin)."""
    p = next((x for x in packages if x.get("published_name", "").lower() == published_name.lower()), None)
    if not p:
        return {"ok": False, "error": "未找到该驱动包（需要 Published Name，如 oem12.inf）"}
    if p.get("in_use"):
        return {"ok": False, "error": "该驱动包正在被设备使用，拒绝删除"}
    if p.get("boot_critical"):
        return {"ok": False, "error": "启动关键驱动，拒绝删除"}
    cmd = [sys32_path("pnputil.exe"), "/delete-driver", p["published_name"], "/uninstall"]
    if not apply:
        return {"ok": True, "dry_run": True, "command": cmd, "package": p}
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin():
        return {"ok": False, "error": "删除驱动需要管理员权限"}
    proc = subprocess.run(cmd, capture_output=True, timeout=60, creationflags=_CREATE_NO_WINDOW)
    out = (proc.stdout + proc.stderr).decode("mbcs", "replace")
    return {"ok": proc.returncode == 0, "returncode": proc.returncode, "command": cmd, "output": out[-2000:]}
