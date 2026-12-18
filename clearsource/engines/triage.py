"""Triage: evidence-first health check (no uncalibrated total score)."""
from __future__ import annotations

import os
import platform
import shutil
import socket
import sys
import time
import winreg
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from ..core.models import Finding, SEVERITY_ORDER
from ..core.util import now_iso, stamp, is_admin
from ..winapi.signature import batch_signature_status, lookup
from . import disklens, driverscope, orphan
from .inventory import scan_apps

DOMAIN_LABELS = {
    "startup": "启动与驻留",
    "residue": "残留与孤儿",
    "security": "安全面",
    "system": "服务与系统",
    "disk": "磁盘空间",
    "drivers": "驱动健康",
    "health": "系统健康",
}

_PENDING_KEYS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"),
    (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager"),
]


def _reg_exists(hive, path: str, value: str | None = None) -> bool:
    try:
        k = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        with k:
            if value is None:
                return True
            winreg.QueryValueEx(k, value)
            return True
    except OSError:
        return False


def _pending_reboot() -> list[str]:
    reasons = []
    if _reg_exists(*_PENDING_KEYS[0]):
        reasons.append("CBS RebootPending")
    if _reg_exists(*_PENDING_KEYS[1]):
        reasons.append("Windows Update RebootRequired")
    try:
        k = winreg.OpenKey(_PENDING_KEYS[2][0], _PENDING_KEYS[2][1])
        with k:
            v, _ = winreg.QueryValueEx(k, "PendingFileRenameOperations")
            if v:
                reasons.append("PendingFileRenameOperations")
    except OSError:
        pass
    return reasons


def _hosts_info() -> dict:
    hosts = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
    lines = []
    try:
        with open(hosts, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                lines.append(s)
    except OSError:
        pass
    return {"path": hosts, "custom_lines": len(lines), "sample": lines[:8]}


def _sys_info() -> dict:
    info = {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "is_admin": is_admin(),
    }
    try:
        import psutil
        info["cpu_count"] = psutil.cpu_count(logical=True)
        info["memory_total"] = psutil.virtual_memory().total
        bt = psutil.boot_time()
        info["uptime_hours"] = round((time.time() - bt) / 3600.0, 1)
        info["boot_time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(bt))
    except Exception:
        pass
    drive = os.environ.get("SystemDrive", "C:") + "\\"
    try:
        u = shutil.disk_usage(drive)
        info["system_drive"] = drive
        info["disk_total"] = u.total
        info["disk_used"] = u.used
        info["disk_free"] = u.free
        info["disk_free_pct"] = round(u.free / u.total * 100.0, 1) if u.total else None
    except OSError:
        pass
    return info


def _drivers_summary() -> dict:
    try:
        dres = driverscope.scan(include_sizes=False)
        return {"counts": dres.get("counts", {}), "error": dres.get("error", "")}
    except Exception as exc:
        return {"counts": {}, "error": str(exc)}


def _disk_summary(drive: str, emit) -> dict:
    t0 = time.time()
    try:
        res = disklens.scan(drive, top_n=20, dupes=False, keep_tree=False,
                            on_progress=lambda n, p: emit(f"已扫描 {n:,} 个条目 ..."))
        summary = disklens.summary_of(res)
        summary["duration_s"] = round(time.time() - t0, 1)
        return summary
    except Exception as exc:
        return {"error": str(exc), "root": drive}


def run_triage(*, include_disk: bool = True, disk_root: str | None = None,
               include_drivers: bool = True, include_signatures: bool = True,
               include_appx: bool = True, progress=None) -> dict:
    def emit(msg: str):
        if progress:
            try:
                progress(msg)
            except Exception:
                pass

    session_id = "doc-" + stamp()
    started_at = now_iso()
    t0 = time.time()
    findings: list[Finding] = []

    emit("盘库：枚举注册表卸载项与 Appx 应用 ...")
    apps = scan_apps(include_appx=include_appx)
    app_t0 = time.time()

    # Drivers and disk are independent of the registry sweep: run them in
    # parallel so a slow disk scan does not add to the total wall time.
    futures = {}
    executor = ThreadPoolExecutor(max_workers=2)
    if include_drivers:
        emit("驱动：枚举 DriverStore 驱动包（后台）...")
        futures["drivers"] = executor.submit(_drivers_summary)
    if include_disk:
        drive = disk_root or (os.environ.get("SystemDrive", "C:") + "\\")
        emit(f"磁盘：扫描 {drive}（后台，可能需要十几秒）...")
        futures["disk"] = executor.submit(_disk_summary, drive, emit)

    emit("问诊：扫描启动项、服务、计划任务与 Shell 扩展 ...")
    try:
        orph = orphan.collect_all(apps)
    except BaseException:
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    findings.extend(orph["findings"])
    startup_stats = {
        "run_entries": len(orph["run_entries"]),
        "startup_folders": len(orph["startup_folders"]),
        "auto_services": orph["auto_services_count"],
        "services_total": len(orph["services"]),
        "tasks_total": orph["tasks_count"],
        "shell_ext_orphans": len(orph["shell_extensions"]),
        "unsigned_entries": 0,
    }

    sig_checked = 0
    if include_signatures:
        emit("安全面：批量校验启动项签名 ...")
        exe_paths = [e["exe"] for e in orph["run_entries"] if e.get("exists") and e.get("exe")]
        try:
            sig_map = batch_signature_status(exe_paths)
        except Exception:
            sig_map = {}
        bad = []
        for e in orph["run_entries"]:
            if not e.get("exists") or not e.get("exe"):
                continue
            s = lookup(sig_map, e["exe"])
            if not s:
                continue
            sig_checked += 1
            status, signer = s.get("status", ""), s.get("signer", "")
            if status == "Valid":
                continue
            if "microsoft" in signer.lower():
                continue
            bad.append({"name": e["name"], "exe": e["exe"], "status": status, "signer": signer})
        startup_stats["unsigned_entries"] = len(bad)
        if bad:
            sev = "medium" if any(b["status"] in ("NotSigned", "HashMismatch", "NotTrusted") for b in bad) else "info"
            lines = [f"{b['name']} · {b['status']} · {os.path.basename(b['exe'])}" for b in bad[:12]]
            findings.append(Finding(
                id="", domain="security", severity=sev,
                title=f"启动项签名校验异常：{len(bad)} 项",
                detail="；".join(lines) + (" …" if len(bad) > 12 else ""),
                evidence=[b["exe"] for b in bad[:8]],
                action="查看对应启动项；未签名/签名异常不一定是恶意，但值得人工确认",
            ))

    unquoted = []
    for s in orph["services"]:
        cmd = s.get("command") or ""
        exe = s.get("exe") or ""
        if s.get("exists") and " " in exe and not cmd.lstrip().startswith('"'):
            unquoted.append(s)
    if unquoted:
        startup_stats["unquoted_service_paths"] = len(unquoted)
        findings.append(Finding(
            id="", domain="security", severity="info",
            title=f"未加引号的服务路径：{len(unquoted)} 项",
            detail="；".join(f"{s['name']} → {s['command']}" for s in unquoted[:8]),
            evidence=[s["source"] for s in unquoted[:6]],
            action="确认这些服务后，把可执行路径用双引号包起来（需管理员）",
        ))

    emit("系统健康：检查待重启、hosts、系统盘空间 ...")
    sysinfo = _sys_info()
    pending = _pending_reboot()
    hosts = _hosts_info()
    if pending:
        findings.append(Finding(
            id="", domain="health", severity="info",
            title="系统存在待重启标记",
            detail="、".join(pending),
            evidence=[r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending 等"],
            action="重启后再做一次干净体检",
        ))
    free_pct = sysinfo.get("disk_free_pct")
    if free_pct is not None:
        if free_pct < 10:
            findings.append(Finding(id="", domain="disk", severity="high", title=f"系统盘剩余空间不足：{free_pct}%",
                                    detail=f"剩余 {sysinfo.get('disk_free', 0) / (1024**3):.1f} GB",
                                    action="用 DiskLens 查看占用大户并清理"))
        elif free_pct < 15:
            findings.append(Finding(id="", domain="disk", severity="medium", title=f"系统盘空间偏紧：{free_pct}%",
                                    detail=f"剩余 {sysinfo.get('disk_free', 0) / (1024**3):.1f} GB",
                                    action="用 DiskLens 查看占用大户"))
    if hosts["custom_lines"] > 0:
        findings.append(Finding(
            id="", domain="security", severity="info" if hosts["custom_lines"] <= 20 else "medium",
            title=f"hosts 文件存在 {hosts['custom_lines']} 条自定义记录",
            detail="；".join(hosts["sample"]),
            evidence=[hosts["path"]],
            action="确认这些域名映射是否为你自己配置",
        ))

    drv_summary = None
    if include_drivers and "drivers" in futures:
        drv_summary = futures["drivers"].result()
        if drv_summary.get("counts", {}).get("old_candidates", 0) > 0:
            findings.append(Finding(
                id="", domain="drivers", severity="info",
                title=f"DriverScope 发现 {drv_summary['counts']['old_candidates']} 个旧驱动候选",
                detail="同 Provider/Class 分组中存在较旧版本且当前未被设备使用；详情运行 cs drivers",
                action="运行 cs drivers --all 查看并人工确认，删除前需管理员权限",
            ))

    disk_summary = None
    if include_disk and "disk" in futures:
        disk_summary = futures["disk"].result()
    executor.shutdown(wait=True)

    # Sort findings deterministically: severity first, then domain.
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.domain, f.title))
    for idx, f in enumerate(findings, 1):
        f.id = f"F-{idx:03d}"
    sev_counts = Counter(f.severity for f in findings)
    domain_counts = Counter(f.domain for f in findings)

    session = {
        "id": session_id,
        "kind": "doctor",
        "started_at": started_at,
        "finished_at": now_iso(),
        "duration_s": round(time.time() - t0, 1),
        "system": sysinfo,
        "apps_count": len(apps),
        "startup_stats": startup_stats,
        "signature_checked": sig_checked,
        "orphan_counts": orph["counts"],
        "drivers": drv_summary,
        "disk": disk_summary,
        "findings": [f.to_dict() for f in findings],
        "counts": {
            "high": sev_counts.get("high", 0), "medium": sev_counts.get("medium", 0),
            "info": sev_counts.get("info", 0), "total": len(findings),
            "by_domain": dict(domain_counts),
            "orphans": orph["counts"].get("orphans_total", 0),
        },
        "apps_inventory_duration_s": round(app_t0 - t0, 2),
    }
    return session
