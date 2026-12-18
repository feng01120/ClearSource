"""Orphan / residue detection: dead startup entries, services, tasks, shell extensions, uninstallers."""
from __future__ import annotations

import os
import winreg

from ..core.models import AppEntry, Finding
from ..core.util import expand, extract_command_path, now_iso
from ..winapi.powershell import run_ps_json

_RUN_ROOTS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "machine"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "machine"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "machine"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "machine"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "user"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "user"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "user"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "machine"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "user"),
]

_HIVE_NAME = {
    winreg.HKEY_LOCAL_MACHINE: "HKLM",
    winreg.HKEY_CURRENT_USER: "HKCU",
    winreg.HKEY_CLASSES_ROOT: "HKCR",
}


def _safe_exists(path: str | None) -> bool | None:
    if not path:
        return None
    try:
        return os.path.isfile(path)
    except Exception:
        return False


def collect_run_entries() -> list[dict]:
    entries: list[dict] = []
    for hive, sub, scope in _RUN_ROOTS:
        try:
            k = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        except OSError:
            continue
        with k:
            i = 0
            while True:
                try:
                    name, val, _typ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if not isinstance(val, str) or not val.strip():
                    continue
                exe = extract_command_path(val)
                entries.append({
                    "type": "run", "name": name, "command": val, "exe": exe,
                    "exists": _safe_exists(exe), "source": f"{_HIVE_NAME.get(hive, 'HK')}\\{sub}",
                    "scope": scope,
                })
    return entries


def collect_startup_folders() -> list[dict]:
    folders = []
    for env, scope in ((os.environ.get("APPDATA"), "user"), (os.environ.get("ProgramData"), "machine")):
        if not env:
            continue
        p = os.path.join(env, r"Microsoft\Windows\Start Menu\Programs\Startup")
        if not os.path.isdir(p):
            continue
        try:
            for e in os.scandir(p):
                if e.is_file() and e.name.lower().endswith(".lnk"):
                    folders.append({"type": "startup_folder", "name": e.name, "command": e.path,
                                    "exe": e.path, "exists": True, "source": p, "scope": scope})
        except OSError:
            pass
    return folders


def collect_services() -> list[dict]:
    entries: list[dict] = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services")
    except OSError:
        return entries
    with root:
        i = 0
        while True:
            try:
                svc = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                sk = winreg.OpenKey(root, svc)
            except OSError:
                continue
            with sk:
                def qv(name, default=None):
                    try:
                        return winreg.QueryValueEx(sk, name)[0]
                    except OSError:
                        return default
                image = qv("ImagePath", "")
                if not isinstance(image, str) or not image.strip():
                    continue
                start = qv("Start", 3)
                typ = qv("Type", 0)
                try:
                    auto = int(start) in (0, 1, 2)
                except Exception:
                    auto = False
                try:
                    is_driver = (int(typ) & 0xF) in (1, 2)
                except Exception:
                    is_driver = False
                exe = extract_command_path(image)
                entries.append({
                    "type": "service", "name": svc, "display_name": str(qv("DisplayName", svc) or svc),
                    "command": image, "exe": exe, "exists": _safe_exists(exe),
                    "start": int(start) if isinstance(start, int) else 3,
                    "auto": auto, "is_driver": is_driver,
                    "source": r"HKLM\SYSTEM\CurrentControlSet\Services" + "\\" + svc,
                })
    return entries


def _tasks_from_xml() -> list[dict]:
    """Fast path: read task XML files directly (locale independent, no PowerShell).

    Files the user cannot read are skipped silently; the caller falls back to
    PowerShell when this yields too few tasks.
    """
    import xml.etree.ElementTree as ET
    base = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Tasks")
    out: list[dict] = []
    for dirpath, _dirnames, filenames in os.walk(base):
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            try:
                with open(path, "rb") as fh:
                    head = fh.read(4096)
                if b"<Task" not in head:
                    continue
                # Task XML is UTF-16 in some builds; let ElementTree sniff the declaration.
                root = ET.parse(path).getroot()
            except (OSError, ET.ParseError, ValueError):
                continue
            task_name = "\\" + os.path.relpath(path, base).replace("/", "\\")
            for actions in root.findall("{*}Actions"):
                for ex in actions.findall("{*}Exec"):
                    cmd_el, arg_el = ex.find("{*}Command"), ex.find("{*}Arguments")
                    exe_raw = (cmd_el.text or "").strip() if cmd_el is not None else ""
                    if not exe_raw:
                        continue
                    exe = extract_command_path(exe_raw)
                    out.append({
                        "type": "task", "name": task_name, "command": exe_raw,
                        "arguments": (arg_el.text or "").strip() if arg_el is not None else "",
                        "exe": exe, "exists": _safe_exists(exe), "state": "",
                        "source": "TaskScheduler\\" + task_name,
                    })
    return out


def collect_scheduled_tasks() -> list[dict]:
    try:
        fast = _tasks_from_xml()
    except Exception:
        fast = []
    # 100+ tasks exist on a normal Windows box; a tiny count means the XML
    # directory was unreadable (locked down / non-standard layout) -> fall back.
    if len(fast) >= 20:
        return fast
    script = r"""
    Get-ScheduledTask | ForEach-Object {
      $t = $_
      foreach ($a in $t.Actions) {
        if ($a.Execute) {
          [pscustomobject]@{
            Task = [string]($t.TaskPath + $t.TaskName); Execute = [string]$a.Execute;
            Arguments = [string]$a.Arguments; State = [string]$t.State
          }
        }
      }
    } | ConvertTo-Json -Depth 3 -Compress
    """
    try:
        data = run_ps_json(script, timeout=40)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    out: list[dict] = []
    for item in data or []:
        if not isinstance(item, dict):
            continue
        exe_raw = str(item.get("Execute") or "")
        exe = extract_command_path(exe_raw)
        out.append({
            "type": "task", "name": str(item.get("Task") or ""), "command": exe_raw,
            "arguments": str(item.get("Arguments") or ""), "exe": exe,
            "exists": _safe_exists(exe), "state": str(item.get("State") or ""),
            "source": "TaskScheduler\\" + str(item.get("Task") or ""),
        })
    return out


def collect_shell_extensions() -> list[dict]:
    entries: list[dict] = []
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID", winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\WOW6432Node\CLSID", 0),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Classes\CLSID", 0),
    ]
    for hive, base, view in roots:
        try:
            root = winreg.OpenKey(hive, base, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    clsid = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    # Open the full path in one call: cheaper than opening CLSID first.
                    with winreg.OpenKey(root, f"{clsid}\\InprocServer32") as ip:
                        path, _ = winreg.QueryValueEx(ip, "")
                except OSError:
                    continue
                if not isinstance(path, str) or not path.strip():
                    continue
                path = expand(path)
                if "\\" not in path and ":" not in path:
                    continue
                if not os.path.isfile(path):
                    entries.append({
                        "type": "shell_ext", "name": clsid, "command": path, "exe": path,
                        "exists": False, "source": f"{_HIVE_NAME.get(hive, 'HK')}\\{base}\\{clsid}\\InprocServer32",
                    })
    return entries


def _add_finding(findings: list[Finding], domain: str, severity: str, title: str,
                 detail: str, evidence: list[str], source: str, action: str | None = None) -> None:
    findings.append(Finding(id="", domain=domain, severity=severity, title=title,
                            detail=detail, evidence=evidence, action=action))


def collect_all(apps: list[AppEntry] | None = None) -> dict:
    """Collect startup entries and orphan findings in one pass.

    Services (registry), scheduled tasks (PowerShell) and shell extensions
    (registry) are independent; collect them concurrently.
    """
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=3) as ex:
        f_services = ex.submit(collect_services)
        f_tasks = ex.submit(collect_scheduled_tasks)
        f_shell = ex.submit(collect_shell_extensions)
        run_entries = collect_run_entries()
        startup_folders = collect_startup_folders()
        services = f_services.result()
        tasks = f_tasks.result()
        shell_exts = f_shell.result()

    findings: list[Finding] = []
    for e in run_entries:
        if e["exists"] is False:
            _add_finding(findings, "startup", "medium", f"启动项指向不存在的文件：{e['name']}",
                         f"命令：{e['command']}", [e["source"]], "startup",
                         "查看启动项；确认无用后可禁用/删除")
    auto_services = [s for s in services if s["auto"]]
    for s in services:
        if s["exists"] is False:
            sev = "high" if s["auto"] else "medium"
            kind = "驱动服务" if s["is_driver"] else "服务"
            _add_finding(findings, "residue" if not s["auto"] else "system", sev,
                         f"孤儿{kind}：{s['name']}",
                         f"{s['display_name']} 的 ImagePath 指向不存在的文件：{s['command']}",
                         [s["source"]], "service",
                         "确认非系统服务后，用管理员权限停止并删除该服务")

    for t in tasks:
        if t["exists"] is False:
            _add_finding(findings, "residue", "medium", f"计划任务指向不存在的程序：{t['name']}",
                         f"Execute：{t['command']} {t['arguments']}".strip(),
                         [t["source"]], "task",
                         "确认任务无用后可删除（需管理员）")

    if shell_exts:
        uniq_dlls = len({s["command"].lower() for s in shell_exts})
        sample = "；".join(f"{s['name']} → {s['command']}" for s in shell_exts[:5])
        _add_finding(findings, "residue", "medium",
                     f"Shell 扩展指向不存在的 DLL：{len(shell_exts)} 个 CLSID（{uniq_dlls} 个缺失文件）",
                     "示例：" + sample + (" …" if len(shell_exts) > 5 else ""),
                     [s["source"] for s in shell_exts[:8]], "shell_ext",
                     "多数由旧版软件卸载不彻底遗留；确认后备份并清理对应 CLSID 注册（批量项见 cs orphans --json）")

    uninstall_count = 0
    if apps:
        for a in apps:
            if a.kind == "appx":
                continue
            cmd = a.quiet_uninstall_string or a.uninstall_string
            if not cmd:
                continue
            exe = extract_command_path(cmd)
            if not exe or ":" not in exe:
                continue
            if not os.path.isfile(exe):
                uninstall_count += 1
                _add_finding(findings, "residue", "medium", f"卸载项损坏：{a.name}",
                             f"卸载程序不存在：{exe}",
                             [a.source_key], "uninstall",
                             "可用清源登记为孤儿软件并清理，或重新安装官方卸载器")

    return {
        "generated_at": now_iso(),
        "run_entries": run_entries,
        "startup_folders": startup_folders,
        "services": services,
        "auto_services_count": len(auto_services),
        "tasks": tasks,
        "tasks_count": len(tasks),
        "shell_extensions": shell_exts,
        "findings": findings,
        "counts": {
            "startup_entries": len(run_entries) + len(startup_folders),
            "services": len(services),
            "auto_services": len(auto_services),
            "tasks": len(tasks),
            "shell_extension_orphans": len(shell_exts),
            "missing_run_entries": sum(1 for e in run_entries if e["exists"] is False),
            "missing_services": sum(1 for s in services if s["exists"] is False),
            "missing_tasks": sum(1 for t in tasks if t["exists"] is False),
            "broken_uninstall": uninstall_count,
            "orphans_total": len(findings),
        },
    }
