"""Surgeon: build uninstall plans; execute official uninstaller with Vault backups."""
from __future__ import annotations

import os
import re
import subprocess
import time

from ..core import audit, policy
from ..core.models import AppEntry
from ..core.pathguard import PathSecurityError, assert_safe_path
from ..core.util import (extract_command_path, expand, is_admin, now_iso, sys32_path,
                         uninstall_exe_blocked, uninstall_exe_warnings)
from ..winapi.powershell import run_ps
from .rules import match_rule

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
_GUID_RE = re.compile(r"^\{[0-9a-fA-F-]{36}\}$")


def _msi_product_code(app: AppEntry) -> str | None:
    sub = (app.source_key or "").split("\\")[-1]
    if _GUID_RE.match(sub):
        return sub
    m = re.search(r"\{[0-9a-fA-F-]{36}\}", app.uninstall_string or "")
    return m.group(0) if m else None


def build_plan(app: AppEntry, rules: list[dict] | None = None) -> dict:
    rules = rules or []
    rule = match_rule(app, rules)
    protected = bool(app.protected)
    kind = app.kind
    cmd = app.quiet_uninstall_string or app.uninstall_string
    exe = extract_command_path(cmd) if cmd else None
    executable_exists = None
    if kind == "appx":
        executable_exists = True
    elif exe:
        executable_exists = os.path.isfile(exe)
    if kind == "msi":
        code = _msi_product_code(app)
        if code:
            msiexec = sys32_path("msiexec.exe")
            cmd = f'"{msiexec}" /x {code} /qn /norestart'
            exe = msiexec
            executable_exists = os.path.isfile(exe)
    if kind == "appx":
        cmd = f"Remove-AppxPackage -Package '{app.source_key.replace(chr(39), chr(39) * 2)}'"
        exe = "powershell.exe"
        executable_exists = True
    blocked_reason = ""
    if executable_exists and kind != "appx":
        blocked_reason = uninstall_exe_blocked(exe)
    warnings = uninstall_exe_warnings(exe) if kind != "appx" else []
    rule_paths = []
    rule_reg = []
    if rule:
        loc = rule.get("locations") or {}
        for p in loc.get("paths") or []:
            ep = expand(p)
            rule_paths.append({"path": ep, "exists": os.path.exists(ep),
                               "protected": policy.is_protected_path(ep)[0]})
        for k in loc.get("registry") or []:
            rule_reg.append({"key": k, "protected": policy.is_protected_registry(k)[0]})
    steps = []
    if executable_exists and not blocked_reason:
        steps.append({"level": "L0", "action": "official_uninstall", "detail": cmd})
    elif executable_exists and blocked_reason:
        steps.append({"level": "L0", "action": "blocked", "detail": blocked_reason})
    elif cmd:
        steps.append({"level": "L0", "action": "unavailable", "detail": f"卸载程序不存在或无法解析：{cmd}"})
    if rule:
        steps.append({"level": "L1", "action": "generic_cleanup_preview",
                      "detail": f"规则包 {rule['id']} 提供了 {len(rule_paths)} 个路径、{len(rule_reg)} 个注册表键作为残留清理参考"})
    return {
        "app": app.to_public_dict(),
        "generated_at": now_iso(),
        "protected": protected,
        "protected_reason": "系统/不可移除组件，受 Policy 保护" if protected else "",
        "rule_id": rule.get("id") if rule else None,
        "command": cmd,
        "exe": exe,
        "executable_exists": executable_exists,
        "blocked_reason": blocked_reason,
        "warnings": warnings,
        "kind": kind,
        "scope": app.scope,
        "rule_paths": rule_paths,
        "rule_registry": rule_reg,
        "steps": steps,
    }


def _verify_removed(app: AppEntry) -> bool:
    if app.kind == "appx":
        return False  # cannot cheaply verify without PowerShell; caller uses exit code
    import winreg
    try:
        hive, subpath = app.source_key.split("\\", 1)
        h = winreg.HKEY_LOCAL_MACHINE if hive.upper() == "HKLM" else winreg.HKEY_CURRENT_USER
        subpath = subpath.replace("WOW6432Node\\", "") if hive.upper().startswith("HKLM") else subpath
        try:
            k = winreg.OpenKey(h, app.source_key.split("\\", 1)[1], 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        except OSError:
            return True
        winreg.CloseKey(k)
        return False
    except Exception:
        return False


def _run_official(app: AppEntry, plan: dict, timeout: int) -> dict:
    """Execute the official uninstaller. Returns a result dict; never raises."""
    if app.kind == "appx":
        try:
            pkg = app.source_key.replace("'", "''")
            run_ps(f"Remove-AppxPackage -Package '{pkg}'", timeout=timeout)
            return {"ok": True, "output": "Remove-AppxPackage 已执行", "returncode": 0,
                    "timed_out": False, "verify_removed": True}
        except Exception as exc:
            return {"ok": False, "output": str(exc), "returncode": -1,
                    "timed_out": False, "verify_removed": False}
    cmd = plan.get("command")
    exe = plan.get("exe")
    blocked = plan.get("blocked_reason") or uninstall_exe_blocked(exe)
    if blocked:
        return {"ok": False, "error": f"卸载器被安全策略拦截：{blocked}", "returncode": -1,
                "timed_out": False, "verify_removed": False}
    if not cmd or not exe or not os.path.isfile(exe):
        return {"ok": False, "error": "卸载程序不存在或命令无法解析", "returncode": -1,
                "timed_out": False, "verify_removed": False}
    cwd = app.install_location if app.install_location and os.path.isdir(app.install_location) else None
    started = time.time()
    try:
        proc = subprocess.run(cmd, shell=False, cwd=cwd, timeout=timeout,
                              capture_output=True, creationflags=_CREATE_NO_WINDOW)
        rc = proc.returncode
        out = (proc.stdout + proc.stderr).decode("mbcs", "replace")[-2000:]
        timed_out = False
    except subprocess.TimeoutExpired:
        rc, out, timed_out = -1, f"卸载器超过 {timeout}s 未结束（可能弹出了交互界面）", True
    except Exception as exc:
        rc, out, timed_out = -1, str(exc), False
    removed = _verify_removed(app)
    # Exit code 0 is authoritative; registry entries may legitimately linger briefly.
    ok = (rc == 0) and not timed_out
    return {"ok": ok, "returncode": rc, "output": out, "timed_out": timed_out,
            "verify_removed": removed, "duration_s": round(time.time() - started, 2)}


def apply_uninstall(app: AppEntry, plan: dict, vault, *, level: str = "L0",
                     yes: bool = False, timeout: int = 300) -> dict:
    """Execute official uninstaller; L1 additionally performs rule-based cleanup.

    Order: L1 validation -> Vault backup of uninstall registry key -> official
    uninstaller -> (optional L1) quarantine rule paths / delete rule registry keys.
    The whole operation is one Vault transaction and can be rolled back by txn.
    """
    if not yes:
        return {"ok": False, "error": "需要 --yes 确认才会执行"}
    if app.protected:
        return {"ok": False, "error": "受保护软件，Policy 拒绝卸载"}
    if plan.get("blocked_reason"):
        return {"ok": False, "error": f"卸载器被安全策略拦截：{plan['blocked_reason']}"}
    if app.scope == "machine" and not is_admin():
        return {"ok": False, "error": "机器级软件卸载需要管理员权限（请以管理员身份运行）"}
    if level == "L1" and not plan.get("rule_id"):
        return {"ok": False, "error": "L1 需要命中的规则包（无规则不允许盲删）；可先用 L0 或运行 cs trace 生成规则"}
    txn_id = vault.create_transaction(f"uninstall:{app.id}", app.name)
    backups = []
    # Back up the uninstall registry key when present (vault-first, non-destructive).
    if app.kind in ("registry", "msi") and (app.source_key or "").lower().startswith(("hklm\\", "hkcu\\")):
        try:
            item = vault.quarantine_registry(txn_id, app.source_key, note="uninstall entry backup")
            backups.append(item["id"])
        except Exception as exc:
            audit.record("uninstall.backup_failed", app.source_key, "failed", {"error": str(exc)})

    official = _run_official(app, plan, timeout)
    audit.record("uninstall.official", app.name, "ok" if official.get("ok") else "failed",
                 {"txn": txn_id, "rc": official.get("returncode"), "timeout": official.get("timed_out"),
                  "level": level})

    l1 = None
    if level == "L1":
        l1 = _apply_generic_l1(app, plan, vault, txn_id, backups)
    # Overall success: official succeeded AND (if requested) L1 completed without errors.
    ok = bool(official.get("ok")) and (l1 is None or bool(l1.get("ok")))
    if level == "L1" and not official.get("ok") and l1 and l1.get("ok"):
        # Uninstaller missing/broken but rule cleanup succeeded: mark partial, not complete.
        status = "partial"
    else:
        status = "completed" if ok else "failed"
    vault.close(txn_id, status)
    result = {"ok": ok, "txn_id": txn_id, "level": level, "backups": backups,
              "official": official}
    if l1 is not None:
        result["l1"] = l1
        result["moved"] = l1.get("moved", [])
        result["errors"] = l1.get("errors", [])
    # Flatten common fields for CLI/JSON readability.
    result["returncode"] = official.get("returncode")
    result["output"] = official.get("output", official.get("error", ""))
    result["timed_out"] = official.get("timed_out", False)
    result["verify_removed"] = official.get("verify_removed", False)
    audit.record("uninstall.apply", app.name, "ok" if ok else "failed",
                 {"txn": txn_id, "level": level, "status": status})
    return result


def _reg_key_exists(key_path: str) -> bool:
    import winreg
    hive_s, sub = key_path.split("\\", 1)
    hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}.get(hive_s.upper())
    if hive is None:
        return False
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            k = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | view)
            winreg.CloseKey(k)
            return True
        except OSError:
            continue
    return False


def _apply_generic_l1(app: AppEntry, plan: dict, vault, txn_id: str, backups: list) -> dict:
    """Rule-pack based cleanup inside an existing transaction (does not close it)."""
    if not plan.get("rule_id"):
        return {"ok": False, "moved": [], "errors": ["L1 需要命中的规则包（无规则不允许盲删）"],
                "backups": backups, "level": "L1"}
    moved = []
    skipped = []
    errors = []
    for item in plan.get("rule_paths") or []:
        if not item.get("exists"):
            skipped.append(item["path"])
            continue
        try:
            it = vault.quarantine_path(txn_id, item["path"], note=f"rule {plan['rule_id']}")
            moved.append(it["original_path"])
        except (PathSecurityError, OSError) as exc:
            errors.append(f"{item['path']}: {exc}")
    for item in plan.get("rule_registry") or []:
        key = item["key"]
        if not _reg_key_exists(key):
            skipped.append(key)
            continue
        try:
            vault.delete_registry(txn_id, key, note=f"rule {plan['rule_id']}")
        except Exception as exc:
            errors.append(f"{key}: {exc}")
    return {"ok": not errors, "moved": moved, "skipped": skipped, "errors": errors,
            "backups": backups, "level": "L1"}
