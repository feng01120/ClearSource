"""Residue cleanup: dead startup values and broken uninstall entries.

Vault-first: every registry object is exported into the vault before it is
removed, so `cs vault restore <txn>` brings it back.
"""
from __future__ import annotations

import os
import winreg

from ..core.policy import is_protected_registry
from ..core.util import extract_command_path, now_iso
from . import inventory, orphan

_HIVES = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER,
          "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE, "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER}


def _split_key(key: str) -> tuple[int, str]:
    hive, _, sub = key.partition("\\")
    if hive.upper() not in _HIVES:
        raise ValueError(f"不支持的注册表根：{hive}")
    return _HIVES[hive.upper()], sub


def plan(include_run: bool = True, include_uninstall: bool = True, apps=None,
         include_services: bool = False) -> dict:
    """Read-only: list startup values / uninstall entries / dead services whose target is gone."""
    items: list[dict] = []
    skipped: list[dict] = []
    if include_services:
        from ..core.policy import is_dead_service_key
        for s in orphan.collect_services():
            if s.get("exists") is not False:
                continue
            key = s["source"]
            if not is_dead_service_key(key):
                skipped.append({"kind": "service_key", "key": key, "label": s["name"],
                                "reason": "不满足死服务条件（启动类型/映像/关键服务）"})
                continue
            items.append({"kind": "service_key", "key": key, "value_name": "", "view": "64",
                          "label": s["name"], "target": s["command"]})
    if include_run:
        for e in orphan.collect_run_entries():
            if e.get("exists") is not False:
                continue
            key = e["source"]
            protected, why = is_protected_registry(key)
            rec = {"kind": "run_value", "key": key, "value_name": e["name"], "view": "64",
                   "label": e["name"], "target": e["command"], "protected": protected}
            (skipped if protected else items).append(rec if not protected else {**rec, "reason": why})
    if include_uninstall:
        for a in (apps if apps is not None else inventory.scan_apps(include_appx=False)):
            if a.kind == "appx" or a.protected:
                continue
            cmd = a.quiet_uninstall_string or a.uninstall_string
            if not cmd:
                continue
            exe = extract_command_path(cmd)
            if not exe or ":" not in exe or os.path.isfile(exe):
                continue
            view = "32" if "WOW6432Node" in a.source_key else "64"
            protected, why = is_protected_registry(a.source_key)
            rec = {"kind": "uninstall_key", "key": a.source_key, "value_name": "", "view": view,
                   "label": a.name, "target": exe, "protected": protected}
            (skipped if protected else items).append(rec if not protected else {**rec, "reason": why})
    return {"generated_at": now_iso(), "items": items, "skipped": skipped}


def _delete_value(key: str, value_name: str, view: str) -> None:
    hive, sub = _split_key(key)
    flag = winreg.KEY_SET_VALUE | (winreg.KEY_WOW64_32KEY if view == "32" else winreg.KEY_WOW64_64KEY)
    with winreg.OpenKey(hive, sub, 0, flag) as k:
        winreg.DeleteValue(k, value_name)


def apply(plan_items: list[dict], vault, note: str = "clean") -> dict:
    """Execute a cleanup plan inside one vault transaction. Never deletes without export."""
    txn = vault.create_transaction("clean", note)
    done, errors = [], []
    for it in plan_items:
        try:
            if it["kind"] == "service_key":
                from ..core.policy import is_dead_service_key
                if not is_dead_service_key(it["key"]):
                    raise PermissionError("服务不再是死服务（映像已存在或为关键服务），拒绝删除")
            if is_protected_registry(it["key"])[0]:
                raise PermissionError("受保护注册表键")
            item = vault.quarantine_registry(txn, it["key"],
                                             note=f"{it['kind']} {it.get('value_name') or it['label']}",
                                             view=it["view"])
            if it["kind"] == "run_value":
                _delete_value(it["key"], it["value_name"], it["view"])
            else:
                from .vault import _REG_EXE, _CREATE_NO_WINDOW
                import subprocess
                cmd = [_REG_EXE, "delete", it["key"], "/f"]
                if it["view"] in ("32", "64"):
                    cmd.append(f"/reg:{it['view']}")
                proc = subprocess.run(cmd, capture_output=True, timeout=30, creationflags=_CREATE_NO_WINDOW)
                if proc.returncode != 0:
                    raise RuntimeError(proc.stderr.decode("mbcs", "replace")[:200])
            m = vault.load(txn)
            for i, x in enumerate(m["items"]):
                if x["id"] == item["id"]:
                    x["deleted_value"] = it.get("value_name", "")
                    x["deleted"] = True
                    m["items"][i] = x
            vault.save(m)
            done.append(it["label"])
        except Exception as exc:
            errors.append(f"{it['label']}: {exc}")
    vault.close(txn, "completed" if not errors else ("partial" if done else "failed"))
    return {"txn_id": txn, "removed": done, "errors": errors}
