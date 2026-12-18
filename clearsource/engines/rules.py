"""Recipe rule pack: schema validation and app matching (JSON subset of the YAML spec)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from ..core import policy
from ..core.models import AppEntry
from ..core.util import data_dir, expand

_BUILTIN = Path(__file__).resolve().parents[2] / "rules" / "builtin.json"
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")


def _check_path(p: str, errors: list[str], rid: str) -> None:
    if not isinstance(p, str) or not p.strip():
        errors.append(f"{rid}: 空路径")
        return
    if any(ch in p for ch in "*?"):
        errors.append(f"{rid}: 规则路径不允许通配符: {p}")
        return
    ex = expand(p)
    if "%" in ex:
        errors.append(f"{rid}: 未解析的环境变量: {p}")
        return
    if not os.path.isabs(ex):
        errors.append(f"{rid}: 路径必须是绝对路径或环境变量开头: {p}")
        return
    prot, reason = policy.is_protected_path(ex)
    if prot:
        errors.append(f"{rid}: 命中保护路径，规则被拒绝: {p} ({reason})")
    try:
        import ntpath
        d, rest = ntpath.splitdrive(ntpath.normpath(ex))
        if rest.strip("\\/") == "":
            errors.append(f"{rid}: 不允许盘根: {p}")
    except Exception:
        pass


def _check_registry(k: str, errors: list[str], rid: str) -> None:
    if not isinstance(k, str) or "\\" not in k:
        errors.append(f"{rid}: 非法注册表路径: {k}")
        return
    low = k.lower()
    if not low.startswith(("hklm\\", "hkcu\\", "hkcr\\", "hku\\", "hkcc\\")):
        errors.append(f"{rid}: 注册表路径必须以 hive 开头: {k}")
        return
    parts = [x for x in k.split("\\") if x]
    # hive + at least two levels, e.g. HKLM\Software\Vendor；拒绝 HKLM\Software、HKLM\OFFLINE 这类过宽键
    if len(parts) < 3:
        errors.append(f"{rid}: 注册表路径过宽: {k}")
        return
    if low.rstrip("\\") in {
        r"hklm\software\microsoft", r"hklm\software\classes", r"hklm\software\wow6432node",
        r"hkcr\clsid", r"hkcu\software\microsoft", r"hkcu\software\classes",
    }:
        errors.append(f"{rid}: 注册表路径过宽: {k}")
        return
    if any(ch in k for ch in "*?"):
        errors.append(f"{rid}: 注册表路径不允许通配符: {k}")
        return
    prot, reason = policy.is_protected_registry(k)
    if prot:
        errors.append(f"{rid}: 命中保护注册表键，规则被拒绝: {k} ({reason})")


def validate_rule(rule: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(rule, dict):
        return ["规则必须是对象"]
    rid = str(rule.get("id") or "")
    if not _ID_RE.match(rid):
        errors.append(f"非法 id: {rid!r}")
        rid = rid or "<unknown>"
    if not rule.get("name"):
        errors.append(f"{rid}: 缺少 name")
    match = rule.get("match")
    if not isinstance(match, dict):
        errors.append(f"{rid}: match 必须是对象")
    else:
        allowed_match = {"display_name", "publisher", "exe_names", "product_codes"}
        extra = set(match) - allowed_match
        if extra:
            errors.append(f"{rid}: match 含未知字段 {sorted(extra)}")
        for k in ("display_name", "publisher", "exe_names", "product_codes"):
            v = match.get(k, [])
            if v is not None and (not isinstance(v, list) or not all(isinstance(x, str) for x in v)):
                errors.append(f"{rid}: match.{k} 必须是字符串数组")
        if not any(match.get(k) for k in ("display_name", "publisher", "exe_names", "product_codes")):
            errors.append(f"{rid}: match 至少需要一个判据")
    loc = rule.get("locations")
    if not isinstance(loc, dict):
        errors.append(f"{rid}: 缺少 locations 对象")
    else:
        allowed_loc = {"paths", "registry", "services", "tasks", "firewall_rule_names", "shell_extension_clsids", "drivers", "startup_values"}
        extra = set(loc) - allowed_loc
        if extra:
            errors.append(f"{rid}: locations 含未知字段 {sorted(extra)}")
        paths = loc.get("paths") or []
        if not isinstance(paths, list):
            errors.append(f"{rid}: locations.paths 必须是数组")
        else:
            for p in paths:
                _check_path(p, errors, rid)
        regs = loc.get("registry") or []
        if not isinstance(regs, list):
            errors.append(f"{rid}: locations.registry 必须是数组")
        else:
            for k in regs:
                _check_registry(k, errors, rid)
        for k in ("services", "tasks", "firewall_rule_names", "shell_extension_clsids", "drivers", "startup_values"):
            v = loc.get(k, [])
            if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() and "*" not in x for x in v):
                errors.append(f"{rid}: locations.{k} 必须是非空、无通配符的字符串数组")
    return errors


def validate_pack(data: dict) -> tuple[list[dict], list[str]]:
    errors: list[str] = []
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        return [], ["规则包必须是 {schema:1, rules:[...]} 结构"]
    valid: list[dict] = []
    seen: set[str] = set()
    for rule in data["rules"]:
        errs = validate_rule(rule)
        rid = str(rule.get("id", "")) if isinstance(rule, dict) else ""
        if not errs and rid in seen:
            errs = [f"{rid}: id 重复"]
        if errs:
            errors.extend(errs)
        else:
            seen.add(rid)
            valid.append(rule)
    return valid, errors


def load_builtin() -> list[dict]:
    if not _BUILTIN.exists():
        return []
    try:
        data = json.loads(_BUILTIN.read_text(encoding="utf-8"))
        valid, errs = validate_pack(data)
        return valid
    except Exception:
        return []


def user_rules_dir() -> Path:
    p = data_dir() / "rules" / "user"
    p.mkdir(parents=True, exist_ok=True)
    return p


def load_all_rules() -> tuple[list[dict], list[str]]:
    """User rules override builtin rules with the same id."""
    rules: dict[str, dict] = {}
    errors: list[str] = []
    for r in load_builtin():
        rules[r["id"]] = r
    base = user_rules_dir()
    for f in sorted(base.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "rules" in data and data.get("schema") == 1:
                valid, errs = validate_pack(data)
            else:
                errs = validate_rule(data)
                valid = [] if errs else [data]
            errors.extend(errs)
            for r in valid:
                rules[r["id"]] = r
        except Exception as exc:
            errors.append(f"{f.name}: {exc}")
    return list(rules.values()), errors


def match_rule(app: AppEntry, rules: list[dict]) -> dict | None:
    name = (app.name or "").lower()
    pub = (app.publisher or "").lower()
    exe = os.path.basename((app.raw or {}).get("uninstall_exe") or "").lower()
    src = (app.source_key or "").lower()
    for r in rules:
        m = r.get("match") or {}
        hit = False
        for pat in m.get("display_name") or []:
            if pat and (pat.lower() == name or pat.lower() in name):
                hit = True
        if not hit:
            for pat in m.get("publisher") or []:
                if pat and pat.lower() in pub:
                    hit = True
        if not hit and exe:
            for pat in m.get("exe_names") or []:
                if pat and pat.lower() == exe:
                    hit = True
        if not hit:
            for pat in m.get("product_codes") or []:
                if pat and pat.lower() in src:
                    hit = True
        if hit:
            return r
    return None


def match_rule_with_reason(app: AppEntry, rules: list[dict]) -> tuple[dict | None, str]:
    r = match_rule(app, rules)
    if not r:
        return None, ""
    return r, f"规则包命中: {r.get('id')}"
