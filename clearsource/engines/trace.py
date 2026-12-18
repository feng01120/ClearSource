"""Simple before/after filesystem trace sessions (observed manifests)."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from ..core.util import data_dir, ensure_dir, expand, now_iso, short_hash, slugify, stamp
from .rules import validate_rule, user_rules_dir
from ..core.pathguard import assert_safe_path

_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def traces_dir() -> Path:
    return ensure_dir(data_dir() / "traces")


def _snapshot(roots: list[str]) -> dict[str, list]:
    snap: dict[str, list] = {}
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            # Skip reparse-point directories (junctions / symlinks) entirely.
            kept = []
            for dn in dirnames:
                full = os.path.join(dirpath, dn)
                try:
                    st = os.lstat(full)
                    if (getattr(st, "st_file_attributes", 0) or 0) & _REPARSE:
                        continue
                except OSError:
                    continue
                kept.append(dn)
            dirnames[:] = kept
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    st = os.stat(p, follow_symlinks=False)
                    if (getattr(st, "st_file_attributes", 0) or 0) & _REPARSE:
                        continue
                    snap[os.path.normcase(os.path.abspath(p))] = [st.st_size, int(st.st_mtime)]
                except OSError:
                    continue
    return snap


def start(name: str, roots: list[str]) -> dict:
    if not name.strip():
        raise ValueError("需要一个追踪名称")
    if not roots:
        raise ValueError("至少需要一个 --roots 目录")
    clean_roots = []
    for r in roots:
        r = os.path.abspath(expand(r))
        if not os.path.isdir(r):
            raise NotADirectoryError(r)
        assert_safe_path(r, enforce_policy=False)
        clean_roots.append(r)
    slug = slugify(name)
    snap = _snapshot(clean_roots)
    doc = {"name": name, "slug": slug, "roots": clean_roots, "started_at": now_iso(),
           "status": "active", "files": snap}
    out = traces_dir() / f"trace-{slug}-{stamp()}.json"
    out.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return {"trace_file": str(out), "name": name, "roots": clean_roots, "file_count": len(snap)}


def _find_active(slug: str) -> Path | None:
    files = sorted(traces_dir().glob(f"trace-{slug}-*.json"), reverse=True)
    for f in files:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            if d.get("status") == "active":
                return f
        except Exception:
            continue
    return None


def stop(name: str, save_rule: bool = False) -> dict:
    slug = slugify(name)
    tf = _find_active(slug)
    if not tf:
        raise FileNotFoundError(f"未找到活动追踪：{name}（先运行 trace start）")
    doc = json.loads(tf.read_text(encoding="utf-8"))
    after = _snapshot(doc["roots"])
    before = doc["files"]
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(p for p in set(after) & set(before) if after[p] != before[p])
    result = {
        "name": doc["name"], "slug": slug, "roots": doc["roots"],
        "started_at": doc["started_at"], "finished_at": now_iso(),
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed),
                   "before": len(before), "after": len(after)},
        "added_sample": added[:200], "changed_sample": changed[:100], "removed_sample": removed[:100],
    }
    res_path = traces_dir() / f"result-{slug}-{stamp()}.json"
    res_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    doc["status"] = "closed"
    doc.pop("files", None)
    tf.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")

    if save_rule and added:
        # Derive coarse directory candidates from added files. A top-level added
        # directory yields that directory; loose files yield their parent.
        dirs = sorted({os.path.dirname(p) for p in added})
        rid = re.sub(r"[^a-z0-9._-]+", "-", slug.lower()).strip("-._")
        if len(rid) < 2 or not rid[0].isalnum():
            rid = "trace-" + short_hash(doc["name"], 8)
        rule = {
            "id": rid[:60], "name": doc["name"],
            "match": {"display_name": [doc["name"]]},
            "locations": {"paths": dirs[:5], "registry": [], "services": [], "tasks": [],
                          "firewall_rule_names": []},
            "notes": "由 trace 自动生成草稿：请人工审阅后使用。",
        }
        errs = validate_rule(rule)
        if not errs:
            rp = user_rules_dir() / f"{rid[:60]}.json"
            rp.write_text(json.dumps(rule, ensure_ascii=False, indent=2), encoding="utf-8")
            result["saved_rule"] = str(rp)
        else:
            result["saved_rule_errors"] = errs
    result["result_file"] = str(res_path)
    return result
