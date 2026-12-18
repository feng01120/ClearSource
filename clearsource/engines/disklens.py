"""DiskLens: pragmatic fast directory-tree scanner + offline HTML report.

Note: this implementation uses os.scandir (reparse-point safe) rather than raw
NTFS MFT parsing. The engine interface is kept separate so a native MFT backend
can be plugged in later without touching CLI/report code.
"""
from __future__ import annotations

import hashlib
import heapq
import html
import os
import stat
from collections import defaultdict
from pathlib import Path

from ..core.pathguard import strip_long_prefix
from ..core.util import format_bytes, long_path, now_iso, stamp

_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def dir_size(path: str) -> int:
    """Fast directory size with os.scandir (reparse points are skipped)."""
    total = 0
    stack = [long_path(path)]
    while stack:
        p = stack.pop()
        try:
            with os.scandir(p) as it:
                for e in it:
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
    return total


def _top_from_heap(heap: list, top_n: int) -> list[dict]:
    return [{"path": strip_long_prefix(p), "size": s} for s, p in sorted(heap, reverse=True)[:top_n]]


def scan(root: str, top_n: int = 30, dupes: bool = False, keep_tree: bool = True,
         on_progress=None) -> dict:
    root = os.path.abspath(strip_long_prefix(root))
    root_scan = long_path(root)
    if not os.path.isdir(root_scan):
        raise NotADirectoryError(root)
    started = now_iso()
    root_name = os.path.basename(root.rstrip("\\/")) or root

    def disp(p: str) -> str:
        return strip_long_prefix(p)

    dirs: dict[str, dict] = {
        root_scan: {"name": root_name, "path": root_scan, "parent": None, "children": [],
                    "direct_size": 0, "own_files": 0, "own_subdirs": 0,
                    "size": 0, "files": 0, "dirs": 1}
    }
    errors: list[str] = []
    total_files = 0
    total_dirs = 1
    skipped_reparse = 0
    ext_size = defaultdict(int)
    ext_count = defaultdict(int)
    heap: list[tuple[int, str]] = []
    size_groups: dict[int, list[str]] = defaultdict(list) if dupes else {}
    stack: list[tuple[str, bool]] = [(root_scan, False)]
    visited = 0

    while stack:
        path, visited_flag = stack.pop()
        node = dirs[path]
        if visited_flag:
            size = node["direct_size"] + sum(dirs[c]["size"] for c in node["children"])
            files = node["own_files"] + sum(dirs[c]["files"] for c in node["children"])
            ndirs = 1 + sum(dirs[c]["dirs"] for c in node["children"])
            node["size"], node["files"], node["dirs"] = size, files, ndirs
            continue
        # 先压入“收尾”标记，再压入子目录，保证子目录先于父目录汇总（LIFO）。
        stack.append((path, True))
        try:
            with os.scandir(path) as it:
                for entry in it:
                    visited += 1
                    if on_progress and visited % 20000 == 0:
                        try:
                            on_progress(visited, disp(node["path"]))
                        except Exception:
                            pass
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    attrs = getattr(st, "st_file_attributes", 0) or 0
                    if attrs & _REPARSE:
                        skipped_reparse += 1
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            total_dirs += 1
                            child_path = entry.path
                            dirs[child_path] = {
                                "name": entry.name, "path": child_path, "parent": path,
                                "children": [], "direct_size": 0, "own_files": 0,
                                "own_subdirs": 0, "size": 0, "files": 0, "dirs": 1,
                            }
                            node["children"].append(child_path)
                            stack.append((child_path, False))
                        elif entry.is_file(follow_symlinks=False):
                            total_files += 1
                            size = st.st_size
                            node["direct_size"] += size
                            node["own_files"] += 1
                            ext = (os.path.splitext(entry.name)[1].lower() or "(无扩展名)")
                            ext_size[ext] += size
                            ext_count[ext] += 1
                            if len(heap) < max(200, top_n * 3):
                                heapq.heappush(heap, (size, entry.path))
                            elif size > heap[0][0]:
                                heapq.heapreplace(heap, (size, entry.path))
                            if dupes and size >= 1024 * 1024 and len(size_groups) < 60000:
                                size_groups.setdefault(size, []).append(entry.path)
                    except OSError:
                        continue
        except OSError as exc:
            errors.append(f"{disp(path)}: {exc}")

    root_node = dirs[root_scan]
    # Top dirs overall (subtree size) capped to reasonable count.
    all_dirs = [(d["size"], disp(p)) for p, d in dirs.items() if p != root_scan]
    all_dirs.sort(reverse=True)
    top_dirs = [{"path": p, "size": s} for s, p in all_dirs[:top_n]]
    top_files = _top_from_heap(heap, top_n)
    top_ext = sorted(
        ({"ext": e, "size": s, "count": ext_count[e]} for e, s in ext_size.items()),
        key=lambda x: x["size"], reverse=True,
    )[:15]

    duplicate_groups = []
    if dupes and size_groups:
        cands = [(size, paths) for size, paths in size_groups.items() if len(paths) > 1]
        cands.sort(key=lambda x: x[0] * len(x[1]), reverse=True)
        for size, paths in cands[:200]:
            by_head: dict[str, list[str]] = defaultdict(list)
            for p in paths:
                try:
                    with open(p, "rb") as f:
                        head = hashlib.sha256(f.read(65536)).hexdigest()
                    by_head[head].append(p)
                except OSError:
                    pass
            for subset in by_head.values():
                if len(subset) < 2:
                    continue
                by_full: dict[str, list[str]] = defaultdict(list)
                for p in subset:
                    try:
                        h = hashlib.sha256()
                        with open(p, "rb") as f:
                            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                                h.update(chunk)
                        by_full[h.hexdigest()].append(p)
                    except OSError:
                        pass
                for digest, paths2 in by_full.items():
                    if len(paths2) >= 2:
                        duplicate_groups.append({"size": size, "count": len(paths2),
                                                 "paths": [disp(x) for x in paths2[:12]]})
        duplicate_groups.sort(key=lambda g: g["size"] * (g["count"] - 1), reverse=True)

    def build_tree(p: str, depth: int) -> dict:
        n = dirs[p]
        kids = sorted((dirs[c] for c in n["children"]), key=lambda x: x["size"], reverse=True)
        kids = [k for k in kids if k["size"] > 0][:12]
        node = {"name": n["name"], "path": disp(n["path"]), "size": n["size"],
                "own_size": n["direct_size"], "children": []}
        if depth > 0:
            node["children"] = [build_tree(k["path"], depth - 1) for k in kids]
        return node

    result = {
        "engine": "scandir",
        "root": root,
        "started_at": started,
        "finished_at": now_iso(),
        "total_size": root_node["size"],
        "total_files": total_files,
        "total_dirs": total_dirs,
        "skipped_reparse": skipped_reparse,
        "errors_count": len(errors),
        "errors": errors[:20],
        "top_dirs": top_dirs,
        "top_files": top_files,
        "top_extensions": top_ext,
        "duplicates": duplicate_groups,
        "tree": build_tree(root_scan, 4) if keep_tree else None,
    }
    return result


def summary_of(result: dict) -> dict:
    """Strip bulky tree/duplicate details for embedding into the health report."""
    out = dict(result)
    out.pop("tree", None)
    out["duplicates_count"] = len(out.get("duplicates") or [])
    out.pop("duplicates", None)
    out.pop("errors", None)
    return out


def _esc(x) -> str:
    return html.escape(str(x), quote=True)


def _render_tree(node: dict, depth: int = 0) -> str:
    size = max(int(node.get("size") or 0), 1)
    children = node.get("children") or []
    if depth >= 3 or not children:
        return f'<div class="tm-box leaf" title="{_esc(node["path"])} · {format_bytes(node["size"])}"><span>{_esc(node["name"])}</span><small>{format_bytes(node["size"])}</small></div>'
    total = sum(max(int(c.get("size") or 0), 0) for c in children) or 1
    parts = []
    for c in children:
        w = max(int(c.get("size") or 0) / total * 100.0, 1.5)
        parts.append(f'<div class="tm-col" style="flex:{w:.2f} 1 0">{_render_tree(c, depth + 1)}</div>')
    return f'<div class="tm-box" title="{_esc(node["path"])} · {format_bytes(node["size"])}"><div class="tm-head"><span>{_esc(node["name"])}</span><small>{format_bytes(node["size"])}</small></div><div class="tm-row">{"".join(parts)}</div></div>'


def write_disk_html(result: dict, out_path: str | Path) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    rows_dirs = "".join(
        f"<tr><td>{_esc(d['path'])}</td><td class='num'>{format_bytes(d['size'])}</td></tr>" for d in result["top_dirs"]
    ) or "<tr><td colspan='2'>无</td></tr>"
    rows_files = "".join(
        f"<tr><td>{_esc(f['path'])}</td><td class='num'>{format_bytes(f['size'])}</td></tr>" for f in result["top_files"]
    ) or "<tr><td colspan='2'>无</td></tr>"
    max_ext = max([e["size"] for e in result["top_extensions"]] or [1])
    ext_rows = "".join(
        f"<div class='bar-row'><span class='ext'>{_esc(e['ext'])}</span><div class='bar'><i style='width:{max(e['size']/max_ext*100,1):.1f}%'></i></div><span class='num'>{format_bytes(e['size'])}</span></div>"
        for e in result["top_extensions"]
    ) or "<p>无</p>"
    dup_html = ""
    if result.get("duplicates"):
        items = "".join(
            f"<li><b>{format_bytes(g['size'])} × {g['count']}</b><ul>" + "".join(f"<li>{_esc(p)}</li>" for p in g["paths"]) + "</ul></li>"
            for g in result["duplicates"][:20]
        )
        dup_html = f"<h2>重复文件候选（Top {min(len(result['duplicates']),20)}）</h2><ul class='plain'>{items}</ul>"
    tree_html = _render_tree(result["tree"]) if result.get("tree") else "<p>未保留树结构。</p>"
    doc = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>清源 DiskLens · {_esc(result['root'])}</title>
<style>
:root{{--bg:#f4f6f8;--card:#fff;--ink:#17202a;--muted:#5f6b7a;--line:#dde3ea;--accent:#1f6feb;--soft:#eef4ff}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--ink);font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif;line-height:1.55}}
.wrap{{max-width:1180px;margin:0 auto;padding:28px 22px 60px}} h1{{font-size:24px;margin:0 0 4px}} h2{{font-size:17px;margin:26px 0 10px}}
.sub{{color:var(--muted);font-size:13px}} .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}} .card b{{display:block;font-size:22px;margin-top:2px}} .card span{{font-size:12px;color:var(--muted)}}
.panel{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:14px}}
table{{border-collapse:collapse;width:100%;font-size:13px}} td,th{{padding:7px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}} td.num,th.num{{text-align:right;white-space:nowrap}} td:first-child{{word-break:break-all}}
.tm-wrap{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px;overflow:hidden}}
.tm-box{{background:var(--soft);border:1px solid #c9d8f5;border-radius:6px;padding:4px;overflow:hidden;min-height:26px;min-width:34px;height:100%;display:flex;flex-direction:column;color:#16325c}}
.tm-col{{min-width:0;min-height:0;display:flex}} .tm-children,.tm-box>.tm-row{{flex:1;display:flex;gap:3px;min-height:60px}}
.tm-head{{display:flex;justify-content:space-between;gap:6px;font-size:11px;white-space:nowrap;overflow:hidden;padding:0 2px}} .tm-head span{{overflow:hidden;text-overflow:ellipsis}} .tm-head small{{opacity:.7}}
.tm-box.leaf{{display:flex;justify-content:space-between;flex-direction:row;align-items:center;gap:6px;padding:4px 6px;font-size:11px;background:#e8f0ff}} .tm-box.leaf span{{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
#tm-root>.tm-box{{min-height:300px}} .bar-row{{display:flex;align-items:center;gap:10px;margin:5px 0;font-size:12px}} .ext{{width:100px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}} .bar{{flex:1;background:#e9eef5;border-radius:4px;height:10px;overflow:hidden}} .bar i{{display:block;height:100%;background:var(--accent)}} .num{{font-variant-numeric:tabular-nums;color:var(--muted)}
}
ul.plain{{padding-left:18px;font-size:13px}} .note{{color:var(--muted);font-size:12px}}
</style></head><body><div class="wrap">
<h1>DiskLens 磁盘空间分析</h1><div class="sub">{_esc(result['root'])} · {_esc(result['started_at'])} → {_esc(result['finished_at'])} · 引擎：{_esc(result['engine'])}（重解析点已跳过）</div>
<div class="cards">
<div class="card"><span>总占用</span><b>{format_bytes(result['total_size'])}</b></div>
<div class="card"><span>文件 / 目录</span><b>{result['total_files']:,} / {result['total_dirs']:,}</b></div>
<div class="card"><span>跳过重解析点</span><b>{result['skipped_reparse']:,}</b></div>
<div class="card"><span>读取错误</span><b>{result['errors_count']:,}</b></div>
</div>
<h2>目录 Treemap（按体积嵌套）</h2><div class="tm-wrap" id="tm-root">{tree_html}</div>
<div class="panel"><h2 style="margin-top:0">Top 目录</h2><table><tr><th>路径</th><th class="num">占用</th></tr>{rows_dirs}</table></div>
<div class="panel"><h2 style="margin-top:0">Top 文件</h2><table><tr><th>路径</th><th class="num">大小</th></tr>{rows_files}</table></div>
<div class="panel"><h2 style="margin-top:0">扩展名分布</h2>{ext_rows}</div>
{("<div class='panel'>" + dup_html + "</div>") if dup_html else ""}
<p class="note">说明：本版本使用目录遍历引擎（安全跳过 junction/symlink）；MFT 直读属于后续原生加速路线。删除任何文件前请人工确认。</p>
</div></body></html>"""
    out.write_text(doc, encoding="utf-8")
    return out
