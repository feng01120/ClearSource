"""Command-line interface for 清源 ClearSource."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import APP_NAME, __version__
from .core import audit
from .core.util import data_dir, format_bytes, human_severity, is_admin, now_iso, print_table, stamp
from .engines import afterburn, disklens, driverscope, inventory, orphan, report, rules, trace, triage, uninstall
from .engines.vault import Vault


def _die(msg: str, code: int = 2):
    print(f"[错误] {msg}", file=sys.stderr)
    raise SystemExit(code)


def _pick_one(apps, query: str):
    q = query.strip().lower()
    exact = [a for a in apps if a.id.lower() == q]
    if len(exact) == 1:
        return exact[0]
    matches = inventory.match_apps(apps, query)
    if not matches:
        _die(f"未找到匹配的软件：{query}。可先运行 cs apps 查看 id。")
    if len(matches) > 1:
        lines = "\n".join(f"  {a.id}  {a.name}  {a.version}" for a in matches[:20])
        _die(f"匹配到多个软件，请用更精确的 id：\n{lines}")
    return matches[0]


# ------------------------------------------------------------------ commands
def cmd_version(_args):
    print(f"{APP_NAME} {__version__}")


def cmd_apps(args):
    apps = inventory.scan_apps(include_appx=not args.no_appx)
    limit = args.limit if args.limit and args.limit > 0 else len(apps)
    shown = apps[:limit]
    if args.json:
        print(json.dumps([a.to_public_dict() for a in shown], ensure_ascii=False, indent=2))
        return
    rows = [[a.id, (a.name[:42] + "…") if len(a.name) > 43 else a.name, a.version,
             (a.publisher[:20] + "…") if len(a.publisher) > 21 else a.publisher,
             a.kind, a.scope] for a in shown]
    print_table(rows, ["ID", "名称", "版本", "发布者", "来源", "范围"])
    print(f"\n共 {len(apps)} 个软件条目（显示 {len(shown)} 个；--limit 0 全部，--json 机读）")


def cmd_inspect(args):
    apps = inventory.scan_apps()
    a = _pick_one(apps, args.query)
    all_rules, _errs = rules.load_all_rules()
    plan = uninstall.build_plan(a, all_rules)
    out = {"app": a.to_public_dict(), "raw": a.raw, "plan": plan}
    print(json.dumps(out, ensure_ascii=False, indent=2))


def cmd_orphans(args):
    apps = inventory.scan_apps()
    result = orphan.collect_all(apps)
    if args.json:
        print(json.dumps({
            "generated_at": result["generated_at"], "counts": result["counts"],
            "findings": [f.to_dict() for f in result["findings"]],
        }, ensure_ascii=False, indent=2))
        return
    c = result["counts"]
    print("孤儿 / 残留只读扫描（不修改任何内容）")
    print(f"启动项 {c['startup_entries']} 条（缺失目标 {c['missing_run_entries']}） · "
          f"服务 {c['services']} 个（缺失目标 {c['missing_services']}） · "
          f"计划任务 {c['tasks']} 个（缺失目标 {c['missing_tasks']}） · "
          f"Shell 扩展孤儿 {c['shell_extension_orphans']} · 损坏卸载项 {c['broken_uninstall']}")
    print()
    fs = result["findings"]
    if not fs:
        print("未发现孤儿/残留。")
        return
    for i, f in enumerate(sorted(fs, key=lambda x: {"high": 0, "medium": 1, "info": 2}.get(x.severity, 9)), 1):
        print(f"[{human_severity(f.severity)}] {f.title}")
        if f.detail:
            print(f"    {f.detail[:240]}")
        for ev in f.evidence[:2]:
            print(f"    证据: {ev}")
    print(f"\n共 {len(fs)} 条发现（只读）")


def cmd_doctor(args):
    def progress(msg: str):
        print(f"[..] {msg}", file=sys.stderr)

    print(f"{APP_NAME} 深度体检（{'管理员' if is_admin() else '标准用户只读'}模式）")
    session = triage.run_triage(
        include_disk=not args.no_disk,
        disk_root=args.disk_root,
        include_drivers=not args.no_drivers,
        include_signatures=not args.no_signatures,
        include_appx=not args.no_appx,
        progress=progress,
    )
    out_dir = Path(args.out) if args.out else (data_dir() / "reports" / f"doctor-{stamp()}")
    paths = report.write_doctor_reports(session, out_dir)
    try:
        from .core.store import Store
        Store().save_session(session, "doctor", paths["html"])
    except Exception as exc:
        print(f"[警告] 写入会话数据库失败: {exc}", file=sys.stderr)
    audit.record("doctor.run", session["id"], "ok", {"findings": session["counts"]["total"]})
    c = session["counts"]
    if args.json:
        print(json.dumps({"session_id": session["id"], "counts": c, "reports": paths}, ensure_ascii=False, indent=2))
        return
    print("\n体检完成")
    print(f"  严重 {c['high']} · 中等 {c['medium']} · 提示 {c['info']} · 软件 {session['apps_count']} 个 · 耗时 {session['duration_s']}s")
    print(f"  HTML: {paths['html']}")
    print(f"  MD  : {paths['md']}")
    print(f"  JSON: {paths['json']}")
    if c["high"]:
        print("\n优先关注：")
        for f in session["findings"][:5]:
            if f["severity"] == "high":
                print(f"  [严重] {f['title']}")


def cmd_disk(args):
    target = os.path.abspath(args.path or (os.environ.get("SystemDrive", "C:") + "\\"))
    print(f"DiskLens 扫描：{target}（跳过 junction/symlink，目录遍历引擎）", file=sys.stderr)
    last = {"t": 0.0}

    def progress(n: int, _path: str):
        now = time.time()
        if now - last["t"] >= 2.0:
            last["t"] = now
            print(f"[..] 已扫描 {n:,} 个条目 ...", file=sys.stderr)

    res = disklens.scan(target, top_n=args.top, dupes=args.dupes, keep_tree=not args.json,
                        on_progress=progress)
    if args.json:
        print(json.dumps(disklens.summary_of(res), ensure_ascii=False, indent=2))
        return
    out = Path(args.out) if args.out else (data_dir() / "reports" / f"disk-{stamp()}.html")
    if out.suffix.lower() not in (".html", ".htm"):
        out = out / f"disk-{stamp()}.html"
    disklens.write_disk_html(res, out)
    print(f"总占用：{format_bytes(res['total_size'])} · 文件 {res['total_files']:,} · 目录 {res['total_dirs']:,} · "
          f"跳过重解析点 {res['skipped_reparse']} · 耗时约至 {res['finished_at'][11:19]}")
    print("Top 目录：")
    for d in res["top_dirs"][:10]:
        print(f"  {format_bytes(d['size']):>10}  {d['path']}")
    if args.dupes:
        print(f"重复文件候选组：{len(res.get('duplicates', []))}")
    print(f"HTML: {out}")


def cmd_drivers(args):
    if args.remove:
        if args.apply and not args.yes:
            _die("删除驱动需要 --yes 确认")
        _ensure_restore_point(f"删除驱动 {args.remove}", getattr(args, "no_restore_point", False))
        res = driverscope.scan(include_sizes=True)
        if res.get("error"):
            _die(res["error"])
        out = driverscope.remove_driver(args.remove, res["packages"], apply=args.apply)
        audit.record("drivers.remove", args.remove, "ok" if out.get("ok") else "failed",
                     {"apply": args.apply})
        print(json.dumps(out, ensure_ascii=False, indent=2))
        if not out.get("ok"):
            raise SystemExit(1)
        return
    res = driverscope.scan(include_sizes=not args.no_size)
    if res.get("error"):
        _die(res["error"])
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return
    c = res["counts"]
    print(f"DriverStore 扫描：共 {c['total']} 个驱动包 · 在用 {c['in_use']} · 旧版候选 {c['old_candidates']} · 未使用候选 {c['unused_candidates']}")
    pkgs = res["packages"]
    if not args.all:
        pkgs = [p for p in pkgs if p["old_candidate"]]
        if not pkgs:
            print("未发现旧版候选；使用 --all 查看全部驱动包。")
            return
    for p in pkgs[: args.limit if args.limit > 0 else len(pkgs)]:
        tag = "OLD" if p["old_candidate"] else ("IN-USE" if p["in_use"] else "unused")
        size = format_bytes(p.get("size")) if p.get("size") else "-"
        print(f"  [{tag:>6}] {p['published_name']:<12} {p.get('class_name', ''):<14} {p.get('provider', '')[:20]:<20} "
              f"{p.get('version_tuple')} {size}")
    print("\n说明：未使用 ≠ 可安全删除；删除前请人工确认，且删除旧驱动需要管理员权限。")
    print("删除示例（先干跑）：cs drivers --remove oemXX.inf")


def cmd_rules(args):
    if args.rules_cmd == "validate":
        all_errs = []
        if args.path:
            p = Path(args.path)
            if not p.exists():
                _die(f"规则文件不存在: {p}")
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("schema") == 1 and "rules" in data:
                valid, errs = rules.validate_pack(data)
            else:
                errs = rules.validate_rule(data)
                valid = [] if errs else [data]
            print(f"{p}: 通过 {len(valid)} 条，错误 {len(errs)} 条")
            all_errs.extend(errs)
        builtin = rules.load_builtin()
        print(f"内置规则包: 通过 {len(builtin)} 条")
        for e in all_errs:
            print("  [错误] " + e)
        if all_errs:
            raise SystemExit(1)
        return
    all_rules, errs = rules.load_all_rules()
    rows = [[r.get("id"), r.get("name"), len((r.get("locations") or {}).get("paths") or []),
             len((r.get("locations") or {}).get("registry") or [])] for r in all_rules]
    print_table(rows, ["id", "名称", "paths", "registry"])
    if errs:
        print(f"\n有 {len(errs)} 条用户规则未通过校验：")
        for e in errs[:10]:
            print("  [错误] " + e)


def cmd_trace(args):
    if args.trace_cmd == "start":
        roots = [x.strip() for x in (args.roots or "").split(";") if x.strip()]
        if args.root:
            roots.extend(args.root)
        if not roots:
            roots = [os.getcwd()]
        res = trace.start(args.name, roots)
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        res = trace.stop(args.name, save_rule=args.save_rule)
        print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_vault(args):
    v = Vault()
    if args.vault_cmd == "list":
        txs = v.list_transactions()
        if not txs:
            print("隔离仓为空。")
            return
        print_table([[t["txn_id"], t["status"], t["items"], t["action"], t["target"], t["created_at"]]
                     for t in txs], ["事务", "状态", "项数", "动作", "目标", "时间"])
    elif args.vault_cmd == "restore":
        res = v.restore(args.txn)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        if res["errors"]:
            raise SystemExit(1)
    elif args.vault_cmd == "purge":
        res = v.purge(older_than_days=args.older_than, yes=args.yes)
        print(json.dumps(res, ensure_ascii=False, indent=2))


def _ensure_restore_point(what: str, skip: bool) -> None:
    """Best-effort system restore point before a destructive apply. Never blocks."""
    if skip:
        return
    from .winapi import restore
    if not is_admin():
        print("[提示] 当前非管理员，无法创建系统还原点；建议在管理员终端中执行破坏性操作。", file=sys.stderr)
        return
    enabled = restore.system_restore_enabled()
    if enabled is False:
        print("[提示] 系统还原已被策略禁用，跳过创建还原点。", file=sys.stderr)
        return
    print(f"[..] 创建系统还原点（{what}）...", file=sys.stderr)
    res = restore.create(f"ClearSource {what}")
    if res.get("ok"):
        print("[ok] 还原点已创建。", file=sys.stderr)
    else:
        print(f"[提示] 还原点创建失败（{res.get('error')}），继续执行；请确认已有备份。", file=sys.stderr)
    audit.record("restore_point", what, "ok" if res.get("ok") else "failed",
                 {"error": res.get("error", "")})


def cmd_restore_point(args):
    from .winapi import restore
    if args.rp_cmd == "list":
        pts = restore.latest()
        if not pts:
            print("未读取到还原点（可能未启用系统还原，或非管理员）。")
            return
        for p in pts:
            print(f"  #{p.get('SequenceNumber')}  {p.get('CreationTime')}  {p.get('Description')}")
        return
    if not is_admin():
        _die("创建还原点需要管理员终端")
    res = restore.create(args.description or "ClearSource manual")
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if not res.get("ok"):
        raise SystemExit(1)


def cmd_uninstall(args):
    apps = inventory.scan_apps()
    app = _pick_one(apps, args.query)
    all_rules, _errs = rules.load_all_rules()
    plan = uninstall.build_plan(app, all_rules)
    if args.json:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return
    print(f"目标：{app.name} {app.version}  ({app.id})")
    print(f"来源：{app.kind} / {app.scope} · 发布者: {app.publisher or '-'} · 安装位置: {app.install_location or '-'}")
    print(f"保护状态：{'⛔ ' + plan['protected_reason'] if plan['protected'] else '未命中保护策略'}")
    print(f"命中的规则包：{plan['rule_id'] or '无'}")
    print("步骤：")
    for s in plan["steps"]:
        print(f"  {s['level']} {s['action']} → {s['detail']}")
    if plan["rule_paths"] or plan["rule_registry"]:
        print("规则包给出的清理参考：")
        for p in plan["rule_paths"]:
            print(f"  [path {'存在' if p['exists'] else '不存在'}{'·受保护' if p['protected'] else ''}] {p['path']}")
        for k in plan["rule_registry"]:
            print(f"  [reg {'受保护' if k['protected'] else ''}] {k['key']}")
    if not args.apply:
        print("\n（干跑：未执行任何修改。确认后加 --apply --yes；L1 需要规则包命中且加 --level L1）")
        return
    if not args.yes:
        _die("--apply 必须同时提供 --yes 确认")
    if plan.get("blocked_reason"):
        _die(f"卸载计划被安全策略拦截：{plan['blocked_reason']}")
    _ensure_restore_point(f"卸载 {app.name}", getattr(args, "no_restore_point", False))
    res = uninstall.apply_uninstall(app, plan, Vault(), level=args.level, yes=True, timeout=args.timeout)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if not res.get("ok"):
        raise SystemExit(1)


def cmd_clean(args):
    from .engines import cleanup
    p = cleanup.plan(include_run=args.only in ("all", "run"), include_uninstall=args.only in ("all", "uninstall"),
                     include_services=args.only in ("all", "services"))
    items = p["items"]
    if not items:
        print("未发现可清理的死启动项/损坏卸载项。")
        if p["skipped"]:
            print(f"（{len(p['skipped'])} 项因受保护策略跳过）")
        return
    print_table([[("启动项" if i["kind"] == "run_value" else "卸载项"), i["label"],
                  (i["target"][:70] + "…") if len(i["target"]) > 70 else i["target"], i["key"]]
                 for i in items], ["类型", "名称", "失效目标", "注册表位置"])
    print(f"\n共 {len(items)} 项；每项会先 reg export 到隔离仓再删除，可用 cs vault restore 回滚。")
    if not args.apply:
        print("（干跑：未修改。确认后加 --apply --yes）")
        return
    if not args.yes:
        _die("--apply 必须同时提供 --yes 确认")
    _ensure_restore_point("清理死启动项/损坏卸载项", args.no_restore_point)
    res = cleanup.apply(items, Vault(), note=f"clean {args.only}")
    audit.record("clean", args.only, "ok" if not res["errors"] else "partial",
                 {"txn": res["txn_id"], "removed": len(res["removed"]), "errors": len(res["errors"])})
    print(f"已清理 {len(res['removed'])} 项，事务 {res['txn_id']}（cs vault restore {res['txn_id']} 可回滚）")
    for e in res["errors"]:
        print(f"  [失败] {e}")
    if res["errors"] and not res["removed"]:
        raise SystemExit(1)


def cmd_services(args):
    """Dead services: image path missing. Default dry-run; removal is vault-first."""
    from .engines import cleanup
    p = cleanup.plan(include_run=False, include_uninstall=False, include_services=True)
    items = p["items"]
    if args.json:
        print(json.dumps(p, ensure_ascii=False, indent=2))
        return
    if not items:
        print("未发现映像文件已不存在的死服务。")
        return
    print_table([[i["label"], (i["target"][:80] + "…") if len(i["target"]) > 80 else i["target"], i["key"]]
                 for i in items], ["服务", "失效映像", "注册表位置"])
    print(f"\n共 {len(items)} 个死服务（Start≠0 且非关键服务）；删除前会导出注册表到隔离仓，可回滚。")
    if not args.remove:
        print("（只读。删除：cs services --remove <名称> --apply --yes，需管理员）")
        return
    targets = [i for i in items if i["label"].lower() == args.remove.lower()]
    if not targets:
        _die(f"未找到死服务：{args.remove}")
    if not args.apply:
        print(f"（干跑：将删除服务 {targets[0]['label']}；加 --apply --yes 执行）")
        return
    if not args.yes:
        _die("--apply 必须同时提供 --yes 确认")
    _ensure_restore_point(f"删除死服务 {targets[0]['label']}", args.no_restore_point)
    res = cleanup.apply(targets, Vault(), note="services")
    audit.record("services.remove", targets[0]["label"], "ok" if not res["errors"] else "failed",
                 {"txn": res["txn_id"]})
    print(f"已删除 {len(res['removed'])} 个服务，事务 {res['txn_id']}（cs vault restore 可回滚）")
    for e in res["errors"]:
        print(f"  [失败] {e}")
    if res["errors"]:
        raise SystemExit(1)


def cmd_afterburn(args):
    ab = afterburn.Afterburn()
    if args.ab_cmd == "status":
        print(json.dumps(ab.status(), ensure_ascii=False, indent=2))
    else:
        n = ab.clear()
        print(f"已清空 {n} 条待重启作业记录。")


def cmd_gui(_args):
    try:
        from .gui import main as gui_main
        gui_main()
    except Exception as exc:  # Tcl/Tk 资缺失时自动回退到本地网页控制台
        print(f"[提示] 桌面 GUI 不可用（{exc}），自动切换到本地网页控制台。", file=sys.stderr)
        from .webui import serve
        serve(port=0, open_browser=True)


def cmd_web(args):
    from .webui import serve
    serve(port=args.port, open_browser=not args.no_browser)


def cmd_selfcheck(args):
    """Offline self-test: policy, path guard, vault round-trip, audit chain, rules, shell."""
    import tempfile
    import traceback

    from .core import policy
    from .core.pathguard import PathSecurityError, assert_safe_path

    checks: list[tuple[str, bool, str]] = []

    def check(name: str, fn):
        try:
            ok, msg = fn()
            checks.append((name, bool(ok), msg or ""))
        except Exception as exc:
            checks.append((name, False, f"{type(exc).__name__}: {exc}"[:160]))

    def policy_blocks_windows():
        hit, why = policy.is_protected_path(r"C:\Windows\System32\kernel32.dll")
        hit2, _ = policy.is_protected_path(r"C:\pagefile.sys")
        return hit and hit2, why if not (hit and hit2) else ""

    def guard_rejects_system():
        try:
            assert_safe_path(r"C:\Windows\System32\evil.dll", enforce_policy=True)
            return False, "未拒绝系统路径"
        except PathSecurityError:
            return True, ""

    def guard_allows_temp():
        with tempfile.TemporaryDirectory() as td:
            assert_safe_path(os.path.join(td, "a.txt"), enforce_policy=True)
        return True, ""

    def vault_roundtrip():
        with tempfile.TemporaryDirectory() as td:
            v = Vault(os.path.join(td, "vault"))
            src_dir = os.path.join(td, "src")
            os.makedirs(src_dir)
            src = os.path.join(src_dir, "demo.txt")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write("clearsource selfcheck")
            txn = v.create_transaction("selfcheck", "demo")
            v.quarantine_path(txn, src)
            moved = not os.path.exists(src)
            res = v.restore(txn)
            ok = moved and os.path.isfile(src) and not res.get("errors") and \
                open(src, encoding="utf-8").read() == "clearsource selfcheck"
            return ok, "" if ok else f"restore={res}"

    def audit_ok():
        ok, n, msg = audit.verify_chain()
        return ok, f"{n} 条记录" + (f" ({msg})" if msg else "")

    def rules_ok():
        _rules, errs = rules.load_all_rules()
        return not errs, "; ".join(errs[:2])

    def shell_ok():
        from .winapi import powershell as ps
        out = ps.run_ps("$PSVersionTable.PSVersion.Major", timeout=30)
        return out.strip() != "", f"PowerShell {out.strip()}"

    def longpath_ok():
        from .core.util import long_path
        p = "C:\\" + "x" * 300
        return long_path(p).startswith("\\\\?\\"), ""

    check("Policy 保护路径拦截", policy_blocks_windows)
    check("PathGuard 拒绝系统路径", guard_rejects_system)
    check("PathGuard 放行临时目录", guard_allows_temp)
    check("Vault 隔离→恢复回环", vault_roundtrip)
    check("审计链校验", audit_ok)
    check("内置规则包校验", rules_ok)
    check("PowerShell 调用兼容", shell_ok)
    check("长路径封装", longpath_ok)

    print_table([[n, "通过" if ok else "失败", m] for n, ok, m in checks], ["检查项", "结果", "说明"])
    failed = [n for n, ok, _ in checks if not ok]
    if failed:
        print(f"\n自检未通过：{', '.join(failed)}（--debug 查看细节）", file=sys.stderr)
        raise SystemExit(1)
    print(f"\n自检全部通过（{len(checks)} 项）。")
    if args.verbose:
        from .core import capabilities
        cap = capabilities.summary()
        print("\n环境能力矩阵：")
        rows = [
            ["Windows", cap["windows_version"]],
            ["Python", cap["python"]],
            ["管理员权限", "是" if cap["admin"] else "否（HKLM 写操作需提权）"],
            ["PowerShell", "可用" if cap["powershell"] else "不可用（Appx/还原点功能降级）"],
            ["Appx 枚举", "可用" if cap["appx"] else "不可用"],
            ["系统还原", {True: "已启用", False: "已禁用", None: "未知"}[cap["system_restore"]]],
            ["任务目录直读", "可读" if cap["tasks_dir_readable"] else "不可读（回退 PowerShell）"],
            ["长路径支持", "已启用" if cap["long_paths"] else "未启用（自动使用 \\?\\ 前缀）"],
            ["控制台代码页", cap["console_codepage"] or "未知"],
            ["psutil", "已安装" if cap["psutil"] else "未安装（可选）"],
        ]
        print_table(rows, ["能力", "状态"])


def cmd_feedback(_args):
    """Bundle diagnostics into a zip the user can choose to share. Nothing is uploaded."""
    import zipfile
    from .core import capabilities
    root = data_dir()
    out = root / "reports" / f"feedback-{stamp()}.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    summary = {"app": APP_NAME, "version": __version__, "generated_at": now_iso(),
               "capabilities": capabilities.summary()}
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("summary.json", json.dumps(summary, ensure_ascii=False, indent=2))
        for name in ("last_error.txt",):
            p = root / "logs" / name
            if p.is_file():
                z.write(p, name)
        audit_path = root / "logs" / "audit.jsonl"
        if audit_path.is_file():
            lines = audit_path.read_text(encoding="utf-8", errors="replace").splitlines()[-100:]
            z.writestr("audit-tail.jsonl", "\n".join(lines))
        latest = sorted((root / "reports").glob("doctor-*/*.json"))
        if latest:
            try:
                doc = json.loads(latest[-1].read_text(encoding="utf-8"))
                slim = {k: doc.get(k) for k in ("id", "started_at", "finished_at", "counts")}
                slim["findings"] = [{"domain": f.get("domain"), "severity": f.get("severity"),
                                     "title": f.get("title")} for f in doc.get("findings", [])][:50]
                z.writestr("doctor-latest.json", json.dumps(slim, ensure_ascii=False, indent=2))
            except Exception:
                pass
    print(f"诊断包已生成：{out}")
    print("包含：版本/环境能力、最近错误、最近 100 条审计记录、最近一次体检摘要。不会自动上传。")


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cs", description=f"{APP_NAME} {__version__} — Windows 深度体检 / 卸载 / 隔离回滚工作台",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="安全默认：所有破坏性命令默认干跑；删除先进入隔离仓；受保护路径与系统关键组件永不触碰。",
    )
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    p.add_argument("--debug", action="store_true", help="出错时打印完整堆栈")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("version", help="显示版本")
    sp.set_defaults(func=cmd_version)

    sp = sub.add_parser("selfcheck", help="离线自检：策略/路径安全/隔离回滚/审计链/规则/Shell")
    sp.add_argument("--verbose", action="store_true", help="附带环境能力矩阵")
    sp.set_defaults(func=cmd_selfcheck)

    sp = sub.add_parser("feedback", help="生成诊断包（本地 zip，不自动上传）")
    sp.set_defaults(func=cmd_feedback)

    sp = sub.add_parser("apps", help="盘点已安装软件")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--limit", type=int, default=60, help="显示条数，0=全部")
    sp.add_argument("--no-appx", action="store_true", help="跳过 Appx（商店）应用，更快")
    sp.set_defaults(func=cmd_apps)

    sp = sub.add_parser("inspect", help="查看单个软件的解剖卡与卸载计划（干跑）")
    sp.add_argument("query")
    sp.set_defaults(func=cmd_inspect)

    sp = sub.add_parser("orphans", aliases=["residues"], help="只读扫描孤儿/残留（启动项、服务、任务、壳扩展、卸载项）")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_orphans)

    sp = sub.add_parser("clean", help="清理死启动项/损坏卸载项（先导出到隔离仓；默认干跑）")
    sp.add_argument("--only", choices=["all", "run", "uninstall", "services"], default="all")
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--no-restore-point", action="store_true")
    sp.set_defaults(func=cmd_clean)

    sp = sub.add_parser("doctor", help="深度体检并生成 HTML/Markdown/JSON 体检单")
    sp.add_argument("--no-disk", action="store_true", help="跳过磁盘扫描（更快）")
    sp.add_argument("--disk-root", default=None)
    sp.add_argument("--no-drivers", action="store_true")
    sp.add_argument("--no-signatures", action="store_true")
    sp.add_argument("--no-appx", action="store_true", help="跳过 Appx 应用枚举")
    sp.add_argument("--out", default=None, help="输出目录")
    sp.add_argument("--json", action="store_true", help="stdout 输出摘要 JSON")
    sp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser("disk", help="DiskLens 磁盘空间分析 + treemap HTML")
    sp.add_argument("path", nargs="?", default=None)
    sp.add_argument("--out", default=None, help="HTML 文件或目录")
    sp.add_argument("--top", type=int, default=30)
    sp.add_argument("--dupes", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_disk)

    sp = sub.add_parser("drivers", help="DriverScope 驱动仓库体检")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--all", action="store_true")
    sp.add_argument("--no-size", action="store_true")
    sp.add_argument("--limit", type=int, default=0, help="显示条数，0=全部")
    sp.add_argument("--remove", metavar="OEM_INF", default=None)
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--no-restore-point", action="store_true", help="跳过自动创建系统还原点")
    sp.set_defaults(func=cmd_drivers)

    sp = sub.add_parser("rules", help="Recipe 规则包")
    rsub = sp.add_subparsers(dest="rules_cmd", required=True)
    v = rsub.add_parser("validate", help="校验规则（默认校验内置包）")
    v.add_argument("path", nargs="?", default=None)
    v.set_defaults(func=cmd_rules)
    l = rsub.add_parser("list", help="列出可用规则")
    l.set_defaults(func=cmd_rules)

    sp = sub.add_parser("trace", help="安装/变更追踪（目录前后快照差分）")
    tsub = sp.add_subparsers(dest="trace_cmd", required=True)
    ts = tsub.add_parser("start", help="开始追踪")
    ts.add_argument("--name", required=True)
    ts.add_argument("--roots", default="", help="分号分隔的目录")
    ts.add_argument("--root", action="append", default=[], help="目录（可多次指定）")
    ts.set_defaults(func=cmd_trace)
    tt = tsub.add_parser("stop", help="停止并对比")
    tt.add_argument("--name", required=True)
    tt.add_argument("--save-rule", action="store_true")
    tt.set_defaults(func=cmd_trace)

    sp = sub.add_parser("vault", help="归墟隔离仓与回滚")
    vsub = sp.add_subparsers(dest="vault_cmd", required=True)
    vsub.add_parser("list", help="列出事务").set_defaults(func=cmd_vault)
    vr = vsub.add_parser("restore", help="恢复事务")
    vr.add_argument("txn")
    vr.set_defaults(func=cmd_vault)
    vp = vsub.add_parser("purge", help="清理旧隔离数据")
    vp.add_argument("--older-than", type=int, default=30)
    vp.add_argument("--yes", action="store_true")
    vp.set_defaults(func=cmd_vault)

    sp = sub.add_parser("uninstall", help="Surgeon 卸载（默认干跑）")
    sp.add_argument("query", help="app id 前缀 / 精确名称")
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--level", choices=["L0", "L1"], default="L0")
    sp.add_argument("--timeout", type=int, default=300)
    sp.add_argument("--no-restore-point", action="store_true", help="跳过自动创建系统还原点")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_uninstall)

    sp = sub.add_parser("services", help="死服务（映像已不存在）：列出 / 删除（先导出，默认干跑）")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--remove", metavar="SERVICE", default=None)
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--no-restore-point", action="store_true")
    sp.set_defaults(func=cmd_services)

    sp = sub.add_parser("restore-point", help="系统还原点：create（需管理员）/ list")
    rpsub = sp.add_subparsers(dest="rp_cmd", required=True)
    rpc = rpsub.add_parser("create", help="创建还原点（MODIFY_SETTINGS）")
    rpc.add_argument("--description", default=None)
    rpc.set_defaults(func=cmd_restore_point)
    rpl = rpsub.add_parser("list", help="列出最近还原点")
    rpl.set_defaults(func=cmd_restore_point)

    sp = sub.add_parser("afterburn", help="Afterburn 重启清理队列")
    asub = sp.add_subparsers(dest="ab_cmd", required=True)
    asub.add_parser("status").set_defaults(func=cmd_afterburn)
    asub.add_parser("clear").set_defaults(func=cmd_afterburn)

    sp = sub.add_parser("gui", help="启动桌面 GUI (Tkinter，不可用时回退本地网页控制台)")
    sp.set_defaults(func=cmd_gui)
    sp = sub.add_parser("web", help="启动本地网页控制台（127.0.0.1，仅本机）")
    sp.add_argument("--port", type=int, default=0, help="端口，默认随机空闲端口")
    sp.add_argument("--no-browser", action="store_true")
    sp.set_defaults(func=cmd_web)
    return p


def main(argv: list[str] | None = None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        raise SystemExit(130)
    except SystemExit:
        raise
    except Exception as exc:
        audit.record("cli.error", " ".join(sys.argv[1:3]), "error", {"error": str(exc)[:500]})
        try:
            import traceback
            (data_dir() / "logs").mkdir(parents=True, exist_ok=True)
            (data_dir() / "logs" / "last_error.txt").write_text(
                f"{now_iso()}  {' '.join(sys.argv[1:])}\n{traceback.format_exc()}", encoding="utf-8")
        except Exception:
            pass
        if getattr(args, "debug", False):
            import traceback
            traceback.print_exc()
        hint = ""
        low = str(exc).lower()
        if "permission" in low or "access is denied" in low or "拒绝访问" in str(exc):
            hint = "（需要管理员权限：请在管理员终端重试，或以管理员身份运行）"
        elif "powershell" in low or "psversiontable" in low:
            hint = "（PowerShell 不可用：请检查是否被组策略禁用）"
        print(f"[错误] {exc}{hint}", file=sys.stderr)
        if not getattr(args, "debug", False):
            print("加 --debug 查看堆栈；运行 cs feedback 可生成诊断包。", file=sys.stderr)
        raise SystemExit(1)
