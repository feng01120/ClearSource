"""Reporter: self-contained HTML / Markdown / JSON health reports (all fields escaped)."""
from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .. import __version__
from ..core.util import format_bytes, human_severity, now_iso
from .triage import DOMAIN_LABELS


def esc(x) -> str:
    return html.escape(str(x if x is not None else ""), quote=True)


def _domain_counts(session: dict) -> dict:
    c = Counter(f.get("domain", "") for f in session.get("findings", []))
    return dict(c)


def render_markdown(session: dict) -> str:
    sc = session.get("system", {})
    counts = session.get("counts", {})
    lines = [
        f"# 清源 ClearSource 体检单",
        "",
        f"- 会话：`{session.get('id', '')}`",
        f"- 时间：{session.get('started_at', '')} → {session.get('finished_at', '')}（{session.get('duration_s', 0)}s）",
        f"- 主机：{sc.get('hostname', '')} · {sc.get('platform', '')}",
        f"- 权限：{'管理员' if sc.get('is_admin') else '标准用户（部分系统项不可见）'}",
        "",
        f"**发现汇总**：严重 {counts.get('high', 0)} · 中等 {counts.get('medium', 0)} · 提示 {counts.get('info', 0)} · 总计 {counts.get('total', 0)}",
        "",
        f"软件 {session.get('apps_count', 0)} 个；启动项 {session.get('startup_stats', {}).get('run_entries', 0)} 条；"
        f"服务 {session.get('startup_stats', {}).get('services_total', 0)} 个（自动启动 {session.get('startup_stats', {}).get('auto_services', 0)}）；"
        f"计划任务 {session.get('startup_stats', {}).get('tasks_total', 0)} 个。",
        "",
    ]
    disk = session.get("disk") or {}
    if disk and not disk.get("error"):
        lines.append(f"磁盘扫描：{format_bytes(disk.get('total_size'))} / {disk.get('total_files', 0):,} 文件（{disk.get('duration_s', '?')}s）")
        lines.append("")
    lines.append("## 发现清单")
    lines.append("")
    findings = session.get("findings", [])
    if not findings:
        lines.append("未发现需要处理的问题。")
    for f in findings:
        lines.append(f"### [{human_severity(f.get('severity'))}] {f.get('title')}")
        lines.append("")
        if f.get("detail"):
            lines.append(f.get("detail"))
            lines.append("")
        if f.get("evidence"):
            lines.append("证据：")
            for ev in f.get("evidence", []):
                lines.append(f"- `{ev}`")
            lines.append("")
        if f.get("action"):
            lines.append(f"建议：{f.get('action')}")
            lines.append("")
    lines += [
        "## 说明",
        "",
        "清源不做未经标定的总分排名；以上仅为带证据的清单。删除/强制操作前请先看证据并保留隔离仓，默认不会自动删除任何东西。",
        "",
    ]
    return "\n".join(lines)


def render_html(session: dict) -> str:
    sc = session.get("system", {})
    counts = session.get("counts", {})
    st = session.get("startup_stats", {})
    dcounts = _domain_counts(session)
    findings = session.get("findings", [])
    disk = session.get("disk") or {}
    drv = (session.get("drivers") or {}).get("counts") or {}

    def sev_class(s: str) -> str:
        return {"high": "sev-high", "medium": "sev-med", "info": "sev-info"}.get(s, "sev-info")

    domain_rows = "".join(
        f"<tr><td>{esc(DOMAIN_LABELS.get(d, d))}</td><td class='num'>{c}</td></tr>"
        for d, c in sorted(dcounts.items(), key=lambda kv: -kv[1])
    ) or "<tr><td colspan='2'>无发现</td></tr>"

    if findings:
        cards = []
        for f in findings:
            ev_html = ""
            if f.get("evidence"):
                ev_html = "<div class='evidence'><b>证据</b><ul>" + "".join(
                    f"<li><code>{esc(e)}</code></li>" for e in f.get("evidence", [])
                ) + "</ul></div>"
            action_html = f"<div class='action'><b>建议</b> {esc(f.get('action'))}</div>" if f.get("action") else ""
            cards.append(
                f"<article class='finding {sev_class(f.get('severity'))}'>"
                f"<div class='fhead'><span class='badge'>{esc(human_severity(f.get('severity')))}</span>"
                f"<span class='domain'>{esc(DOMAIN_LABELS.get(f.get('domain'), f.get('domain')))}</span>"
                f"<span class='fid'>{esc(f.get('id'))}</span></div>"
                f"<h3>{esc(f.get('title'))}</h3>"
                f"<p class='detail'>{esc(f.get('detail'))}</p>{ev_html}{action_html}</article>"
            )
        findings_html = "<div class='findings'>" + "".join(cards) + "</div>"
    else:
        findings_html = "<div class='empty'>未发现需要处理的问题。</div>"

    disk_html = ""
    if disk:
        if disk.get("error"):
            disk_html = f"<p class='muted'>磁盘扫描未完成：{esc(disk.get('error'))}</p>"
        else:
            top_dirs = "".join(
                f"<tr><td>{esc(d['path'])}</td><td class='num'>{format_bytes(d['size'])}</td></tr>"
                for d in disk.get("top_dirs", [])[:8]
            )
            disk_html = (
                f"<div class='cards mini'>"
                f"<div class='card'><span>扫描用量</span><b>{format_bytes(disk.get('total_size'))}</b></div>"
                f"<div class='card'><span>文件 / 目录</span><b>{disk.get('total_files', 0):,} / {disk.get('total_dirs', 0):,}</b></div>"
                f"<div class='card'><span>耗时</span><b>{esc(disk.get('duration_s', '?'))}s</b></div>"
                f"<div class='card'><span>错误 / 跳过重解析点</span><b>{disk.get('errors_count', 0)} / {disk.get('skipped_reparse', 0)}</b></div>"
                f"</div><table><tr><th>占用最大的目录</th><th class='num'>大小</th></tr>{top_dirs}</table>"
            )

    free_pct = sc.get("disk_free_pct")
    disk_free_text = f"{free_pct}% · {format_bytes(sc.get('disk_free'))} 可用" if free_pct is not None else "-"
    if sc.get("disk_total"):
        disk_used_text = f"{format_bytes(sc.get('disk_used'))} / {format_bytes(sc.get('disk_total'))}"
    else:
        disk_used_text = "-"

    doc = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>清源 ClearSource 体检单 · {esc(session.get('id'))}</title>
<style>
:root{{--bg:#f3f5f8;--card:#fff;--ink:#17212b;--muted:#657083;--line:#dde3eb;--blue:#1f6feb;--soft:#f0f5ff;--high:#c0392b;--med:#a86b00;--info:#2b6cb0}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--ink);font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif;line-height:1.55}}
.wrap{{max-width:1120px;margin:0 auto;padding:28px 22px 64px}}
header{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;margin-bottom:18px}}
h1{{font-size:26px;margin:0 0 4px;letter-spacing:.5px}} .sub{{color:var(--muted);font-size:13px}}
.pill{{font-size:12px;padding:4px 10px;border-radius:999px;background:var(--soft);color:var(--blue);border:1px solid #cfe0ff}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:14px 0 18px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:13px 15px}}
.card span{{color:var(--muted);font-size:12px}} .card b{{display:block;font-size:24px;margin-top:2px;font-variant-numeric:tabular-nums}}
.card.high b{{color:var(--high)}} .card.med b{{color:var(--med)}} .card.info b{{color:var(--info)}}
.panel{{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:16px}}
.panel h2{{font-size:14px;margin:0 0 10px;color:var(--muted);font-weight:600;letter-spacing:.3px}}
table{{width:100%;border-collapse:collapse;font-size:13px}} td,th{{padding:7px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;word-break:break-all}}
td.num,th.num{{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}}
.two{{display:grid;grid-template-columns:1.15fr .85fr;gap:16px}} @media(max-width:820px){{.two{{grid-template-columns:1fr}}}}
.findings{{display:grid;gap:12px}}
.finding{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:12px;padding:14px 16px}}
.finding.sev-high{{border-left-color:var(--high)}} .finding.sev-med{{border-left-color:var(--med)}} .finding.sev-info{{border-left-color:var(--info)}}
.fhead{{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted);flex-wrap:wrap}}
.badge{{font-weight:600;padding:1px 8px;border-radius:999px;font-size:11px;background:#eef2f7;color:#3a475a}}
.sev-high .badge{{background:#fdecea;color:var(--high)}} .sev-med .badge{{background:#fff4dc;color:var(--med)}} .sev-info .badge{{background:#e8f1fb;color:var(--info)}}
.fid{{margin-left:auto;font-family:ui-monospace,Consolas,monospace;opacity:.7}}
.finding h3{{font-size:15px;margin:6px 0 4px}} .detail{{margin:0 0 6px;font-size:13px;color:#374151}}
.evidence{{font-size:12px;margin-top:6px}} .evidence ul{{margin:4px 0 0;padding-left:18px}} code{{background:#f2f4f8;padding:1px 5px;border-radius:4px;font-size:12px;word-break:break-all}}
.action{{font-size:12.5px;color:#1f4e8c;background:var(--soft);padding:6px 9px;border-radius:7px;margin-top:8px}}
.empty{{background:var(--card);border:1px dashed var(--line);border-radius:12px;padding:26px;text-align:center;color:var(--muted)}}
.muted{{color:var(--muted);font-size:12px}} footer{{color:var(--muted);font-size:12px;margin-top:20px}}
.cards.mini{{margin:8px 0}} .cards.mini .card b{{font-size:17px}}
</style></head>
<body><div class="wrap">
<header><div><h1>清源 ClearSource 体检单</h1>
<div class="sub">会话 {esc(session.get('id'))} · {esc(session.get('started_at'))} → {esc(session.get('finished_at'))} · 耗时 {esc(session.get('duration_s'))}s</div></div>
<div class="pill">{'管理员权限' if sc.get('is_admin') else '标准用户只读模式'} · {esc(sc.get('platform', ''))}</div></header>

<div class="cards">
  <div class="card high"><span>严重发现</span><b>{counts.get('high', 0)}</b></div>
  <div class="card med"><span>中等发现</span><b>{counts.get('medium', 0)}</b></div>
  <div class="card info"><span>提示</span><b>{counts.get('info', 0)}</b></div>
  <div class="card"><span>软件条目</span><b>{session.get('apps_count', 0)}</b></div>
  <div class="card"><span>启动项 / 自动服务</span><b>{st.get('run_entries', 0)} / {st.get('auto_services', 0)}</b></div>
  <div class="card"><span>孤儿 / 残留发现</span><b>{session.get('counts', {}).get('orphans', 0)}</b></div>
</div>

<div class="two">
  <div class="panel"><h2>系统概览</h2>
    <table>
      <tr><td>主机 / 系统</td><td>{esc(sc.get('hostname'))} · {esc(sc.get('platform'))}</td></tr>
      <tr><td>系统盘</td><td>{esc(disk_used_text)} · {esc(disk_free_text)}</td></tr>
      <tr><td>启动时间 / 运行时长</td><td>{esc(sc.get('boot_time') or '-')} · {esc(sc.get('uptime_hours', '-'))} 小时</td></tr>
      <tr><td>启动项明细</td><td>Run 启动项 {st.get('run_entries', 0)} 条 · 启动文件夹 {st.get('startup_folders', 0)} 个 · 签名校验 {session.get('signature_checked', 0)} 条 · 未验证 {st.get('unsigned_entries', 0)} 条</td></tr>
      <tr><td>服务 / 计划任务</td><td>服务 {st.get('services_total', 0)} 个（自动 {st.get('auto_services', 0)}）· 计划任务 {st.get('tasks_total', 0)} 个</td></tr>
      <tr><td>驱动包</td><td>{('共 ' + str(drv.get('total', 0)) + ' 个 · 在用 ' + str(drv.get('in_use', 0)) + ' · 旧版候选 ' + str(drv.get('old_candidates', 0))) if drv else '-'}</td></tr>
    </table>
  </div>
  <div class="panel"><h2>领域分布</h2><table><tr><th>领域</th><th class="num">发现数</th></tr>{domain_rows}</table></div>
</div>

<div class="panel"><h2>发现清单（按严重度排序；不做总分排名）</h2>{findings_html}</div>

<div class="panel"><h2>磁盘扫描摘要</h2>{disk_html or "<p class='muted'>本次未开启磁盘扫描（使用 --no-disk 跳过，或运行 <code>cs disk</code>）。</p>"}</div>

<footer>清源 ClearSource {__version__} · 本报告只读生成 · 每条发现都附证据；删除操作始终需要显式确认并进入隔离仓。标准用户模式下部分系统信息不可见属正常现象。</footer>
</div></body></html>"""
    return doc


def write_doctor_reports(session: dict, out_dir: str | Path) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    sid = session.get("id", "doctor")
    paths = {
        "json": out / f"{sid}.json",
        "html": out / f"{sid}.html",
        "md": out / f"{sid}.md",
    }
    paths["json"].write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
    paths["html"].write_text(render_html(session), encoding="utf-8")
    paths["md"].write_text(render_markdown(session), encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}
