"""清源 ClearSource · 本地网页控制台（零第三方依赖，仅监听 127.0.0.1）"""
from __future__ import annotations

import json
import os
import threading
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import APP_NAME, __version__
from .core.util import data_dir, long_path, stamp
from .engines import disklens, inventory, orphan, report, triage, uninstall
from .engines import rules as rules_engine

_LOCK = threading.Lock()


def _json_bytes(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")


def _api_doctor(disk: bool) -> dict:
    with _LOCK:
        session = triage.run_triage(include_disk=disk, progress=None)
    try:
        paths = report.write_doctor_reports(session, data_dir() / "reports" / f"doctor-{stamp()}")
        session["report_html"] = str(paths["html"])
    except Exception as exc:
        session["report_error"] = str(exc)
    return session


def _api_apps(limit: int = 300) -> dict:
    apps = inventory.scan_apps()
    shown = apps[: limit if limit > 0 else len(apps)]
    return {"total": len(apps), "apps": [a.to_public_dict() for a in shown]}


def _api_orphans() -> dict:
    apps = inventory.scan_apps()
    res = orphan.collect_all(apps)
    res.pop("shell_extensions", None)
    return res


def _api_disk(path: str, dupes: bool = False) -> dict:
    path = (path or "C:\\").strip().strip('"')
    if path.startswith("\\\\?\\"):
        path = path[4:]
    # Read-only endpoint, but never let it touch network shares or device namespaces.
    if path.startswith("\\\\") or path.startswith("//") or path.startswith("\\\\.\\"):
        return {"error": "不允许扫描网络共享或设备路径"}
    if not os.path.isabs(path):
        return {"error": "请输入绝对路径，例如 D:\\"}
    if not os.path.isdir(long_path(path)):
        return {"error": f"目录不存在或不可访问：{path}"}
    try:
        res = disklens.scan(path, top_n=25, dupes=dupes, keep_tree=False)
    except OSError as exc:
        return {"error": str(exc)}
    return disklens.summary_of(res)


def _api_inspect(query: str) -> dict:
    apps = inventory.scan_apps()
    matches = inventory.match_apps(apps, query)
    exact = [a for a in apps if a.id.lower() == query.strip().lower()]
    if exact:
        matches = exact
    if not matches:
        return {"ok": False, "error": f"未找到匹配的软件：{query}"}
    if len(matches) > 1:
        return {"ok": False, "error": "匹配到多个软件，请写得更精确",
                "matches": [{"id": a.id, "name": a.name, "version": a.version} for a in matches[:20]]}
    a = matches[0]
    all_rules, _ = rules_engine.load_all_rules()
    plan = uninstall.build_plan(a, all_rules)
    return {"ok": True, "plan": plan}


PAGE = r"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>清源 ClearSource · 控制台</title>
<style>
:root{--bg:#0f141b;--panel:#161d27;--panel2:#1b2430;--line:#263241;--ink:#e8eef6;--muted:#8ea0b5;--accent:#4f9cf9;--ok:#3fb984;--warn:#e3a53c;--high:#ef5b5b;--chip:#223044}
*{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}
.wrap{max-width:1120px;margin:0 auto;padding:26px 20px 60px}
header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;margin-bottom:18px}
h1{font-size:24px;margin:0;letter-spacing:.3px} .sub{color:var(--muted);font-size:12px;margin-top:4px}
.badge{border:1px solid var(--line);border-radius:999px;padding:4px 10px;color:var(--muted);font-size:12px}
.nav{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
button{cursor:pointer;background:var(--panel2);color:var(--ink);border:1px solid var(--line);border-radius:9px;padding:9px 14px;font:inherit}
button:hover{border-color:var(--accent)} button.primary{background:var(--accent);color:#06121f;border-color:var(--accent);font-weight:700}
button:disabled{opacity:.5;cursor:wait}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:14px 0 18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.card .k{color:var(--muted);font-size:12px} .card .v{font-size:23px;font-weight:700;margin-top:2px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:12px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
input[type=text]{background:#0d131b;border:1px solid var(--line);color:var(--ink);border-radius:8px;padding:8px 10px;font:inherit;min-width:260px;flex:1}
.finding{border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-bottom:8px;background:var(--panel2)}
.finding h4{margin:0 0 4px;font-size:14px} .finding p{margin:2px 0;color:var(--muted);font-size:12.5px;word-break:break-all}
.sev{display:inline-block;border-radius:6px;padding:1px 7px;font-size:11px;margin-right:6px;font-weight:700}
.sev.high{background:#4a1d1d;color:#ff9a9a} .sev.medium{background:#463717;color:#ffd08a} .sev.info{background:#173a32;color:#8ee3c2} .sev.low{background:#1e2f45;color:#a8c9f5}
pre{white-space:pre-wrap;word-break:break-word;margin:6px 0 0;color:var(--muted);font-size:12px;background:#0d131b;border-radius:8px;padding:8px;max-height:150px;overflow:auto}
.muted{color:var(--muted);font-size:12px} .empty{color:var(--muted);padding:16px 0}
#status{margin-left:auto;color:var(--muted);font-size:12px}
table{border-collapse:collapse;width:100%;font-size:12.5px} td,th{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left} td.num,th.num{text-align:right;white-space:nowrap} td:first-child{word-break:break-all}
.bar{display:flex;align-items:center;gap:8px;margin:4px 0;font-size:12px}.bar .t{flex:1;background:#0d131b;border-radius:5px;height:10px;overflow:hidden}.bar .t i{display:block;height:100%;background:var(--accent)}
.view{display:none} .view.active{display:block}
</style></head><body><div class="wrap">
<header><div><h1>清源 <span style="color:var(--accent)">ClearSource</span></h1><div class="sub">Windows 深度体检 · 残留清理 · 隔离回滚 · 本地只读/干跑控制台</div></div>
<div class="badge">版本 __VERSION__ · 127.0.0.1 本地</div></header>
<div class="nav">
<button class="primary" onclick="show('dash')">体检</button>
<button onclick="show('apps')">软件盘点</button>
<button onclick="show('orphans')">孤儿 / 残留</button>
<button onclick="show('disk')">磁盘分析</button>
<button onclick="show('inspect')">卸载预检</button>
<span id="status">就绪</span></div>

<section id="view-dash" class="view active">
<div class="panel"><div class="row"><button class="primary" id="btn-quick" onclick="runDoctor(false)">快速体检（不扫盘）</button>
<button id="btn-deep" onclick="runDoctor(true)">深度体检（含磁盘扫描，较慢）</button>
<span class="muted">只读，不修改系统；不输出恐吓式总分，只列证据与严重度。</span></div></div>
<div id="dash-out"><div class="panel empty">点击上方按钮开始体检。建议先跑“快速体检”。</div></div>
</section>

<section id="view-apps" class="view">
<div class="panel"><div class="row"><button class="primary" onclick="loadApps()">重新盘点</button><span class="muted">注册表卸载项 + Appx，共计数百项</span></div></div>
<div id="apps-out"></div>
</section>

<section id="view-orphans" class="view">
<div class="panel"><div class="row"><button class="primary" onclick="loadOrphans()">扫描启动项 / 服务 / 计划任务 / Shell 扩展</button><span class="muted">只读；不会删除任何项目</span></div></div>
<div id="orphans-out"></div>
</section>

<section id="view-disk" class="view">
<div class="panel"><div class="row"><input id="disk-path" type="text" value="C:\\"><button class="primary" onclick="loadDisk()">开始扫描</button>
<label class="muted"><input id="disk-dupes" type="checkbox"> 同时查重复文件（较慢）</label></div>
<div class="muted" style="margin-top:6px">遍历真实目录（跳过 junction/symlink），不依赖 MFT；大磁盘可能需要几十秒到几分钟。</div></div>
<div id="disk-out"></div>
</section>

<section id="view-inspect" class="view">
<div class="panel"><div class="row"><input id="inspect-q" type="text" placeholder="输入软件 ID、id 前缀或名称，如 7zip / Notepad++"><button class="primary" onclick="loadInspect()">生成卸载预检（干跑）</button></div>
<div class="muted" style="margin-top:6px">只生成计划：官方卸载通道 + 规则路径 + 注册表 + 隔离备份步骤；不会真卸载。</div></div>
<div id="inspect-out"></div>
</section>
</div>
<script>
const SEV={high:"严重",medium:"中等",info:"提示",low:"低风险"};
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function fmtBytes(n){n=Number(n||0);if(n<1024)return n+" B";const u=["KB","MB","GB","TB"];let i=-1;do{n/=1024;i++}while(n>=1024&&i<3);return n.toFixed(n<10?2:1)+" "+u[i];}
function setStatus(t){document.getElementById("status").textContent=t;}
function show(name){document.querySelectorAll(".view").forEach(v=>v.classList.remove("active"));document.getElementById("view-"+name).classList.add("active");}
function setBusy(on){document.querySelectorAll("button").forEach(b=>b.disabled=on);setStatus(on?"运行中…":"就绪");}
async function api(url){const r=await fetch(url);if(!r.ok)throw new Error("HTTP "+r.status);return await r.json();}
function findingHtml(f){return `<div class="finding"><h4><span class="sev ${esc(f.severity)}">${esc(SEV[f.severity]||f.severity)}</span>${esc(f.title)}</h4>${f.detail?`<p>${esc(f.detail)}</p>`:""}${(f.evidence||[]).slice(0,2).map(e=>`<pre>${esc(e)}</pre>`).join("")}</div>`;}

async function runDoctor(disk){
  setBusy(true);
  try{
    const d=await api("/api/doctor?disk="+(disk?1:0));
    const c=d.counts||{};
    const findings=(d.findings||[]).slice().sort((a,b)=>({high:0,medium:1,low:2,info:3}[a.severity]??9)-({high:0,medium:1,low:2,info:3}[b.severity]??9));
    let h=`<div class="grid">
      <div class="card"><div class="k">严重</div><div class="v" style="color:var(--high)">${c.high||0}</div></div>
      <div class="card"><div class="k">中等</div><div class="v" style="color:var(--warn)">${c.medium||0}</div></div>
      <div class="card"><div class="k">提示</div><div class="v">${c.info||0}</div></div>
      <div class="card"><div class="k">软件条目</div><div class="v">${d.apps_count||0}</div></div>
      <div class="card"><div class="k">启动项</div><div class="v">${d.orphan_counts?.startup_entries||0}</div></div>
      <div class="card"><div class="k">孤儿/残留发现</div><div class="v">${d.orphan_counts?.orphans_total||0}</div></div>
      <div class="card"><div class="k">耗时</div><div class="v" style="font-size:17px">${d.duration_s||0}s</div></div></div>`;
    if(d.disk){const s=d.disk;h+=`<div class="panel"><b>${s.error?"磁盘扫描失败":"系统盘摘要"}</b><span class="muted"> ${esc(s.error||s.root||"")}${s.error?"":" · 占用 "+fmtBytes(s.total_size)+" · 文件 "+Number(s.total_files||0).toLocaleString()+" · 跳过重解析点 "+(s.skipped_reparse||0)}</span></div>`;}
    if(d.report_html){h+=`<div class="panel"><b>本次体检报告</b><span class="muted"> ${esc(d.report_html)}</span></div>`;}
    h+=`<div class="panel"><div class="row" style="justify-content:space-between"><b>发现（按严重度排序，共 ${findings.length} 条）</b><span class="muted">报告文件可用命令行 cs doctor 生成</span></div>`;
    h+=findings.length?findings.map(findingHtml).join(""):`<div class="empty">未发现需要报告的问题。</div>`;
    h+=`</div>`;
    document.getElementById("dash-out").innerHTML=h;
  }catch(e){document.getElementById("dash-out").innerHTML=`<div class="panel">失败：${esc(e.message)}</div>`;}
  setBusy(false);
}

async function loadApps(){
  setBusy(true);
  try{const d=await api("/api/apps");
    let h=`<div class="panel"><b>共 ${d.total} 个软件条目</b><span class="muted">（显示前 ${d.apps.length} 条）</span></div><div class="panel"><table><tr><th>ID</th><th>名称</th><th>版本</th><th>发布者</th><th>来源</th><th>范围</th></tr>`;
    for(const a of d.apps){h+=`<tr><td>${esc(a.id)}</td><td>${esc(a.name)}</td><td>${esc(a.version)}</td><td>${esc(a.publisher)}</td><td>${esc(a.kind)}</td><td>${esc(a.scope)}</td></tr>`;}
    document.getElementById("apps-out").innerHTML=h+`</table></div>`;
  }catch(e){document.getElementById("apps-out").innerHTML=`<div class="panel">失败：${esc(e.message)}</div>`;}
  setBusy(false);
}

async function loadOrphans(){
  setBusy(true);
  try{const d=await api("/api/orphans");const c=d.counts||{};
    let h=`<div class="grid">
      <div class="card"><div class="k">启动项</div><div class="v">${c.startup_entries||0}</div></div>
      <div class="card"><div class="k">服务（自动）</div><div class="v">${c.auto_services||0}/${c.services||0}</div></div>
      <div class="card"><div class="k">计划任务</div><div class="v">${c.tasks||0}</div></div>
      <div class="card"><div class="k">Shell 扩展孤儿</div><div class="v">${c.shell_extension_orphans||0}</div></div>
      <div class="card"><div class="k">缺失目标</div><div class="v">${(c.missing_run_entries||0)+(c.missing_services||0)+(c.missing_tasks||0)}</div></div>
      <div class="card"><div class="k">损坏卸载项</div><div class="v">${c.broken_uninstall||0}</div></div></div>`;
    const fs=d.findings||[];h+=`<div class="panel"><b>发现（${fs.length} 条）</b>`+(fs.length?fs.map(findingHtml).join(""):`<div class="empty">未发现孤儿/残留。</div>`)+`</div>`;
    document.getElementById("orphans-out").innerHTML=h;
  }catch(e){document.getElementById("orphans-out").innerHTML=`<div class="panel">失败：${esc(e.message)}</div>`;}
  setBusy(false);
}

async function loadDisk(){
  setBusy(true);
  try{const p=document.getElementById("disk-path").value;const dup=document.getElementById("disk-dupes").checked?1:0;
    const d=await api("/api/disk?path="+encodeURIComponent(p)+"&dupes="+dup);
    if(d.error){document.getElementById("disk-out").innerHTML=`<div class="panel">${esc(d.error)}</div>`;setBusy(false);return;}
    let h=`<div class="grid">
      <div class="card"><div class="k">总占用</div><div class="v" style="font-size:19px">${fmtBytes(d.total_size)}</div></div>
      <div class="card"><div class="k">文件 / 目录</div><div class="v" style="font-size:17px">${Number(d.total_files||0).toLocaleString()} / ${Number(d.total_dirs||0).toLocaleString()}</div></div>
      <div class="card"><div class="k">跳过重解析点</div><div class="v">${d.skipped_reparse||0}</div></div>
      <div class="card"><div class="k">重复文件候选组</div><div class="v">${d.duplicates_count||0}</div></div></div>`;
    h+=`<div class="panel"><b>Top 目录</b><table>`+(d.top_dirs||[]).slice(0,15).map(x=>`<tr><td>${esc(x.path)}</td><td class="num">${fmtBytes(x.size)}</td></tr>`).join("")+`</table></div>`;
    h+=`<div class="panel"><b>Top 文件</b><table>`+(d.top_files||[]).slice(0,12).map(x=>`<tr><td>${esc(x.path)}</td><td class="num">${fmtBytes(x.size)}</td></tr>`).join("")+`</table></div>`;
    const mx=Math.max(1,...(d.top_extensions||[]).map(x=>x.size));
    h+=`<div class="panel"><b>扩展名分布</b>`+(d.top_extensions||[]).map(x=>`<div class="bar"><span style="width:110px">${esc(x.ext)}</span><div class="t"><i style="width:${Math.max(1,x.size/mx*100).toFixed(1)}%"></i></div><span class="num" style="width:80px;text-align:right">${fmtBytes(x.size)}</span></div>`).join("")+`</div>`;
    document.getElementById("disk-out").innerHTML=h;
  }catch(e){document.getElementById("disk-out").innerHTML=`<div class="panel">失败：${esc(e.message)}</div>`;}
  setBusy(false);
}

async function loadInspect(){
  setBusy(true);
  try{const q=document.getElementById("inspect-q").value.trim();if(!q){setBusy(false);return;}
    const d=await api("/api/inspect?q="+encodeURIComponent(q));
    if(!d.ok){document.getElementById("inspect-out").innerHTML=`<div class="panel">${esc(d.error)}${d.matches?"<pre>"+esc(d.matches.map(m=>m.id+"  "+m.name+"  "+m.version).join("\n"))+"</pre>":""}</div>`;setBusy(false);return;}
    const p=d.plan;let h=`<div class="panel"><b>${esc(p.app.name)}</b><span class="muted"> ${esc(p.app.id)} · ${esc(p.app.version)} · ${esc(p.kind)} · ${esc(p.scope)}</span>
      <div class="muted" style="margin-top:6px">对应规则：${esc(p.rule_id||"无（仅走官方卸载通道）")} · 受保护：${p.protected?"是（"+esc(p.protected_reason)+"）":"否"}</div>
      <pre>${esc(p.command||"")}</pre>`;
    h+=`<b style="display:block;margin-top:10px">计划步骤（干跑，不会执行）</b><table><tr><th>顺序</th><th>级别</th><th>动作</th><th>目标</th></tr>`;
    (p.steps||[]).forEach((s,i)=>{h+=`<tr><td>${i+1}</td><td>${esc(s.level||"")}</td><td>${esc(s.kind||s.action||"")}</td><td>${esc(s.target||s.detail||s.path||"")}</td></tr>`;});
    h+=`</table></div>`;
    document.getElementById("inspect-out").innerHTML=h;
  }catch(e){document.getElementById("inspect-out").innerHTML=`<div class="panel">失败：${esc(e.message)}</div>`;}
  setBusy(false);
}
document.getElementById("inspect-q").addEventListener("keydown",e=>{if(e.key==="Enter")loadInspect();});
</script></body></html>
"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "ClearSourceWebUI/1.0"

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                         "img-src data:; connect-src 'self'")
        self.end_headers()
        self.wfile.write(body)

    def _host_allowed(self) -> bool:
        """Reject cross-site Host headers (DNS-rebinding protection)."""
        host = (self.headers.get("Host") or "").split(":")[0].strip().lower()
        return host in {"127.0.0.1", "localhost", "::1"}

    def do_GET(self):  # noqa: N802
        if not self._host_allowed():
            self._send(403, b'{"error":"forbidden host"}', "application/json; charset=utf-8")
            return
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        path = parsed.path
        try:
            if path in ("/", "/index.html"):
                page = PAGE.replace("__VERSION__", __version__).encode("utf-8")
                self._send(200, page, "text/html; charset=utf-8")
                return
            if path == "/api/version":
                self._send(200, _json_bytes({"name": APP_NAME, "version": __version__}), "application/json; charset=utf-8")
                return
            if path == "/api/apps":
                limit = int((qs.get("limit") or ["300"])[0] or 300)
                self._send(200, _json_bytes(_api_apps(limit)), "application/json; charset=utf-8")
                return
            if path == "/api/doctor":
                disk = (qs.get("disk") or ["0"])[0] in ("1", "true", "yes")
                self._send(200, _json_bytes(_api_doctor(disk)), "application/json; charset=utf-8")
                return
            if path == "/api/orphans":
                self._send(200, _json_bytes(_api_orphans()), "application/json; charset=utf-8")
                return
            if path == "/api/disk":
                target = (qs.get("path") or ["C:\\"])[0]
                dupes = (qs.get("dupes") or ["0"])[0] in ("1", "true", "yes")
                self._send(200, _json_bytes(_api_disk(target, dupes)), "application/json; charset=utf-8")
                return
            if path == "/api/inspect":
                query = (qs.get("q") or [""])[0]
                self._send(200, _json_bytes(_api_inspect(query)), "application/json; charset=utf-8")
                return
            self._send(404, b'{"error":"not found"}', "application/json; charset=utf-8")
        except Exception as exc:  # noqa: BLE001
            self._send(500, _json_bytes({"error": str(exc)}), "application/json; charset=utf-8")

    def log_message(self, fmt, *args):
        return


def serve(port: int = 0, open_browser: bool = True) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    server.daemon_threads = True
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    print(f"清源 ClearSource 网页控制台已启动：{url}")
    print("仅监听本机 127.0.0.1；按 Ctrl+C 停止。")
    if open_browser:
        def _open():
            try:
                webbrowser.open(url)
            except Exception:
                pass
        threading.Timer(0.6, _open).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
