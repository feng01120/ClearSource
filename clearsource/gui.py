"""Minimal desktop GUI (Tkinter) sharing the same engines as the CLI."""
from __future__ import annotations

import queue
import threading
from pathlib import Path

import tkinter as tk
from tkinter import scrolledtext, ttk

from . import APP_NAME, __version__
from .core.util import data_dir, stamp
from .engines import disklens, inventory, orphan, report, triage


class ClearSourceApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} {__version__}")
        self.geometry("980x680")
        self.minsize(820, 560)
        self.q: queue.Queue = queue.Queue()
        self._build()
        self.after(120, self._poll)

    def _build(self):
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text=f"{APP_NAME}", font=("Microsoft YaHei UI", 16, "bold")).pack(side="left")
        ttk.Label(top, text="  只读体检 / 卸载干跑 / 隔离回滚").pack(side="left", pady=(8, 0))

        bar = ttk.Frame(self, padding=(10, 0, 10, 8))
        bar.pack(fill="x")
        self.buttons = []
        for text, fn in [
            ("① 深度体检（含磁盘）", lambda: self._run(self._doctor, True)),
            ("② 快速体检（不扫盘）", lambda: self._run(self._doctor, False)),
            ("③ 软件盘点", self._apps),
            ("④ 孤儿 / 残留扫描", self._orphans),
            ("⑤ 磁盘分析", self._disk),
            ("打开输出目录", self._open_reports),
        ]:
            b = ttk.Button(bar, text=text, command=fn)
            b.pack(side="left", padx=3)
            self.buttons.append(b)
        ttk.Button(bar, text="清空输出", command=lambda: self._clear()).pack(side="right")

        paned = ttk.Panedwindow(self, orient="vertical")
        paned.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.out = scrolledtext.ScrolledText(paned, wrap="word", font=("Consolas", 10), state="disabled")
        paned.add(self.out, weight=1)
        self.status = ttk.Label(self, text="就绪", anchor="w", padding=(10, 4))
        self.status.pack(fill="x")

    def _write(self, text: str):
        self.out.configure(state="normal")
        self.out.insert("end", text + "\n")
        self.out.see("end")
        self.out.configure(state="disabled")

    def _clear(self):
        self.out.configure(state="normal")
        self.out.delete("1.0", "end")
        self.out.configure(state="disabled")

    def _set_busy(self, busy: bool, msg: str = ""):
        for b in self.buttons:
            try:
                b.configure(state="disabled" if busy else "normal")
            except Exception:
                pass
        self.status.configure(text=msg or ("运行中…" if busy else "就绪"))

    def _run(self, fn, *args):
        self._set_busy(True)
        self._write(f"\n=== {fn.__name__} ===")

        def worker():
            try:
                fn(*args)
                self.q.put(("done", ""))
            except Exception as exc:
                self.q.put(("done", f"失败：{exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self._write(payload)
                elif kind == "done":
                    self._set_busy(False, payload or "完成")
        except queue.Empty:
            pass
        self.after(120, self._poll)

    def _progress(self, msg: str):
        self.q.put(("log", msg))

    # ---- actions ----------------------------------------------------------
    def _doctor(self, include_disk: bool):
        self.q.put(("log", "正在运行体检，请稍候…"))
        session = triage.run_triage(include_disk=include_disk, progress=self._progress)
        out_dir = data_dir() / "reports" / f"doctor-{stamp()}"
        paths = report.write_doctor_reports(session, out_dir)
        c = session["counts"]
        self.q.put(("log", f"完成：严重 {c['high']} · 中等 {c['medium']} · 提示 {c['info']} · 软件 {session['apps_count']} 个"))
        self.q.put(("log", f"HTML 报告：{paths['html']}"))

    def _apps(self):
        apps = inventory.scan_apps()
        self.q.put(("log", f"共盘点 {len(apps)} 个软件条目（显示前 40 个；完整列表：cs apps --json）："))
        for a in apps[:40]:
            self.q.put(("log", f"  {a.id}  {a.name}  {a.version}  [{a.kind}/{a.scope}]"))

    def _orphans(self):
        apps = inventory.scan_apps()
        res = orphan.collect_all(apps)
        c = res["counts"]
        self.q.put(("log", f"启动项 {c['startup_entries']} · 服务 {c['services']} · 任务 {c['tasks']} · "
                           f"壳扩展孤儿 {c['shell_extension_orphans']} · 损坏卸载项 {c['broken_uninstall']} · 发现 {c['orphans_total']}"))
        for f in res["findings"][:80]:
            self.q.put(("log", f"[{f.severity}] {f.title} — {f.detail[:160]}"))

    def _disk(self):
        drive = (Path.home().anchor or "C:\\")
        self.q.put(("log", f"开始扫描 {drive}（可能需要一会儿）…"))
        res = disklens.scan(drive, top_n=25, dupes=False, keep_tree=True)
        out = data_dir() / "reports" / f"disk-{stamp()}.html"
        disklens.write_disk_html(res, out)
        self.q.put(("log", f"总占用 {res['total_size'] / (1024**3):.1f} GB · 文件 {res['total_files']:,} · HTML：{out}"))
        for d in res["top_dirs"][:10]:
            self.q.put(("log", f"  {d['size'] / (1024**3):7.2f} GB  {d['path']}"))

    def _open_reports(self):
        reports = data_dir() / "reports"
        reports.mkdir(parents=True, exist_ok=True)
        try:
            import os
            os.startfile(str(reports))
        except Exception as exc:
            self.q.put(("log", f"无法打开输出目录：{exc}"))


def main():
    app = ClearSourceApp()
    app.mainloop()


if __name__ == "__main__":
    main()
