"""Engine tests: DiskLens, Vault rollback/conflict, registry vault, uninstall plan."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
import winreg
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from clearsource.core.models import AppEntry
from clearsource.engines import disklens, rules, uninstall
from clearsource.engines.vault import Vault


class TempDataMixin:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="cs-eng-")
        self.tmp = Path(self._tmp.name)
        self._old_data = os.environ.get("CLEARSOURCE_DATA")
        os.environ["CLEARSOURCE_DATA"] = str(self.tmp / "appdata")

    def tearDown(self):
        if self._old_data is None:
            os.environ.pop("CLEARSOURCE_DATA", None)
        else:
            os.environ["CLEARSOURCE_DATA"] = self._old_data
        self._tmp.cleanup()


class DiskLensTests(unittest.TestCase):
    def test_totals_and_duplicates(self):
        with tempfile.TemporaryDirectory(prefix="cs-disk-") as td:
            root = Path(td)
            (root / "a").mkdir()
            (root / "b").mkdir()
            (root / "a" / "one.txt").write_bytes(b"x" * 100)
            (root / "a" / "nested").mkdir()
            (root / "a" / "nested" / "two.bin").write_bytes(b"y" * 250)
            (root / "b" / "big1.bin").write_bytes(b"Z" * (1024 * 1024 + 10))
            (root / "b" / "big2.bin").write_bytes(b"Z" * (1024 * 1024 + 10))
            res = disklens.scan(str(root), top_n=10, dupes=True, keep_tree=True)
            self.assertEqual(res["engine"], "scandir")
            self.assertEqual(res["total_files"], 4)
            self.assertEqual(res["total_size"], 100 + 250 + 2 * (1024 * 1024 + 10))
            top_paths = [d["path"] for d in res["top_dirs"]]
            self.assertTrue(any(p.endswith("\\b") for p in top_paths))
            self.assertEqual(len(res["duplicates"]), 1)
            self.assertEqual(res["duplicates"][0]["count"], 2)
            self.assertEqual(res["duplicates"][0]["size"], 1024 * 1024 + 10)
            self.assertIsNotNone(res["tree"])
            self.assertEqual(res["tree"]["size"], res["total_size"])
            # HTML renders and escapes
            out = root / "report.html"
            disklens.write_disk_html(res, out)
            text = out.read_text(encoding="utf-8")
            self.assertIn("DiskLens", text)
            self.assertNotIn("<script>", text.lower())

    def test_skips_junction(self):
        import subprocess
        with tempfile.TemporaryDirectory(prefix="cs-disk-j-") as td:
            root = Path(td)
            real = root / "real"
            real.mkdir()
            (real / "secret.bin").write_bytes(b"q" * 5000)
            scan_root = root / "scan"
            scan_root.mkdir()
            (scan_root / "own.txt").write_bytes(b"a" * 50)
            link = scan_root / "linked"
            proc = subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(link), str(real)],
                                  capture_output=True, text=True, errors="replace")
            if proc.returncode != 0:
                self.skipTest("无法创建 junction")
            try:
                res = disklens.scan(str(scan_root), keep_tree=False)
                self.assertEqual(res["total_size"], 50)
                self.assertEqual(res["skipped_reparse"], 1)
            finally:
                try:
                    os.rmdir(link)
                except OSError:
                    pass


class VaultTests(TempDataMixin, unittest.TestCase):
    def test_file_quarantine_and_restore(self):
        vault = Vault(self.tmp / "Vault")
        target_dir = self.tmp / "work" / "appdir"
        target_dir.mkdir(parents=True)
        f = target_dir / "data.txt"
        f.write_text("hello clearSource", encoding="utf-8")
        txn = vault.create_transaction("test:file", str(target_dir))
        item = vault.quarantine_path(txn, str(f), note="unit test")
        self.assertFalse(f.exists())
        self.assertTrue((vault.root / item["vault_path"]).exists())
        self.assertEqual(item["type"], "file")
        self.assertEqual(len(item["sha256"]), 64)
        res = vault.restore(txn)
        self.assertEqual(res["status"], "restored", res)
        self.assertTrue(f.exists())
        self.assertEqual(f.read_text(encoding="utf-8"), "hello clearSource")
        # Restoring a completed txn again is a no-op.
        res2 = vault.restore(txn)
        self.assertEqual(res2["restored"], 0)

    def test_restore_conflict_does_not_overwrite(self):
        vault = Vault(self.tmp / "Vault")
        f = self.tmp / "c.txt"
        f.write_text("old", encoding="utf-8")
        txn = vault.create_transaction("test:conflict", str(f))
        vault.quarantine_path(txn, str(f))
        f.write_text("new content from another install", encoding="utf-8")
        res = vault.restore(txn)
        self.assertEqual(res["status"], "restore_failed")
        self.assertTrue(res["errors"])
        self.assertEqual(f.read_text(encoding="utf-8"), "new content from another install")
        # After removing the conflicting file, retry succeeds.
        f.unlink()
        res2 = vault.restore(txn)
        self.assertEqual(res2["status"], "restored", res2)
        self.assertEqual(f.read_text(encoding="utf-8"), "old")

    def test_directory_quarantine_and_restore(self):
        vault = Vault(self.tmp / "Vault")
        d = self.tmp / "folder"
        (d / "sub").mkdir(parents=True)
        (d / "a.bin").write_bytes(b"abc")
        (d / "sub" / "b.bin").write_bytes(b"defg")
        txn = vault.create_transaction("test:dir", str(d))
        item = vault.quarantine_path(txn, str(d))
        self.assertEqual(item["type"], "dir")
        self.assertEqual(item["size"], 7)
        self.assertFalse(d.exists())
        res = vault.restore(txn)
        self.assertEqual(res["status"], "restored")
        self.assertEqual((d / "sub" / "b.bin").read_bytes(), b"defg")

    def test_registry_delete_and_restore(self):
        key_path = r"HKCU\Software\ClearSourceSelfTest"
        sub = r"Software\ClearSourceSelfTest"
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
        except OSError:
            pass
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_WRITE) as k:
            winreg.SetValueEx(k, "Answer", 0, winreg.REG_SZ, "42")
        vault = Vault(self.tmp / "Vault")
        try:
            txn = vault.create_transaction("test:reg", key_path)
            item = vault.delete_registry(txn, key_path)
            self.assertTrue(item["deleted"])
            with self.assertRaises(OSError):
                winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub)
            res = vault.restore(txn)
            self.assertEqual(res["status"], "restored", res)
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub) as k:
                val, typ = winreg.QueryValueEx(k, "Answer")
            self.assertEqual(val, "42")
        finally:
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                pass

    def test_purge_requires_yes(self):
        vault = Vault(self.tmp / "Vault")
        txn = vault.create_transaction("test:purge", "x")
        dry = vault.purge(older_than_days=0, yes=False)
        self.assertTrue(dry["dry_run"])
        self.assertIn(txn, dry["candidates"])
        real = vault.purge(older_than_days=0, yes=True)
        self.assertEqual(real["purged"], 1)


class UninstallPlanTests(unittest.TestCase):
    def test_plan_for_msi_with_rule(self):
        app = AppEntry(id="app-7zip", name="7-Zip 26.04 (x64 edition)", version="26.04",
                       publisher="Igor Pavlov", kind="msi", scope="machine",
                       source_key=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{23170F69-40C1-2702-2604-000001000000}",
                       uninstall_string="MsiExec.exe /I{23170F69-40C1-2702-2604-000001000000}")
        rs = rules.load_builtin()
        plan = uninstall.build_plan(app, rs)
        self.assertEqual(plan["rule_id"], "7zip")
        self.assertIn("msiexec.exe", plan["exe"].lower())
        self.assertTrue(plan["executable_exists"])
        self.assertIn("/x", plan["command"])
        self.assertEqual(plan["steps"][0]["level"], "L0")
        self.assertEqual(plan["steps"][1]["level"], "L1")

    def test_plan_missing_uninstaller_marks_unavailable(self):
        app = AppEntry(id="app-ghost", name="Ghost App", kind="registry", scope="user",
                       source_key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Ghost",
                       uninstall_string=r'"C:\NoSuchDir\ghost-uninstall.exe" /S')
        plan = uninstall.build_plan(app, [])
        self.assertFalse(plan["executable_exists"])
        self.assertEqual(plan["steps"][0]["action"], "unavailable")

    def test_apply_requires_yes_and_policy(self):
        vault = Vault(os.path.join(tempfile.gettempdir(), "cs-test-vault-unused"))
        app = AppEntry(id="app-prot", name="Protected", protected=True, kind="registry",
                       source_key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\X")
        res = uninstall.apply_uninstall(app, {}, vault, yes=True)
        self.assertFalse(res["ok"])
        app2 = AppEntry(id="app-u", name="U", kind="registry", scope="user",
                        source_key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\X")
        res2 = uninstall.apply_uninstall(app2, {}, vault, yes=False)
        self.assertFalse(res2["ok"])
        self.assertIn("--yes", res2["error"])

    def test_l1_without_rule_rejected_before_changes(self):
        vault = Vault(os.path.join(tempfile.gettempdir(), "cs-test-vault-unused"))
        app = AppEntry(id="app-u2", name="U2", kind="registry", scope="user",
                       source_key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NoRule")
        res = uninstall.apply_uninstall(app, {"rule_id": None}, vault, level="L1", yes=True)
        self.assertFalse(res["ok"])
        self.assertIn("规则包", res["error"])


class UninstallL1Tests(TempDataMixin, unittest.TestCase):
    def test_l1_end_to_end_with_mocked_official_and_rollback(self):
        from unittest import mock
        vault = Vault(self.tmp / "Vault")
        # A fake uninstall registry entry under HKCU (writable without admin)
        uninstall_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ClearSourceUnitTest"
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ClearSourceUnitTest")
        except OSError:
            pass
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ClearSourceUnitTest",
                                0, winreg.KEY_WRITE) as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, "ClearSource Unit Test App")
        # Rule targets: one file inside temp and one HKCU test key
        target_file = self.tmp / "appdata" / "fakeapp" / "data.txt"
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text("leftover", encoding="utf-8")
        rule_reg = r"HKCU\Software\ClearSourceL1Test"
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\ClearSourceL1Test")
        except OSError:
            pass
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, r"Software\ClearSourceL1Test", 0, winreg.KEY_WRITE) as k:
            winreg.SetValueEx(k, "Residue", 0, winreg.REG_SZ, "yes")
        rule = {
            "id": "fakeapp", "name": "ClearSource Unit Test App",
            "match": {"display_name": ["ClearSource Unit Test App"]},
            "locations": {"paths": [], "registry": []},
        }
        app = AppEntry(id="app-fake", name="ClearSource Unit Test App", kind="registry", scope="user",
                       source_key=uninstall_key,
                       uninstall_string=r"C:\Windows\System32\whoami.exe")
        # Inject temp path / registry path directly into plan (equivalent to a user rule)
        plan = uninstall.build_plan(app, [rule])
        plan["rule_paths"] = [{"path": str(target_file), "exists": True, "protected": False}]
        plan["rule_registry"] = [{"key": rule_reg, "protected": False}]
        try:
            with mock.patch.object(uninstall, "_run_official",
                                   return_value={"ok": True, "returncode": 0, "output": "mock", "timed_out": False, "verify_removed": True}):
                res = uninstall.apply_uninstall(app, plan, vault, level="L1", yes=True)
            self.assertTrue(res["ok"], res)
            self.assertFalse(target_file.exists())
            with self.assertRaises(OSError):
                winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\ClearSourceL1Test")
            # Entire transaction can be rolled back: file + registry key return.
            rollback = vault.restore(res["txn_id"])
            self.assertEqual(rollback["status"], "restored", rollback)
            self.assertTrue(target_file.exists())
            self.assertEqual(target_file.read_text(encoding="utf-8"), "leftover")
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\ClearSourceL1Test") as k:
                val, _ = winreg.QueryValueEx(k, "Residue")
            self.assertEqual(val, "yes")
        finally:
            for sub in (r"Software\ClearSourceL1Test",
                        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ClearSourceUnitTest"):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass


class TraceTests(TempDataMixin, unittest.TestCase):
    def test_start_stop_and_save_rule(self):
        from clearsource.engines import trace
        root = self.tmp / "watched"
        root.mkdir()
        started = trace.start("Demo Case", [str(root)])
        self.assertEqual(started["file_count"], 0)
        (root / "new1.txt").write_text("a", encoding="utf-8")
        (root / "sub").mkdir()
        (root / "sub" / "new2.txt").write_text("b", encoding="utf-8")
        res = trace.stop("Demo Case", save_rule=True)
        self.assertEqual(res["counts"]["added"], 2)
        self.assertIn("saved_rule", res, res)
        self.assertTrue(Path(res["saved_rule"]).exists())
        from clearsource.engines import rules as rules_engine
        loaded, errs = rules_engine.load_all_rules()
        self.assertEqual(errs, [])
        self.assertTrue(any(r["id"] == "demo-case" for r in loaded))


class ReportTests(unittest.TestCase):
    def test_html_escapes_untrusted_fields(self):
        from clearsource.engines import report
        session = {
            "id": "doc-x", "started_at": "t0", "finished_at": "t1", "duration_s": 1,
            "system": {"hostname": "<img src=x onerror=alert(1)>", "platform": "Win"}, "apps_count": 1,
            "startup_stats": {}, "counts": {"high": 1, "medium": 0, "info": 0, "total": 1, "orphans": 0},
            "findings": [{"id": "F-001", "domain": "residue", "severity": "high",
                          "title": "<script>alert('xss')</script>", "detail": "<b>d</b>",
                          "evidence": ["<iframe>"], "action": "<u>a</u>"}],
        }
        html = report.render_html(session)
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<iframe>", html)
        self.assertIn("&lt;script&gt;alert", html)
        md = report.render_markdown(session)
        self.assertIn("清源 ClearSource 体检单", md)


if __name__ == "__main__":
    unittest.main()
