"""Core safety / policy / audit / rules unit tests (stdlib unittest, no extra deps)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from clearsource.core import audit, policy
from clearsource.core.models import AppEntry
from clearsource.core.pathguard import PathSecurityError, assert_no_reparse_components, assert_safe_path
from clearsource.core.util import extract_command_path
from clearsource.engines import rules


class TempDataMixin:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="cs-test-")
        self.tmp = Path(self._tmp.name)
        self._old_data = os.environ.get("CLEARSOURCE_DATA")
        os.environ["CLEARSOURCE_DATA"] = str(self.tmp / "appdata")

    def tearDown(self):
        if self._old_data is None:
            os.environ.pop("CLEARSOURCE_DATA", None)
        else:
            os.environ["CLEARSOURCE_DATA"] = self._old_data
        self._tmp.cleanup()


class PolicyTests(unittest.TestCase):
    def test_protected_paths(self):
        self.assertTrue(policy.is_protected_path(r"C:\Windows\System32\kernel32.dll")[0])
        self.assertTrue(policy.is_protected_path(r"C:\Windows\WinSxS")[0])
        self.assertTrue(policy.is_protected_path(r"C:\Program Files\WindowsApps")[0])
        self.assertTrue(policy.is_protected_path(r"C:\Program Files")[0])
        self.assertTrue(policy.is_protected_path(r"C:\\") [0])
        self.assertTrue(policy.is_protected_path("")[0])
        self.assertFalse(policy.is_protected_path(r"C:\Program Files\7-Zip")[0])
        self.assertFalse(policy.is_protected_path(r"C:\Users\someone\AppData\Local\Temp\a.tmp")[0])

    def test_protected_registry(self):
        self.assertTrue(policy.is_protected_registry(r"HKLM\SYSTEM\CurrentControlSet\Services\RpcSs")[0])
        self.assertTrue(policy.is_protected_registry(r"HKLM\SOFTWARE")[0])
        self.assertTrue(policy.is_protected_registry(r"HKLM\SAM")[0])
        self.assertTrue(policy.is_protected_registry(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer")[0])
        self.assertFalse(policy.is_protected_registry(r"HKLM\SOFTWARE\7-Zip")[0])
        self.assertFalse(policy.is_protected_registry(r"HKCU\Software\7-Zip")[0])


class PathGuardTests(TempDataMixin, unittest.TestCase):
    def test_traversal_rejected(self):
        with self.assertRaises(PathSecurityError):
            assert_safe_path(str(self.tmp) + r"\a\..\..\Windows\System32", enforce_policy=False)

    def test_protected_rejected(self):
        with self.assertRaises(PathSecurityError):
            assert_safe_path(r"C:\Windows\System32\notepad.exe", enforce_policy=True)

    def test_allowed_roots(self):
        allowed = self.tmp / "allowed"
        allowed.mkdir()
        inside = allowed / "x.txt"
        inside.write_text("x", encoding="utf-8")
        self.assertEqual(assert_safe_path(str(inside), allowed_roots=[str(allowed)]), str(inside.resolve()))
        outside = self.tmp / "outside.txt"
        outside.write_text("y", encoding="utf-8")
        with self.assertRaises(PathSecurityError):
            assert_safe_path(str(outside), allowed_roots=[str(allowed)])

    def test_reparse_component_rejected_when_available(self):
        real = self.tmp / "real"
        real.mkdir()
        (real / "victim.txt").write_text("do not delete", encoding="utf-8")
        link = self.tmp / "link"
        import subprocess
        proc = subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(link), str(real)],
                              capture_output=True, text=True, errors="replace")
        if proc.returncode != 0 or not link.exists():
            self.skipTest("当前环境无法创建 junction（可能需要权限），跳过重解析点测试")
        try:
            with self.assertRaises(PathSecurityError):
                assert_no_reparse_components(str(link / "victim.txt"))
            with self.assertRaises(PathSecurityError):
                assert_safe_path(str(link / "victim.txt"), enforce_policy=False)
            self.assertTrue((real / "victim.txt").exists())
        finally:
            try:
                os.rmdir(link)
            except OSError:
                pass


class UtilTests(unittest.TestCase):
    def test_extract_command_path(self):
        self.assertTrue(extract_command_path(r'"C:\Program Files\7-Zip\7zG.exe" /x').lower().endswith("7zg.exe"))
        self.assertEqual(extract_command_path(r'\??\C:\Program Files\X\a.sys').lower(), r"c:\program files\x\a.sys")
        self.assertTrue(extract_command_path(r'\SystemRoot\System32\drivers\ACPI.sys').lower().endswith(r"\system32\drivers\acpi.sys"))
        self.assertTrue(extract_command_path(r'System32\drivers\ACPI.sys').lower().startswith(os.environ.get("SystemRoot", r"C:\Windows").lower()))
        self.assertTrue(extract_command_path("MsiExec.exe /X{ABC}").lower().endswith("msiexec.exe"))

    def test_format_bytes_and_version(self):
        from clearsource.core.util import format_bytes, parse_version_tuple
        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(1024), "1.0 KB")
        self.assertEqual(parse_version_tuple("02/20/2025 18.1.15.2544"), (2, 20, 2025, 18, 1))


class RulesTests(unittest.TestCase):
    def test_builtin_pack_valid(self):
        data = json.loads((ROOT / "rules" / "builtin.json").read_text(encoding="utf-8"))
        valid, errs = rules.validate_pack(data)
        self.assertEqual(errs, [])
        self.assertGreaterEqual(len(valid), 4)
        self.assertEqual([r["id"] for r in valid if r["id"] == "7zip"], ["7zip"])

    def test_rejects_dangerous_rules(self):
        wildcard = {"id": "bad-wild", "name": "x", "match": {"display_name": ["x"]},
                    "locations": {"paths": [r"C:\Program Files\*\*"]}}
        self.assertTrue(any("通配符" in e for e in rules.validate_rule(wildcard)))
        protected = {"id": "bad-prot", "name": "x", "match": {"display_name": ["x"]},
                     "locations": {"paths": [r"C:\Windows\System32\foo.dll"]}}
        self.assertTrue(any("保护路径" in e for e in rules.validate_rule(protected)))
        broad_reg = {"id": "bad-reg", "name": "x", "match": {"display_name": ["x"]},
                     "locations": {"registry": [r"HKLM\OFFLINE"]}}
        self.assertTrue(any("保护" in e or "过宽" in e for e in rules.validate_rule(broad_reg)))
        empty_match = {"id": "bad-match", "name": "x", "match": {"display_name": []}, "locations": {"paths": []}}
        self.assertTrue(any("至少需要一个判据" in e for e in rules.validate_rule(empty_match)))
        bad_id = {"id": "Bad ID!", "name": "x", "match": {"display_name": ["x"]}, "locations": {}}
        self.assertTrue(any("非法 id" in e for e in rules.validate_rule(bad_id)))

    def test_duplicate_ids(self):
        r = {"id": "dup", "name": "x", "match": {"display_name": ["x"]}, "locations": {}}
        valid, errs = rules.validate_pack({"schema": 1, "rules": [r, dict(r)]})
        self.assertEqual(len(valid), 1)
        self.assertTrue(any("id 重复" in e for e in errs))

    def test_match_rule(self):
        rs = rules.load_builtin()
        app = AppEntry(id="app-test", name="7-Zip 26.04 (x64 edition)", version="26", publisher="Igor Pavlov")
        self.assertEqual(rules.match_rule(app, rs)["id"], "7zip")
        app2 = AppEntry(id="app-test2", name="Unknown App", publisher="Nobody")
        self.assertIsNone(rules.match_rule(app2, rs))


class AuditTests(TempDataMixin, unittest.TestCase):
    def test_hash_chain_and_tamper(self):
        ok, count, err = audit.verify_chain()
        self.assertTrue(ok)
        audit.record("test.one", "a", "ok", {"n": 1})
        audit.record("test.two", "b", "ok", {"n": 2})
        ok, count, err = audit.verify_chain()
        self.assertTrue(ok, err)
        self.assertEqual(count, 2)
        p = Path(os.environ["CLEARSOURCE_DATA"]) / "logs" / "audit.jsonl"
        lines = p.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[0])
        entry["target"] = "tampered"
        lines[0] = json.dumps(entry, ensure_ascii=False)
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, count, err = audit.verify_chain()
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
