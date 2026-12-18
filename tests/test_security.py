"""Security & compatibility regression tests (v1.1 hardening)."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from clearsource.core import policy
from clearsource.core.pathguard import PathSecurityError, assert_safe_path
from clearsource.core.util import long_path, uninstall_exe_blocked, uninstall_exe_warnings
from clearsource.engines import driverscope


class UninstallerGuardTests(unittest.TestCase):
    def test_script_hosts_are_blocked(self):
        for exe in (r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    r"C:\Windows\System32\wscript.exe", r"C:\Windows\System32\mshta.exe",
                    r"C:\Windows\System32\regsvr32.exe"):
            # regsvr32 is intentionally NOT blocked (legacy uninstallers use it)
            if exe.endswith("regsvr32.exe"):
                self.assertEqual(uninstall_exe_blocked(exe), "")
            else:
                self.assertTrue(uninstall_exe_blocked(exe), exe)

    def test_regular_and_rundll32_allowed(self):
        self.assertEqual(uninstall_exe_blocked(r"C:\Program Files\App\unins000.exe"), "")
        self.assertEqual(uninstall_exe_blocked(r"C:\Windows\System32\rundll32.exe"), "")
        self.assertEqual(uninstall_exe_blocked(r"C:\Windows\System32\msiexec.exe"), "")

    def test_relative_path_blocked(self):
        self.assertTrue(uninstall_exe_blocked("uninstall.exe"))

    def test_temp_uninstaller_warns(self):
        temp = os.environ.get("TEMP", "")
        if not temp:
            self.skipTest("TEMP not set")
        self.assertTrue(uninstall_exe_warnings(os.path.join(temp, "un.exe")))


class LongPathTests(unittest.TestCase):
    def test_short_path_untouched(self):
        self.assertEqual(long_path(r"C:\Windows\notepad.exe"), r"C:\Windows\notepad.exe")

    def test_long_path_prefixed(self):
        p = "C:\\" + "x" * 300
        self.assertTrue(long_path(p).startswith("\\\\?\\"))

    def test_unc_converted(self):
        p = "\\\\server\\share\\" + "y" * 300
        self.assertTrue(long_path(p).startswith("\\\\?\\UNC\\server\\share\\"))


class PolicyTests(unittest.TestCase):
    def test_disk_root_files_protected(self):
        for p in (r"C:\pagefile.sys", r"C:\hiberfil.sys", r"C:\bootmgr", r"D:\swapfile.sys"):
            self.assertTrue(policy.is_protected_path(p)[0], p)

    def test_user_paths_allowed(self):
        ok, _ = policy.is_protected_path(r"C:\Users\someone\AppData\Local\Temp\x.txt")
        self.assertFalse(ok)

    def test_windows_subdirs_protected(self):
        for p in (r"C:\Windows\WinSxS\x", r"C:\Windows\System32\DriverStore\FileRepository\a",
                  r"C:\Windows\Boot\x", r"C:\Windows\Logs\x"):
            self.assertTrue(policy.is_protected_path(p)[0], p)


class PathGuardTests(unittest.TestCase):
    def test_rejects_system_target(self):
        with self.assertRaises(PathSecurityError):
            assert_safe_path(r"C:\Windows\System32\config\SAM", enforce_policy=True)

    def test_rejects_drive_root(self):
        with self.assertRaises(PathSecurityError):
            assert_safe_path("C:\\", enforce_policy=True)

    def test_rejects_device_namespace(self):
        with self.assertRaises(PathSecurityError):
            assert_safe_path(r"\\.\PhysicalDrive0", enforce_policy=True)


class PnputilParseTests(unittest.TestCase):
    EN = """Microsoft PnP Utility

Published Name:     oem12.inf
Original Name:      netrtl.inf
Provider Name:      Realtek
Class Name:         Net
Class GUID:         {4d36e972-e325-11ce-bfc1-08002be10318}
Driver Version:     01/02/2023 10.50.3112.881
Signer Name:        Microsoft Windows Hardware Compatibility Publisher
Attributes:         Boot Critical

Published Name:     oem13.inf
Original Name:      foo.inf
Provider Name:      Acme
Class Name:         System
Driver Version:     05/06/2024 1.2.3.4
"""

    ZH = """发布的名称 : oem12.inf
原始名称 : netrtl.inf
提供程序名称 : Realtek
类名 : Net
驱动程序版本 : 01/02/2023 10.50.3112.881
签名者姓名 : Microsoft Windows Hardware Compatibility Publisher
"""

    def test_english(self):
        pkgs = driverscope.parse_pnputil_drivers(self.EN)
        self.assertEqual(len(pkgs), 2)
        self.assertEqual(pkgs[0]["published_name"], "oem12.inf")
        self.assertEqual(pkgs[0]["provider"], "Realtek")
        self.assertTrue(pkgs[0]["boot_critical"])
        self.assertEqual(pkgs[1]["driver_version"], "05/06/2024 1.2.3.4")

    def test_chinese_labels(self):
        pkgs = driverscope.parse_pnputil_drivers(self.ZH)
        self.assertEqual(len(pkgs), 1)
        self.assertEqual(pkgs[0]["provider"], "Realtek")
        self.assertEqual(pkgs[0]["version_tuple"], [10, 50, 3112, 881])

    def test_folder_exact_and_prefix_match(self):
        sizes = {"oem1.inf": 10, "oem1.inf_abcd1234": 20, "oem10.inf_x": 30}
        folder, size = driverscope._folder_for("oem1.inf", sizes)
        self.assertEqual(size, 10)
        folder, size = driverscope._folder_for("oem10.inf", sizes)
        self.assertEqual(size, 30)
        folder, size = driverscope._folder_for("oem99.inf", sizes)
        self.assertEqual(size, 0)


class CapabilityTests(unittest.TestCase):
    def test_summary_shape_and_types(self):
        from clearsource.core import capabilities
        s = capabilities.summary()
        for key in ("windows_version", "python", "admin", "powershell", "appx", "system_restore",
                    "tasks_dir_readable", "long_paths", "console_codepage", "psutil"):
            self.assertIn(key, s)
        self.assertIsInstance(s["admin"], bool)
        self.assertIsInstance(s["long_paths"], bool)
        self.assertTrue(s["windows_version"].count(".") >= 1)
        # Cached probes must return the same object types on a second call.
        self.assertEqual(capabilities.summary(), s)


class DeadServicePolicyTests(unittest.TestCase):
    def test_live_or_critical_services_stay_protected(self):
        # Critical list, a live service (image exists), a subkey and a non-service path.
        for key in (r"HKLM\SYSTEM\CurrentControlSet\Services\RpcSs",
                    r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time",
                    r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters",
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"):
            self.assertFalse(policy.is_dead_service_key(key), key)
        self.assertTrue(policy.is_protected_registry(r"HKLM\SYSTEM\CurrentControlSet\Services\RpcSs")[0])
        self.assertTrue(policy.is_protected_registry(r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time")[0])
        self.assertTrue(policy.is_protected_registry(r"HKLM\SYSTEM")[0])


class CleanupTests(unittest.TestCase):
    """Vault-first cleanup of a dead Run value and a broken uninstall key."""

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory(prefix="cs-clean-")
        from clearsource.engines.vault import Vault
        self.vault = Vault(os.path.join(self._tmp.name, "vault"))
        self.key = r"HKCU\Software\ClearSourceCleanTest"
        self.sub = r"Software\ClearSourceCleanTest"
        import winreg
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.sub)
        except OSError:
            pass
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self.sub, 0, winreg.KEY_WRITE) as k:
            winreg.SetValueEx(k, "Dead", 0, winreg.REG_SZ, r"C:\no\such\app.exe")
            winreg.SetValueEx(k, "Alive", 0, winreg.REG_SZ, r"C:\Windows\notepad.exe")

    def tearDown(self):
        import winreg
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.sub)
        except OSError:
            pass
        self._tmp.cleanup()

    def _value(self, name):
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.sub) as k:
            try:
                return winreg.QueryValueEx(k, name)[0]
            except OSError:
                return None

    def test_run_value_removed_and_restored(self):
        from clearsource.engines import cleanup
        res = cleanup.apply([{"kind": "run_value", "key": self.key, "value_name": "Dead",
                              "view": "64", "label": "Dead"}], self.vault)
        self.assertEqual(res["errors"], [])
        self.assertIsNone(self._value("Dead"))
        self.assertEqual(self._value("Alive"), r"C:\Windows\notepad.exe")
        back = self.vault.restore(res["txn_id"])
        self.assertEqual(back["status"], "restored", back)
        self.assertEqual(self._value("Dead"), r"C:\no\such\app.exe")

    def test_uninstall_key_removed_and_restored(self):
        from clearsource.engines import cleanup
        res = cleanup.apply([{"kind": "uninstall_key", "key": self.key, "value_name": "",
                              "view": "64", "label": "Test"}], self.vault)
        self.assertEqual(res["errors"], [])
        import winreg
        with self.assertRaises(OSError):
            winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.sub)
        back = self.vault.restore(res["txn_id"])
        self.assertEqual(back["status"], "restored", back)
        self.assertEqual(self._value("Dead"), r"C:\no\such\app.exe")

    def test_protected_key_refused(self):
        from clearsource.engines import cleanup
        res = cleanup.apply([{"kind": "uninstall_key", "key": r"HKLM\SAM", "value_name": "",
                              "view": "64", "label": "SAM"}], self.vault)
        self.assertEqual(res["removed"], [])
        self.assertTrue(res["errors"])


if __name__ == "__main__":
    unittest.main()
