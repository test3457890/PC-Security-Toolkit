"""Synthetic Android / Wear OS bug report inspector tests (no physical Android device required)."""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER = ROOT / "Engine" / "android_backup_info.py"


class SyntheticAndroidInspectorTests(unittest.TestCase):
    def _make_stix(self, directory: pathlib.Path) -> pathlib.Path:
        stix = {
            "type": "bundle",
            "id": "bundle--synthetic",
            "objects": [
                {"type": "indicator", "pattern": "[software:name = 'com.evil.syntheticstalker']"},
                {"type": "indicator", "pattern": "[domain-name:value = 'bad-c2.example']"},
            ],
        }
        p = directory / "ioc.stix2"
        p.write_text(json.dumps(stix), encoding="utf-8")
        return directory

    def _make_bugreport(self, path: pathlib.Path, *, model: str, version: str, patch: str, packages: list[str],
                        sideloaded: list[str] | None = None, accessibility: list[str] | None = None,
                        admins: list[str] | None = None, adb: bool = False) -> pathlib.Path:
        lines = [
            f"[ro.product.model]: [{model}]",
            f"[ro.build.version.release]: [{version}]",
            f"[ro.build.version.security_patch]: [{patch}]",
            f"adb_enabled={'1' if adb else '0'}",
        ]
        for pkg in packages:
            installer = "com.android.vending" if pkg not in (sideloaded or []) else "com.android.packageinstaller"
            lines.append(f"Package [{pkg}] (1234):")
            lines.append(f"  installerPackageName={installer}")
        if accessibility:
            lines.append("enabled_accessibility_services=" + ":".join(f"{a}/.Svc" for a in accessibility))
        for adm in (admins or []):
            lines.append(f"DeviceAdminInfo{{{adm}/.AdminReceiver}}")
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bugreport-synthetic.txt", "\n".join(lines))
        return path

    def test_clean_synthetic_android_bugreport(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            cfg = self._make_stix(t / "cfg" if (t / "cfg").mkdir() or True else t)
            zp = self._make_bugreport(
                t / "bugreport-pixel-clean.zip",
                model="Pixel 9 Pro",
                version="15",
                patch="2026-12-05",
                packages=["org.thoughtcrime.securesms", "com.brave.browser", "ch.protonmail.android"],
            )
            out = subprocess.check_output([sys.executable, "-I", str(HELPER), str(cfg), str(zp)], text=True)
            data = json.loads(out)
            self.assertTrue(data["ok"])
            self.assertEqual(data["iocCount"], 2)
            self.assertEqual(len(data["reports"]), 1)
            rep = data["reports"][0]
            self.assertEqual(rep["model"], "Pixel 9 Pro")
            self.assertEqual(rep["iocMatches"], [])
            self.assertFalse(rep["patchOutdated"])
            self.assertEqual(rep["sideloaded"], [])

    def test_threat_and_outdated_synthetic_android_bugreport(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            cfg_dir = t / "cfg"
            cfg_dir.mkdir()
            self._make_stix(cfg_dir)
            zp = self._make_bugreport(
                t / "bugreport-old-risky.zip",
                model="Galaxy S21",
                version="12",
                patch="2024-03-01",
                packages=["com.evil.syntheticstalker", "com.example.sideloaded"],
                sideloaded=["com.evil.syntheticstalker", "com.example.sideloaded"],
                accessibility=["com.evil.syntheticstalker"],
                admins=["com.evil.syntheticstalker"],
                adb=True,
            )
            out = subprocess.check_output([sys.executable, "-I", str(HELPER), str(cfg_dir), str(zp)], text=True)
            data = json.loads(out)
            rep = data["reports"][0]
            self.assertEqual(rep["iocMatches"], ["com.evil.syntheticstalker"])
            self.assertTrue(rep["patchOutdated"])
            self.assertIn("com.evil.syntheticstalker", rep["sideloaded"])
            self.assertIn("com.evil.syntheticstalker", rep["accessibilityApps"])
            self.assertIn("com.evil.syntheticstalker", rep["adminApps"])
            self.assertTrue(rep["usbDebugging"])
            self.assertGreaterEqual(len(rep["advisories"]), 4)


if __name__ == "__main__":
    unittest.main()
