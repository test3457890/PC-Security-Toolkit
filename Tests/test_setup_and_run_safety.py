"""Regression tests for the one-file installer and Verified Run (QA campaign, issue #64). Windows only.

The installer runs for real, but only in a temporary folder, from a local ZIP, with no shortcuts
and no launch. Verified Run runs without administrator rights on harmless one-line scripts.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SETUP = Path(os.environ.get("PCST_QA_SETUP") or ROOT / "Install-PC-Security-Toolkit.cmd")
ENGINE = Path(os.environ.get("PCST_QA_ENGINE") or ROOT / "Engine")
POWERSHELL = "powershell.exe"
REQUIRED = ["START HERE Windows.bat", "START HERE Owner Mode Windows.bat", "Engine/Toolkit Server.ps1",
            "Engine/Guest Policy.ps1", "Engine/Guest Dashboard.html", "Engine/Live Toolkit.html"]


@unittest.skipIf(os.name != "nt", "Windows only")
class WindowsCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="PCST setup test ", ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)


class OneFileInstaller(WindowsCase):
    def setUp(self):
        super().setUp()
        self.install = self.folder / "install"
        self.app = self.install / "app"

    def package(self, version, missing=None):
        target = self.folder / f"{version}.zip"
        with zipfile.ZipFile(target, "w") as archive:
            for name in REQUIRED:
                if name != missing:
                    archive.writestr(f"PC-Security-Toolkit-main/{name}", f"# {version}\n")
        return target

    def setup(self, package, *options):
        env = dict(os.environ, PCST_INSTALL_ROOT=str(self.install), PCST_SOURCE_ZIP_URL=package.as_uri(), PCST_SKIP_SHORTCUT="1")
        return subprocess.run(["cmd.exe", "/c", str(SETUP), "--no-launch", *options], env=env, capture_output=True,
                              text=True, errors="replace", timeout=90, stdin=subprocess.DEVNULL)

    def installed(self):
        file = self.app / "Engine/Toolkit Server.ps1"
        return file.read_text(encoding="utf-8").strip() if file.is_file() else None

    def add_data(self):
        for name in ("Reports/mine.html", "Config/settings.json", "Backups/PC/snapshot.json"):
            file = self.app / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("my data", encoding="utf-8")

    def assert_data_kept(self):
        for name in ("Reports/mine.html", "Config/settings.json", "Backups/PC/snapshot.json"):
            self.assertEqual((self.app / name).read_text(encoding="utf-8") if (self.app / name).is_file() else None, "my data", name)

    def test_install_then_update_keeps_data(self):
        self.assertEqual(self.setup(self.package("one")).returncode, 0)
        self.assertEqual(self.installed(), "# one")
        self.add_data()
        self.assertEqual(self.setup(self.package("two"), "--update").returncode, 0)
        self.assertEqual(self.installed(), "# two")
        self.assert_data_kept()
        self.assertEqual(list(self.install.glob("setup-*")), [])

    def test_damaged_package_leaves_the_old_version(self):
        self.setup(self.package("one"))
        self.add_data()
        result = self.setup(self.package("two", missing="Engine/Guest Policy.ps1"), "--update")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.installed(), "# one")
        self.assert_data_kept()

    def test_update_that_fails_halfway_puts_the_old_version_back(self):
        """Another program (a virus scanner, for example) holds a new file, so the last move fails."""
        self.setup(self.package("one"))
        self.add_data()
        package, held, stop = self.package("two"), [], threading.Event()

        def hold():
            while not stop.is_set():
                for file in self.install.glob("setup-*/unpacked/*/Engine/Live Toolkit.html"):
                    try:
                        held.append(open(file, "rb"))
                        return
                    except OSError:
                        pass
                time.sleep(0.002)

        thread = threading.Thread(target=hold)
        thread.start()
        try:
            result = self.setup(package, "--update")
        finally:
            stop.set()
            thread.join()
            [file.close() for file in held]
        self.assertTrue(held, "the test did not get hold of the new file")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.installed(), "# one")
        self.assert_data_kept()


class VerifiedRun(WindowsCase):
    def run_script(self, text, answer="RUN"):
        shown = self.folder / "script.ps1"
        data = text.encode("utf-8")
        shown.write_bytes(data)
        return subprocess.run([POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ENGINE / "Verified Run.ps1"), "-ScriptPath", str(shown),
                               "-Sha256", hashlib.sha256(data).hexdigest()], input=f"{answer}\n\n", capture_output=True, text=True, errors="replace", timeout=60)

    def ran(self, text, answer="RUN"):
        marker = self.folder / "ran.txt"
        marker.unlink(missing_ok=True)
        self.run_script(text.replace("MARK", f"Set-Content -LiteralPath '{marker}' -Value 1"), answer)
        return marker.exists()

    def test_runs_only_after_run_is_typed(self):
        self.assertTrue(self.ran("# hello \U0001f600\r\nMARK\n"))
        self.assertFalse(self.ran("MARK", answer="yes"))

    def test_text_that_the_window_cannot_show_truthfully_is_refused(self):
        for name, hidden in {"escape": "\x1b[8m", "backspace": "\b\b\b", "lone return": "# a\rb", "right to left": "\u202e", "isolate": "\u2066", "null": "\x00"}.items():
            with self.subTest(name):
                self.assertFalse(self.ran(f"# {hidden}\nMARK"))


if __name__ == "__main__":
    unittest.main()
