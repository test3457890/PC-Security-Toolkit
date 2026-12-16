"""Owner-mode Windows integrations on a disposable runner (PCST_DISPOSABLE_WINDOWS=1 only).

* Watch Mode camera/microphone detection, driven by a synthetic CapabilityAccessManager
  consent entry (the same registry data Windows writes when an app uses the camera). No
  camera or microphone hardware is used; real devices are not tested here.
* Owner-mode settings shortcuts (camera, microphone, location, firewall, Windows Security)
  through the real local server and Windows' own URI handlers. This proves only that the
  server accepted the request and Windows' launch call returned without an error. It does
  NOT prove that a settings window appeared: the runner is a non-interactive Windows Server
  session and no window is observed.
"""
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
DISPOSABLE = os.name == "nt" and os.environ.get("PCST_DISPOSABLE_WINDOWS") == "1"
CONSENT = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
FAKE_APP = r"C:#PCST#synthetic-camera-test.exe"


# Windows PowerShell started from a PowerShell 7 parent inherits a module path that
# breaks Get-Acl and Get-AuthenticodeSignature; let powershell.exe build its own.
def clean_env(env=None):
    env = dict(os.environ if env is None else env)
    # Windows environment keys are case-insensitive (os.environ upper-cases them).
    return {k: v for k, v in env.items() if k.upper() != "PSMODULEPATH"}


def ps(command, timeout=120):
    return subprocess.run(["powershell.exe", "-NoProfile", "-Command", command], env=clean_env(), text=True,
                          capture_output=True, timeout=timeout)


@unittest.skipUnless(DISPOSABLE, "Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)")
class WatchModeCameraMicrophoneTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST watch ")
        self.folder = Path(self.temp.name) / "Toolkit"
        shutil.copytree(ROOT / "Engine", self.folder / "Engine")

    def tearDown(self):
        for device in ("webcam", "microphone"):
            ps(f"Remove-Item -LiteralPath '{CONSENT}\\{device}\\NonPackaged\\{FAKE_APP}' -Recurse -Force -ErrorAction SilentlyContinue")
        self.temp.cleanup()

    def set_usage(self, device, in_use):
        now = "[DateTime]::UtcNow.ToFileTimeUtc()"
        stop = "0" if in_use else now
        out = ps(f"""$k = '{CONSENT}\\{device}\\NonPackaged\\{FAKE_APP}'
            New-Item -Path $k -Force | Out-Null
            New-ItemProperty -LiteralPath $k -Name LastUsedTimeStart -PropertyType QWord -Value ([int64]({now} - 600000000)) -Force | Out-Null
            New-ItemProperty -LiteralPath $k -Name LastUsedTimeStop -PropertyType QWord -Value ([int64]{stop}) -Force | Out-Null""")
        self.assertEqual(out.returncode, 0, out.stderr)

    def watch_once(self):
        out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                              str(self.folder / "Engine/Watch Mode.ps1"), "-Once", "-Json"],
                             env=clean_env(), text=True, capture_output=True, timeout=180)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        start = out.stdout.index("{")
        return json.loads(out.stdout[start:])

    def test_camera_and_microphone_in_use_are_reported_then_cleared(self):
        self.set_usage("webcam", True)
        self.set_usage("microphone", True)
        digest = self.watch_once()
        in_use = [line for line in digest.get("CameraMic", []) if "synthetic-camera-test" in line]
        print("Watch Mode CameraMic:", in_use)
        self.assertTrue(any(line.startswith("Camera in use by") for line in in_use), digest.get("CameraMic"))
        self.assertTrue(any(line.startswith("Microphone in use by") for line in in_use), digest.get("CameraMic"))
        self.set_usage("webcam", False)
        self.set_usage("microphone", False)
        digest = self.watch_once()
        self.assertFalse([line for line in digest.get("CameraMic", []) if "synthetic-camera-test" in line])


@unittest.skipUnless(DISPOSABLE, "Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)")
class OwnerSettingsShortcutTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST owner shortcuts ")
        self.folder = Path(self.temp.name) / "PC Security Toolkit"
        shutil.copytree(ROOT / "Engine", self.folder / "Engine")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.child = subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                                       str(self.folder / "Engine/Toolkit Server.ps1"), "-NoBrowser", "-Port", str(self.port),
                                       "-Mode", "Owner"], cwd=self.temp.name, env=clean_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 30
        while True:
            try:
                status, page = self.request("/")
                break
            except (OSError, http.client.HTTPException):
                if self.child.poll() is not None or time.monotonic() > deadline:
                    self.fail("Owner server did not start")
                time.sleep(0.2)
        self.assertEqual(status, 200)
        self.token = re.search(rb'name="toolkit-token" content="([a-f0-9]+)"', page).group(1).decode()

    def tearDown(self):
        try:
            self.request("/api/shutdown", "{}")
            self.child.communicate(timeout=10)
        except Exception:
            self.child.kill()
            self.child.communicate(timeout=10)
        for name in ("SystemSettings", "WindowsSecurity", "SecHealthUI"):
            ps(f"Get-Process -Name {name} -ErrorAction SilentlyContinue | Stop-Process -Force")
        self.temp.cleanup()

    def request(self, path, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {"X-Toolkit-Token": getattr(self, "token", ""), "Origin": f"http://127.0.0.1:{self.port}",
                   "Content-Type": "application/json"}
        connection.request("GET" if body is None else "POST", path, body=body, headers=headers)
        response = connection.getresponse()
        status, data = response.status, response.read()
        connection.close()
        return status, data

    def test_privacy_and_security_shortcut_requests_are_accepted(self):
        results = {}
        for target in ("camera", "microphone", "location", "firewall", "security"):
            status, data = self.request("/api/privacy-open", json.dumps({"what": target}))
            body = json.loads(data)
            results[target] = (status, body.get("ok"), body.get("launch"), body.get("windowVerified"), body.get("message", ""))
        print("Owner shortcut API responses (launch requests, not verified windows):", json.dumps(results))
        for target, (status, ok, launch, verified, message) in results.items():
            self.assertEqual((status, ok, launch), (200, True, "requested"), f"{target}: {results[target]}")
            # The API must never claim that a window was verified or opened.
            self.assertIs(verified, False, target)
            self.assertIn("cannot confirm", message, target)
            self.assertNotRegex(message.lower(), r"\b(was|were|has been|have been|is|successfully) opened\b", target)


if __name__ == "__main__":
    unittest.main()
