"""Owner Mode (full v3.1 toolkit) on Windows: it must be opt-in, keep the same request
checks as Guest Mode, and never weaken Guest Mode. Nothing here runs a fix or opens the
RUN window: only read-only routes are called. Runs on Windows only."""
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


@unittest.skipUnless(os.name == "nt", "Owner Mode uses the Windows PowerShell server")
class OwnerModeTests(unittest.TestCase):
    def setUp(self):
        # Work on a copy so Owner Mode's logs and settings never land in the repository.
        self.temp = tempfile.TemporaryDirectory(prefix="Owner mode é ")
        self.folder = Path(self.temp.name) / "PC Security Toolkit"
        shutil.copytree(ROOT / "Engine", self.folder / "Engine")
        self.child = None

    def tearDown(self):
        if self.child is not None:
            if self.child.poll() is None:
                self.child.terminate()
            try:
                self.child.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.communicate(timeout=10)
        self.temp.cleanup()

    def start(self, *extra):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                   str(self.folder / "Engine/Toolkit Server.ps1"), "-NoBrowser", "-Port", str(port), *extra]
        self.child = subprocess.Popen(command, cwd=self.temp.name, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 30
        while True:
            try:
                status, page = self.request(port, "/")
                break
            except (OSError, http.client.HTTPException):
                if self.child.poll() is not None:
                    output, errors = self.child.communicate(timeout=3)
                    self.fail(f"Server exited during startup: {output!r} {errors!r}")
                if time.monotonic() >= deadline:
                    self.fail("Server did not start within 30 seconds")
                time.sleep(0.2)
        self.assertEqual(status, 200)
        token = re.search(rb'name="toolkit-token" content="([a-f0-9]+)"', page).group(1).decode()
        return port, token, page

    def request(self, port, path, token="", body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        sent = {"X-Toolkit-Token": token, "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"}
        sent.update(headers or {})
        sent = {k: v for k, v in sent.items() if v is not None}
        connection.request("GET" if body is None else "POST", path, body=body, headers=sent)
        response = connection.getresponse()
        status, data = response.status, response.read()
        connection.close()
        return status, data

    def stop(self, port, token):
        self.assertEqual(self.request(port, "/api/shutdown", token, "{}")[0], 200)
        self.child.communicate(timeout=10)
        self.assertEqual(self.child.returncode, 0)

    def test_guest_is_still_the_default_even_with_the_full_toolkit_present(self):
        port, token, page = self.start()
        self.assertIn(b"Three separate USB roles", page)
        self.assertEqual(self.request(port, "/api/execute", token, '{"script":"never run this"}')[0], 403)
        self.assertEqual(self.request(port, "/api/my-scripts", token)[0], 403)
        self.assertEqual(self.request(port, "/api/privacy-open", token, '{"what":"camera"}')[0], 403)
        self.assertEqual(json.loads(self.request(port, "/api/session", token)[1])["mode"], "guest")
        self.stop(port, token)
        self.assertFalse((self.folder / "Logs").exists(), "Guest Mode must not create logs")
        self.assertFalse((self.folder / "Config").exists(), "Guest Mode must not create settings")

    def test_owner_mode_serves_full_toolkit_with_same_request_checks(self):
        port, token, page = self.start("-Mode", "Owner")
        self.assertIn(b"Ask the Advisor", page)
        self.assertNotIn(b"Three separate USB roles", page)
        self.assertNotIn(b"%%TOOLKIT-TOKEN%%", page)
        session = json.loads(self.request(port, "/api/session", token)[1])
        self.assertEqual((session["mode"], session["modification"], session["verifiedRun"]), ("owner", True, True))
        # Safe negative cases: never start a Windows settings page or other tool in CI.
        self.assertEqual(self.request(port, "/api/privacy-open", token)[0], 405)
        self.assertEqual(self.request(port, "/api/privacy-open", token, '{"what":"unknown"}')[0], 400)
        self.assertEqual(self.request(port, "/api/privacy-open", token, '{"what":"camera","extra":true}')[0], 400)
        # Read-only Owner routes work.
        status, data = self.request(port, "/api/my-scripts", token)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(data)["ok"])
        self.assertEqual(self.request(port, "/api/ai-settings", token)[0], 200)
        # Regression: a route variable named like the -Mode parameter must not clash with it.
        status, data = self.request(port, "/api/ai-settings", token, '{"mode":"rules","provider":"anthropic"}')
        self.assertEqual(status, 200, data)
        self.assertTrue(json.loads(data)["ok"])
        # Same protections as Guest Mode.
        self.assertEqual(self.request(port, "/api/session", "wrong")[0], 403)
        self.assertEqual(self.request(port, "/api/session", token, headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.request(port, "/api/session", token, headers={"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.request(port, "/api/session", token, headers={"Origin": "null"})[0], 403)
        self.assertEqual(self.request(port, "/api/my-scripts", token, '{"modules":[],"presets":[]}', {"Origin": None})[0], 403)
        self.assertEqual(self.request(port, "/api/my-scripts", token, '{}', {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.request(port, "/api/my-scripts", token, '[]')[0], 400)
        self.assertEqual(self.request(port, "/api/my-scripts", token, '{')[0], 400)
        # A foreign page cannot ask Owner Mode to run anything.
        self.assertEqual(self.request(port, "/api/execute", token, '{"script":"never run this"}',
                                      {"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.request(port, "/api/execute", "wrong", '{"script":"never run this"}')[0], 403)
        self.stop(port, token)

    def test_owner_mode_needs_the_full_dashboard(self):
        (self.folder / "Engine/Live Toolkit.html").unlink()
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                   str(self.folder / "Engine/Toolkit Server.ps1"), "-NoBrowser", "-Port", "18766", "-Mode", "Owner"]
        result = subprocess.run(command, cwd=self.temp.name, capture_output=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Live Toolkit.html", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
