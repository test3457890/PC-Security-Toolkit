"""Simultaneous Guest and Owner servers on Windows: a Guest launch must never reopen an
Owner server (or an unlabelled older server), and the reverse. Only read-only routes are
called. Each server runs from a temporary copy so no logs land in the repository."""
import http.client
import os
from pathlib import Path
import queue
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@unittest.skipUnless(os.name == "nt", "Uses the Windows PowerShell server")
class ModeIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST modes ")
        self.folder = Path(self.temp.name) / "PC Security Toolkit"
        shutil.copytree(ROOT / "Engine", self.folder / "Engine")
        self.children = []

    def tearDown(self):
        for child, _ in self.children:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
        self.temp.cleanup()

    def launch(self, port, *extra):
        child = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(self.folder / "Engine/Toolkit Server.ps1"),
             "-NoBrowser", "-Port", str(port), *extra],
            cwd=self.temp.name, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace")
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(l) for l in child.stdout], daemon=True).start()
        self.children.append((child, lines))
        return child, lines

    def wait_for_url(self, child, lines, timeout=40):
        seen = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                line = lines.get(timeout=0.5)
            except queue.Empty:
                if child.poll() is not None:
                    break
                continue
            seen.append(line)
            match = re.search(r"URL: http://127\.0\.0\.1:(\d+)/", line)
            if match:
                return int(match.group(1)), seen
        self.fail("Server did not report a URL: " + "".join(seen))

    def get(self, port, path, token=""):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        connection.request("GET", path, headers={"X-Toolkit-Token": token, "Origin": f"http://127.0.0.1:{port}"})
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        connection.close()
        return result

    def session(self, port):
        status, headers, page = self.get(port, "/")
        self.assertEqual(status, 200)
        token = re.search(rb'name="toolkit-token" content="([a-f0-9]+)"', page).group(1).decode()
        status, _, body = self.get(port, "/api/session", token)
        self.assertEqual(status, 200)
        return headers.get("X-Toolkit-Mode"), body, token

    def wait_ready(self, port, timeout=40):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                return self.session(port)
            except (OSError, http.client.HTTPException):
                time.sleep(0.3)
        self.fail(f"No server on {port}")

    def test_guest_never_reopens_owner_and_both_run_side_by_side(self):
        port = free_port()
        owner, owner_lines = self.launch(port, "-Mode", "Owner")
        self.assertEqual(self.wait_for_url(owner, owner_lines)[0], port)
        mode, body, owner_token = self.wait_ready(port)
        self.assertEqual(mode, "owner")
        guest, guest_lines = self.launch(port)
        guest_port, seen = self.wait_for_url(guest, guest_lines)
        self.assertNotEqual(guest_port, port, "Guest must not reuse the Owner server")
        self.assertIn("used by a toolkit in owner mode", "".join(seen))
        self.assertIsNone(guest.poll(), "Guest started its own server")
        mode, body, guest_token = self.wait_ready(guest_port)
        self.assertEqual(mode, "guest")
        self.assertIn(b'"mode":"guest"', body)
        # The Guest server stays read-only while an Owner server runs next to it.
        connection = http.client.HTTPConnection("127.0.0.1", guest_port, timeout=20)
        connection.request("POST", "/api/privacy-open", body='{"what":"camera"}',
                           headers={"X-Toolkit-Token": guest_token, "Origin": f"http://127.0.0.1:{guest_port}",
                                    "Content-Type": "application/json"})
        self.assertEqual(connection.getresponse().status, 403)
        connection.close()
        # Tokens are per server: the Guest token does not unlock the Owner server.
        self.assertEqual(self.get(port, "/api/session", guest_token)[0], 403)
        mode, body, _ = self.session(port)
        self.assertEqual(mode, "owner")

    def test_owner_never_reopens_guest(self):
        port = free_port()
        guest, guest_lines = self.launch(port)
        self.wait_for_url(guest, guest_lines)
        self.assertEqual(self.wait_ready(port)[0], "guest")
        owner, owner_lines = self.launch(port, "-Mode", "Owner")
        owner_port, _ = self.wait_for_url(owner, owner_lines)
        self.assertNotEqual(owner_port, port)
        self.assertEqual(self.wait_ready(owner_port)[0], "owner")

    def test_same_mode_is_reopened_not_duplicated(self):
        port = free_port()
        first, first_lines = self.launch(port)
        self.wait_for_url(first, first_lines)
        self.wait_ready(port)
        second, second_lines = self.launch(port)
        second.wait(timeout=40)
        output = []
        while not second_lines.empty():
            output.append(second_lines.get())
        self.assertIn("already running in the same mode", "".join(output))
        self.assertEqual(second.returncode, 0)

    def test_unlabelled_server_on_port_is_not_reopened(self):
        # An older toolkit copy (no X-Toolkit-Mode header) or any other local page.
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        port = server.getsockname()[1]
        stop = threading.Event()

        def serve():
            server.settimeout(0.5)
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                except OSError:
                    continue
                with conn:
                    conn.recv(4096)
                    body = b'<meta name="toolkit-token" content="abc">PC Security Toolkit | Scan only'
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                                 + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            guest, guest_lines = self.launch(port)
            guest_port, _ = self.wait_for_url(guest, guest_lines)
            self.assertNotEqual(guest_port, port)
            self.assertEqual(self.wait_ready(guest_port)[0], "guest")
        finally:
            stop.set()
            server.close()


if __name__ == "__main__":
    unittest.main()
