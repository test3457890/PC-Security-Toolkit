"""Regression tests for the macOS and Linux server (QA campaign, issue #64). Run on every system."""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from test_guest_boundary import toolkit

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "Engine/Mac and Linux Server.py"


class RunningServer(unittest.TestCase):
    def start(self, *extra, env=None):
        child = subprocess.Popen([sys.executable, "-u", str(SERVER), "--port", "0", *extra], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, **(env or {})))
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.wait, 10)
        self.addCleanup(child.kill)
        line = child.stdout.readline()
        return child, int(re.search(r":(\d+)/", line).group(1))

    def request(self, port, method, path, body=None, token=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            headers = {"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"}
            if token:
                headers["X-Toolkit-Token"] = token
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            return response.status, response.read().decode("utf-8")
        finally:
            connection.close()

    def test_stop_ends_the_program_while_a_browser_connection_is_open(self):
        child, port = self.start("--no-browser")
        idle = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.addCleanup(idle.close)
        page = self.request(port, "GET", "/")[1]
        token = re.search(r'name="toolkit-token" content="([a-f0-9]+)"', page).group(1)
        status, text = self.request(port, "POST", "/api/shutdown", "{}", token)
        self.assertEqual((status, json.loads(text)["ok"]), (200, True))
        child.wait(timeout=8)

    @unittest.skipIf(os.name == "nt", "uses a shell script as the browser")
    def test_a_browser_that_never_returns_does_not_block_the_server(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        browser = Path(folder.name) / "slow-browser"
        browser.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")
        browser.chmod(0o755)
        _, port = self.start(env={"BROWSER": str(browser)})
        started = time.monotonic()
        self.assertEqual(self.request(port, "GET", "/")[0], 200)
        self.assertLess(time.monotonic() - started, 8)


class ScanParts(unittest.TestCase):
    def test_a_folder_that_may_not_be_read_does_not_stop_the_scan(self):
        with patch.object(toolkit.os, "listdir", side_effect=PermissionError("closed")), \
                patch.object(toolkit.os.path, "isdir", return_value=True), \
                patch.object(toolkit, "run_cmd", return_value=""), patch.object(toolkit, "query_state", return_value=None):
            self.assertEqual(toolkit.large_downloads(), [])
            self.assertEqual(toolkit.risky_extensions([("Chrome", "~/x")]), [])
            for scan in (toolkit.invoke_mac_scan, toolkit.invoke_linux_scan):
                self.assertEqual(scan()["startupItems"], [])

    def test_no_score_when_no_protection_could_be_read(self):
        # Found in the Linux containers of the QA workflow: everything unknown, score 100.
        unknown = toolkit.result("qa", 100, [], {"firewall": None, "encryption": None}, [], [], [], [], [], None)
        known = toolkit.result("qa", 90, [], {"firewall": False, "encryption": None}, [], [], [], [], [], None)
        self.assertIsNone(unknown["score"])
        self.assertEqual(known["score"], 90)

    def test_a_download_that_disappears_is_skipped(self):
        with patch.object(toolkit, "list_folder", return_value=["gone.iso"]), \
                patch.object(toolkit.os.path, "isfile", return_value=True), \
                patch.object(toolkit.os.path, "getsize", side_effect=FileNotFoundError("gone")):
            self.assertEqual(toolkit.large_downloads(), [])

    def test_loopback_addresses(self):
        for address in ("127.0.0.1", "127.0.0.53%lo", "[::1]", "::1", "[::ffff:127.0.0.1]", "localhost"):
            self.assertTrue(toolkit.is_loopback(address), address)
        for address in ("*", "0.0.0.0", "[::]", "192.168.1.5", "[fe80::1%en0]", "[::ffff:10.0.0.1]"):
            self.assertFalse(toolkit.is_loopback(address), address)

    def test_ports_only_this_computer_can_reach_are_left_out(self):
        header = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
        listening = header + "a 1 u 3u IPv4 0x0 0t0 TCP 127.0.0.1:1 (LISTEN)\nb 1 u 3u IPv6 0x0 0t0 TCP [::1]:2 (LISTEN)\nc 1 u 3u IPv4 0x0 0t0 TCP *:3 (LISTEN)"
        outbound = header + "a 1 u 3u IPv6 0x0 0t0 TCP [::1]:5->[::1]:6 (ESTABLISHED)\nb 1 u 3u IPv4 0x0 0t0 TCP 10.0.0.2:5->203.0.113.7:443 (ESTABLISHED)"
        with patch.object(toolkit, "run_cmd", side_effect=[listening, outbound]):
            ports, remote = toolkit.lsof_ports()
        self.assertEqual([p["LocalPort"] for p in ports], [3])
        self.assertEqual([r["RemoteAddress"] for r in remote], ["203.0.113.7"])

        listening = 'LISTEN 0 1 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 1 [::ffff:127.0.0.1]:63342 *:*\nLISTEN 0 1 0.0.0.0:22 0.0.0.0:*'
        outbound = '0 0 [::1]:5 [::1]:6 users:(("a",pid=1,fd=1))\n0 0 10.0.0.2:5 203.0.113.7:443 users:(("b",pid=2,fd=1))'
        with patch.object(toolkit, "run_cmd", side_effect=[listening, outbound]):
            ports, remote = toolkit.ss_ports()
        self.assertEqual([p["LocalPort"] for p in ports], [22])
        self.assertEqual([r["Process"] for r in remote], ["b"])

    def test_stealth_mode_wording_of_old_and_new_macos(self):
        answers = {"Firewall stealth mode is on": True, "Firewall stealth mode is off": False,
                   "Stealth mode enabled": True, "Stealth mode disabled": False, "something new": None}
        for text, expected in answers.items():
            def run(command, **_):
                return subprocess.CompletedProcess(command, 0, text if "stealth" in command else "", "")
            with self.subTest(text), patch.object(toolkit.subprocess, "run", side_effect=run), \
                    patch.object(toolkit, "run_cmd", return_value=""):
                self.assertIs(toolkit.invoke_mac_scan()["controls"]["stealth"], expected)


if __name__ == "__main__":
    unittest.main()
