"""Starts the toolkit on macOS or Linux the way a person does, then uses it once and stops it.

    python3 Tests/unix_launcher_smoke.py

Runs the real launcher ("START HERE Mac.command" or "START HERE Linux.sh") from a copy in a
temporary folder with a space in its name. A small script stands in for the browser. The scan
is the real read-only scan of this computer. Exit code 0 passed, 1 failed, 3 not macOS or Linux.
"""
import http.client
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = ("hostname", "user")


def main():
    if platform.system() not in ("Darwin", "Linux"):
        print("SKIP this check is for macOS and Linux")
        return 3
    name = "START HERE Mac.command" if platform.system() == "Darwin" else "START HERE Linux.sh"
    failures = []

    def check(ok, text):
        print(f"  {'PASS' if ok else 'FAIL'}  {text}")
        if not ok:
            failures.append(text)

    with tempfile.TemporaryDirectory(prefix="PCST launcher ") as temp:
        folder = Path(temp) / "PC Security Toolkit"
        shutil.copytree(ROOT / "Engine", folder / "Engine")
        shutil.copy2(ROOT / name, folder / name)
        opened = Path(temp) / "opened.txt"
        browser = Path(temp) / "browser"
        browser.write_text(f"#!/bin/sh\nprintf '%s' \"$1\" > '{opened}'\n")
        browser.chmod(0o755)
        check(os.access(folder / name, os.X_OK), "the launcher can be started with a double-click (it is executable)")
        log = open(Path(temp) / "launcher output.txt", "w+")
        child = subprocess.Popen(["bash", str(folder / name)], cwd="/", stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 env=dict(os.environ, BROWSER=str(browser), PYTHONUNBUFFERED="1"))
        try:
            for _ in range(150):
                if opened.exists() and opened.read_text() or child.poll() is not None:
                    break
                time.sleep(0.1)
            url = opened.read_text() if opened.exists() else ""
            check(bool(re.fullmatch(r"http://127\.0\.0\.1:\d+/", url)), f"the browser is opened on this computer only ({url or 'not opened'})")
            if failures:
                log.seek(0)
                print(log.read()[-1500:])
                return 1
            port = int(url.rsplit(":", 1)[1].strip("/"))

            def ask(method, path, token=None, body=b"{}"):
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=90)
                headers = {"Content-Type": "application/json", "Origin": url[:-1]}
                if token:
                    headers["X-Toolkit-Token"] = token
                try:
                    connection.request(method, path, body=body if method == "POST" else None, headers=headers)
                    answer = connection.getresponse()
                    return answer.status, answer.read().decode("utf-8")
                finally:
                    connection.close()

            token = re.search(r'name="toolkit-token" content="([a-f0-9]+)"', ask("GET", "/")[1]).group(1)
            check(ask("GET", "/api/scan")[0] == 403, "a scan without the page's token is refused")
            status, text = ask("GET", "/api/scan", token)
            if status == 409:
                ask("POST", "/api/consent", token, b'{"authorized": true}')
                status, text = ask("GET", "/api/scan", token)
            check(status == 200, "the scan answers")
            scan = json.loads(text)
            print("  scan: " + json.dumps({k: v for k, v in scan.items() if k not in PRIVATE and not isinstance(v, list)})[:1500])
            expected = "macOS" if platform.system() == "Darwin" else "Linux"
            check(expected.lower() in str(scan.get("platform", "")).lower(), f"the platform is reported as {expected} ({scan.get('platform')})")
            for path in ("/api/family-save", "/api/run", "/api/recovery-action", "/api/disable-startup"):
                status, text = ask("POST", path, token)
                answer = json.loads(text)
                check(status >= 400 or not answer.get("ok"), f"{path} does not claim to work here")
            check(ask("POST", "/api/shutdown", token)[0] == 200, "Stop answers")
            try:
                check(child.wait(timeout=20) == 0, "the launcher ends after Stop")
            except subprocess.TimeoutExpired:
                check(False, "the launcher ends after Stop")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            log.close()
    print(f"{'FAIL' if failures else 'PASS'} launcher {name}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
