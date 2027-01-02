"""Start the real Owner or Guest server from a temporary copy, with every command that could
change the PC, open a window or use the network replaced by Tests/Owner Mock Layer.ps1.

Used by the regression tests and the monkey tester. Nothing here needs administrator rights.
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

ROOT = Path(__file__).resolve().parents[1]
MOCK = ROOT / "Tests/Owner Mock Layer.ps1"


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class WindowsServer:
    """with WindowsServer() as s: s.post('/api/...', {...})"""

    def __init__(self, mode="Owner", shell="powershell.exe", flags=None, engine=None):
        self.mode, self.shell, self.initial, self.engine = mode, shell, dict(flags or {}), Path(engine or os.environ.get("PCST_QA_ENGINE") or ROOT / "Engine")
        self.child = None

    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST QA ", ignore_cleanup_errors=True)
        try:
            self.root = Path(self.temp.name).resolve()
            (self.root / "qa-sandbox.marker").write_text("temporary test copy", encoding="utf-8")
            self.folder = self.root / "PC Security Toolkit"
            shutil.copytree(self.engine, self.folder / "Engine")
            mock = self.folder / "Engine/Owner Mock Layer.ps1"
            shutil.copy(MOCK, mock)
            # Loaded after every function of the server and just before the first request.
            server = self.folder / "Engine/Toolkit Server.ps1"
            text = server.read_text(encoding="utf-8-sig")
            marker = "$script:clock = [Diagnostics.Stopwatch]::StartNew()"
            if text.count(marker) != 1:
                raise RuntimeError("the request loop marker moved; update qa_harness.py")
            server.write_text(text.replace(marker, ". (Join-Path $PSScriptRoot 'Owner Mock Layer.ps1')\n" + marker), encoding="utf-8-sig")
            self.home = self.root / "Home"
            for name in ("Downloads", "AppData/Local/Temp", "AppData/Roaming"):
                (self.home / name).mkdir(parents=True)
            self.flags(**self.initial)
            self.start()
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        self.kill()
        self.temp.cleanup()

    def start(self):
        local = self.home / "AppData/Local"
        env = dict(os.environ, PCST_QA_ROOT=str(self.root), USERPROFILE=str(self.home), LOCALAPPDATA=str(local),
                   APPDATA=str(self.home / "AppData/Roaming"), TEMP=str(local / "Temp"), TMP=str(local / "Temp"))
        env.pop("PCST_DISPOSABLE_WINDOWS", None)
        self.port = free_port()
        self.output = open(self.root / "server output.txt", "ab")
        self.child = subprocess.Popen(
            [self.shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
             str(self.folder / "Engine/Toolkit Server.ps1"), "-NoBrowser", "-Port", str(self.port), "-Mode", self.mode],
            cwd=self.root, env=env, stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output)
        deadline = time.monotonic() + 60
        while True:
            try:
                status, page = self.raw("GET", "/", token=None)
                break
            except (OSError, http.client.HTTPException):
                if self.child.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("server did not start: " + (self.root / "server output.txt").read_text(errors="replace")[-1500:])
                time.sleep(0.2)
        if status != 200:
            raise RuntimeError(f"start page returned {status}")
        self.page = page.decode("utf-8")
        self.token = re.search(r'name="toolkit-token" content="([a-f0-9]+)"', self.page).group(1)

    def kill(self):
        if self.child is not None and self.child.poll() is None:
            self.child.kill()
            self.child.wait(timeout=10)
        if self.child is not None:
            self.output.close()
        self.child = None

    def alive(self):
        return self.child is not None and self.child.poll() is None

    def flags(self, **values):
        (self.root / "flags.json").write_text(json.dumps(values), encoding="utf-8")

    def calls(self, name=None):
        path = self.root / "calls.jsonl"
        if not path.exists():
            return []
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
        return [row["detail"] for row in rows if row["call"] == name] if name else rows

    def raw(self, method, path, body=None, token="", headers=None, timeout=120):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        sent = {"Origin": f"http://127.0.0.1:{self.port}", "Content-Type": "application/json"}
        if token is not None:
            sent["X-Toolkit-Token"] = token or self.token
        sent.update(headers or {})
        try:
            connection.request(method, path, body=body, headers={k: v for k, v in sent.items() if v is not None})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def get(self, path):
        status, data = self.raw("GET", path)
        return status, json.loads(data)

    def post(self, path, value=None):
        status, data = self.raw("POST", path, json.dumps(value if value is not None else {}))
        return status, json.loads(data)
