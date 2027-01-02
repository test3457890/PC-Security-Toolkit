"""Monkey tester for the local servers: random, repeatable requests and faults.

    python Tests/monkey_api.py --target owner --seed 64 --steps 400
    python Tests/monkey_api.py --target guest
    python Tests/monkey_api.py --target unix          (the macOS and Linux server, on any system)

The owner and guest targets run a temporary copy behind qa_harness, where programs, registry
writes and network calls are recorded and not run. The unix target starts the real scan-only
server, which has no change routes.

The same seed and steps give the same actions. A failure prints the seed, the step and the last
actions, and saves them with the server log in the --out folder. Exit code 1 means a failure.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from qa_harness import ROOT, WindowsServer, free_port

SLOW = 45  # seconds one answer may take
STATUS = {200, 400, 403, 404, 405, 409, 413, 415, 500}
GUEST_ROUTES = ["/api/session", "/api/consent", "/api/scan", "/api/ping"]
SNAPSHOT = {"score": 70, "hostname": "QA", "findings": [{"severity": "HIGH", "title": "x", "fix": "y"}], "controls": {"firewall": None},
            "wifi": {"connected": True, "auth": "Open", "ssid": "QA's <net>"}, "startupItems": [], "listeningPorts": [], "outboundConns": []}
NETWORK = {"ProfileName": "QA", "Category": "Private", "InterfaceIndex": 1, "GatewayIp": "192.168.77.1",
           "GatewayMac": "02-00-00-00-00-01", "Key": "QA|020000000001"}
ODD = ["", " ", "*", "?", "..", "..\\..\\x", "C:\\Windows\\System32", "/etc/passwd", "'; 'x", "\"; exit", "$(1)", "`n", "%00", "\x00", "\x1b[31m",
       "<img src=x onerror=alert(1)>", "\u202e\U0001f600", "\ud800", "A" * 5000, "null", "-1", "999999999999", "1e999", "CON", "a b.json", "name [x64]"]
VALUES = {"pin": ["1234", "2468", "12", "abcd", "123456789"], "port": [1, 80, 65535, 0, 65536, "22", "x"], "ip": ["192.168.77.9", "127.0.0.1", "300.1.1.1"],
          "browser": ["Edge", "Chrome", "Firefox"], "id": ["a" * 32, "abc123", "nord", "proton", "mullvad"], "theme": ["graphite", "aero", "<b>"],
          "what": ["security", "reports", "logs", "camera", "firewall", "nothing"], "mode": ["ai", "rules"], "provider": ["ollama", "custom", "anthropic"],
          "customBase": ["https://a.example/v1", "http://127.0.0.1:9/v1", "http://evil.example"], "apiKey": ["test-key-value", "x y"],
          "consent": [True, False], "authorized": [True, False, "yes"], "action": ["Restore", "Menu", "Format", "pair"], "tool": ["hitmanpro", "malwarebytes", "x"],
          "settings": [{"kids": []}, None, "x"], "script": ["Write-Host qa", ""], "html": ["<p>qa</p>", "x" * 70000], "days": [7, 30, "x"], "deep": [True, False],
          "schedules": [[], [{"label": "x"}], "x"], "groups": [[{"name": "g", "hosts": ["localhost"]}], []], "name": ["Updater", "*"], "label": ["qa", "'\"`"]}


class Failure(Exception):
    pass


class UnixServer:
    """The macOS and Linux server as it is, with the few methods the monkey needs."""
    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST monkey ", ignore_cleanup_errors=True)
        self.root = Path(self.temp.name)
        self.folder = self.root / "PC Security Toolkit"
        shutil.copytree(ROOT / "Engine", self.folder / "Engine")
        self.before = self.listing()
        self.start()
        return self

    def __exit__(self, *_):
        self.kill()
        self.temp.cleanup()

    def listing(self):
        return sorted(str(p.relative_to(self.folder)) for p in self.folder.rglob("*") if "__pycache__" not in p.parts)

    def start(self):
        self.port = free_port()
        self.log = open(self.root / "server output.txt", "ab")
        self.child = subprocess.Popen([sys.executable, "-B", str(self.folder / "Engine/Mac and Linux Server.py"), "--no-browser", "--port", str(self.port)],
                                      stdout=self.log, stderr=self.log)
        for _ in range(150):
            try:
                page = self.raw("GET", "/", token=None)[1].decode("utf-8")
                break
            except (OSError, http.client.HTTPException):
                time.sleep(0.1)
        else:
            raise Failure("the server did not start")
        self.token = re.search(r'name="toolkit-token" content="([a-f0-9]+)"', page).group(1)

    def kill(self):
        if self.child and self.child.poll() is None:
            self.child.kill()
            self.child.wait(timeout=10)
        self.log.close()
        self.child = None

    def alive(self):
        return self.child is not None and self.child.poll() is None

    def flags(self, **_):
        pass

    def calls(self, name=None):
        return []

    raw = WindowsServer.raw


def read_routes(target):
    """Every route and the body fields its code reads, taken from the source so new routes are covered."""
    if target == "unix":
        source = (ROOT / "Engine/Mac and Linux Server.py").read_text(encoding="utf-8")
        return {path: ["authorized", "what", "file", "html", "theme", "message"] for path in set(re.findall(r'"(/api/[a-z-]+)"', source))}
    source = (ROOT / "Engine/Toolkit Server.ps1").read_text(encoding="utf-8-sig")
    marks = list(re.finditer(r"^ {16}'(/api/[a-z-]+)' \{", source, re.M))
    routes = {}
    for number, mark in enumerate(marks):
        end = marks[number + 1].start() if number + 1 < len(marks) else len(source)
        routes[mark.group(1)] = sorted(set(re.findall(r"\$body\.(\w+)", source[mark.start():end])))
    return routes


class Monkey:
    def __init__(self, target, seed, steps, seconds, out):
        self.target, self.seed, self.steps, self.seconds, self.out = target, seed, steps, seconds, out
        self.random = random.Random(seed)
        self.routes = read_routes(target)
        self.history, self.slowest, self.statuses, self.server_errors = [], (0, ""), {}, 0
        self.flags = {}

    # ------------------------------------------------------------- random input
    def value(self, field=None):
        pick = self.random.random()
        if field in VALUES and pick < 0.6:
            return self.random.choice(VALUES[field])
        if pick < 0.85:
            return self.random.choice(ODD)
        return self.random.choice([None, True, 0, -1, 2 ** 40, 1.5, [], {}, [[]], {"a": {"b": [None]}}, ["x"] * 50])

    def body(self, path):
        pick = self.random.random()
        if pick < 0.08:
            return self.random.choice([b"", b"{", b"[]", b"null", b'"x"', b"\xff\xfe", b"{}" * 3, b"[" * 200, b'{"a":' * 60])
        fields = self.routes.get(path) or []
        chosen = {field: self.value(field) for field in fields if self.random.random() < 0.8}
        if self.random.random() < 0.1:
            chosen[self.random.choice(["__proto__", "x", "PIN"])] = self.value()
        return json.dumps(chosen).encode("ascii")

    def request(self):
        path = self.random.choice(sorted(self.routes))
        if self.target == "guest" and self.random.random() < 0.5:
            path = self.random.choice(GUEST_ROUTES)  # most other routes only give 403 in Guest Mode
        if path == "/api/shutdown":
            path = "/api/session"  # stopping is its own action
        method = "GET" if self.random.random() < 0.3 else "POST"
        headers = {}
        pick = self.random.random()
        if pick < 0.04:
            method = self.random.choice(["PUT", "DELETE", "HEAD", "OPTIONS"])
        elif pick < 0.07:
            headers = {"X-Toolkit-Token": self.random.choice(["", "wrong", "0" * 64])}
        elif pick < 0.10:
            headers = {"Origin": self.random.choice(["https://evil.example", "null"])}
        elif pick < 0.12:
            headers = {"Content-Type": "text/plain"}
        elif pick < 0.14:
            path = self.random.choice(["/", "/../x", "/api/", "/api/none", "/Engine/Recovery.ps1", "/%2e%2e/x", "/api/scan?x=1"])
        return {"do": "request", "method": method, "path": path, "body": None if method == "GET" else self.body(path).decode("latin-1"), "headers": headers}

    def plan(self):
        """The next action. Uses only the seeded generator, so a seed always gives the same list."""
        pick = self.random.random()
        if pick < 0.80:
            return self.request()
        if pick < 0.86:
            return {"do": "together", "requests": [self.request() for _ in range(self.random.randint(3, 8))]}
        if pick < 0.90:
            return {"do": "drop", "request": self.request(), "keep": self.random.randint(0, 90)}
        if pick < 0.91:
            return {"do": "restart", "how": self.random.choice(["shutdown", "kill"])}
        if self.target != "owner":
            return self.request()
        if pick < 0.97:
            return {"do": "faults", "flags": {name: True for name in ("launchFails", "snapshotFails", "childFails", "runRemoveFails") if self.random.random() < 0.4}}
        return {"do": "damage", "file": self.random.choice(["family settings.json", "settings.json", "ai settings.json", "my scripts.json"]),
                "content": self.random.choice(["", "{", "[1]", "null", "\x00" * 20, None])}

    # ------------------------------------------------------------- checks
    def check(self, action, status, data, seconds, calls_before):
        where = f"{action['method']} {action['path']}"
        self.statuses[status] = self.statuses.get(status, 0) + 1
        if seconds > self.slowest[0]:
            self.slowest = (round(seconds, 2), where)
        # 501 is how Python's own web server answers a method the program does not have.
        if status not in STATUS and not (status == 501 and self.target == "unix" and action["method"] not in ("GET", "POST")):
            raise Failure(f"{where} gave the unexpected status {status}")
        if seconds > SLOW:
            raise Failure(f"{where} took {seconds:.0f} seconds")
        if status == 500:
            self.server_errors += 1
            if b"Mocked" not in data:  # a fault the monkey put in itself is reported, not hidden
                raise Failure(f"{where} failed inside the server: {data[:300]!r}")
        if status == 501 or action["method"] == "HEAD" or action["path"] in ("/",) or not action["path"].startswith("/api/") or not data:
            return
        try:
            answer = json.loads(data)
        except ValueError:
            raise Failure(f"{where} did not answer with JSON: {data[:200]!r}")
        if self.server.token in data.decode("utf-8", "replace"):
            raise Failure(f"{where} sent the session token back")
        if isinstance(answer, dict) and answer.get("ok") is False and not any(answer.get(key) for key in ("message", "output", "answer", "text")):
            raise Failure(f"{where} failed without saying why")
        if status == 200 and action["headers"] and not (action["method"] == "GET" and "Content-Type" in action["headers"]):
            raise Failure(f"{where} accepted the headers {action['headers']}")
        if isinstance(answer, dict) and answer.get("ok") is True and self.flags.get("launchFails"):
            new = self.server.calls()[calls_before:]
            # The bug report is saved either way; only showing its folder can fail.
            if any(call["call"] == "Start-Process" for call in new) and action["path"] != "/api/diagnostic-bundle":
                raise Failure(f"{where} reported success although Windows refused to start the program: {answer}")

    def check_calls(self):
        for call in self.server.calls():
            if call["call"].startswith("REFUSED"):
                raise Failure(f"tried to change a file outside the test folder: {call}")
            detail = call["detail"]
            if call["call"] == "Start-Process" and detail.get("verb") == "RunAs" and detail.get("script"):
                # Only the read-only hack check may run without saving an undo snapshot first.
                if "if (-not $toolkitSnapshotOk)" not in detail["script"] and '-Label "Was I hacked check"' not in detail["args"]:
                    raise Failure(f"an elevated change had no snapshot first: {detail['script'][:300]}")
        if self.target == "guest" and self.server.calls():
            raise Failure(f"Guest Mode reached a command it must not use: {self.server.calls()[:3]}")

    # ------------------------------------------------------------- actions
    def send(self, action):
        before = len(self.server.calls()) if self.flags.get("launchFails") else 0
        started = time.monotonic()
        body = action["body"]
        try:
            status, data = self.server.raw(action["method"], action["path"], body.encode("latin-1") if body is not None else None,
                                           headers=action["headers"], timeout=SLOW + 30)
        except ConnectionError:
            # Both servers refuse an oversized body without reading it, which can close the connection first.
            if body is not None and len(body) > 4096 and self.server.alive():
                self.statuses["refused"] = self.statuses.get("refused", 0) + 1
                return
            raise
        self.check(action, status, data, time.monotonic() - started, before)

    def run_action(self, action):
        kind = action["do"]
        if kind == "request":
            self.send(action)
        elif kind == "together":
            errors = []

            def one(item):
                try:
                    self.send(item)
                except Exception as error:  # handed to the main thread
                    errors.append(error)
            flags, self.flags = self.flags, {}
            threads = [threading.Thread(target=one, args=(item,)) for item in action["requests"]]
            [thread.start() for thread in threads]
            [thread.join() for thread in threads]
            self.flags = flags
            if errors:
                raise errors[0]
        elif kind == "drop":  # the browser goes away halfway through
            item = action["request"]
            body = (item["body"] or "").encode("latin-1")
            head = (f"{item['method']} {item['path']} HTTP/1.1\r\nHost: 127.0.0.1:{self.server.port}\r\nX-Toolkit-Token: {self.server.token}\r\n"
                    f"Origin: http://127.0.0.1:{self.server.port}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n")
            data = head.encode("latin-1") + body
            with socket.create_connection(("127.0.0.1", self.server.port), timeout=10) as connection:
                connection.sendall(data[:len(data) * action["keep"] // 100])
        elif kind == "restart":
            if action["how"] == "shutdown":
                status, _ = self.server.raw("POST", "/api/shutdown", b"{}")
                if status != 200:
                    raise Failure(f"shutdown answered {status}")
                try:
                    self.server.child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    raise Failure("the server was still running 15 seconds after it said it stopped")
            self.server.kill()
            self.server.start()
        elif kind == "faults":
            self.flags = action["flags"]
            self.server.flags(**self.base_flags, **self.flags)
        elif kind == "damage":
            file = self.server.folder / "Config" / action["file"]
            file.parent.mkdir(exist_ok=True)
            file.unlink(missing_ok=True)
            if action["content"] is not None:
                file.write_text(action["content"], encoding="utf-8")
        if not self.server.alive():
            raise Failure("the server stopped by itself")

    def run(self):
        started = time.monotonic()
        # Fakes that stay on for the whole run, so a step is quick and never reads this PC.
        self.base_flags = {"fakeScan": SNAPSHOT, "network": NETWORK, "runValues": ["Updater"],
                           "ollamaTags": {"models": [{"name": "gemma3:1b"}, {"name": "x:cloud"}]}} if self.target == "owner" else {}
        opener = UnixServer() if self.target == "unix" else WindowsServer(
            mode=self.target.title(), shell=os.environ.get("PCST_QA_SHELL", "powershell.exe"), flags=self.base_flags)
        with opener as self.server:
            step = 0
            try:
                for step in range(1, self.steps + 1):
                    action = self.plan()
                    self.history.append(action)
                    self.run_action(action)
                    if step % 20 == 0:
                        self.check_calls()
                    if self.seconds and time.monotonic() - started > self.seconds:
                        break
                self.check_calls()
                if self.target == "unix" and self.server.listing() != self.server.before:
                    raise Failure("the scan-only server wrote files in the toolkit folder")
                if self.target == "guest" and any((self.server.folder / name).exists() for name in ("Config", "Logs", "Reports", "Backups")):
                    raise Failure("Guest Mode wrote toolkit files")
            except Exception as error:
                self.save(step, error)
                print(f"FAIL {self.target} seed={self.seed} step={step}: {type(error).__name__}: {error}")
                for action in self.history[-4:]:
                    print("   ", json.dumps(action)[:400])
                return False
        print(f"PASS {self.target} seed={self.seed} steps={step} in {time.monotonic() - started:.0f}s; statuses {dict(sorted(self.statuses.items(), key=str))}; "
              f"slowest {self.slowest[0]}s {self.slowest[1]}")
        return True

    def save(self, step, error):
        folder = self.out / f"{self.target} seed {self.seed}"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "failure.json").write_text(json.dumps({"target": self.target, "seed": self.seed, "step": step, "error": repr(error),
                                                         "actions": self.history}, indent=1), encoding="utf-8")
        for log in [self.server.root / "server output.txt", *(self.server.folder / "Logs").rglob("*.log")]:
            if log.is_file():
                shutil.copy(log, folder / log.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", choices=("owner", "guest", "unix"), default="unix" if os.name != "nt" else "owner")
    parser.add_argument("--seed", type=int, nargs="+", default=[64])
    parser.add_argument("--steps", type=int, default=300)
    parser.add_argument("--seconds", type=int, default=0, help="stop after this time even if steps remain")
    parser.add_argument("--out", type=Path, default=Path(tempfile.gettempdir()) / "PCST monkey results")
    args = parser.parse_args()
    if args.target != "unix" and os.name != "nt":
        parser.error("the owner and guest servers are Windows only")
    return 0 if all([Monkey(args.target, seed, args.steps, args.seconds, args.out).run() for seed in args.seed]) else 1


if __name__ == "__main__":
    sys.exit(main())
