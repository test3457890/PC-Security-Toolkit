"""Monkey tester for the dashboards: a seeded generator clicks, types and presses keys in a real browser.

    python Tests/monkey_ui.py --target owner --seed 64
    python Tests/monkey_ui.py --target guest
    python Tests/monkey_ui.py --target unix          (the macOS and Linux server, on any system)

The server is the safe temporary copy described in monkey_api.py. Needs Node 22 or later and
Chrome, Edge or Chromium. Exit code 0 passed, 1 found a problem, 3 no browser to test with.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from monkey_api import NETWORK, UnixServer
from qa_harness import WindowsServer

CODE = "<img src=x onerror=\"window.pwned=1\">"
# A scan in which every text the PC or network could supply tries to run as code.
SCAN = {
    "platform": "Windows", "hostname": f"QA{CODE}", "user": f"u{CODE}", "os": f"Windows{CODE}", "lastBoot": f"1 day{CODE}", "score": 41,
    "freeGB": 10, "totalGB": 100, "freePct": 10, "freeRAM": 4, "totalRAM": 16, "patchDays": 90,
    "controls": {"firewall": True, "defender": False, "smb1Off": None, "llmnrOff": False},
    "findings": [{"severity": s, "title": f"{s}{CODE}", "fix": f"do{CODE}"} for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")],
    "startupItems": [{"Name": f"S{n}' {CODE}", "Command": f"\"C:\\x y\\{n}.exe\" {CODE}"} for n in range(6)],
    "listeningPorts": [{"LocalAddress": "0.0.0.0", "LocalPort": 100 + n, "Process": f"p{CODE}"} for n in range(6)],
    "outboundConns": [{"RemoteAddress": "203.0.113.9", "RemotePort": 443, "Process": f"o{CODE}"}],
    "largeDownloads": [{"Name": f"big{CODE}.iso", "Type": "File", "SizeGB": 3.2}], "caches": [{"Name": f"c{CODE}", "Key": "temp", "SizeGB": 1, "Cleanable": True}],
    "riskyExts": [{"Browser": "Chrome", "Id": "a" * 32, "Name": f"x{CODE}"}], "browserInventory": [], "ifeoHijacks": [f"i{CODE}"], "stickyKeysClean": False,
    "hitmanProAvailable": False, "ollamaAvailable": True, "wifi": {"connected": True, "ssid": f"n{CODE}", "auth": "Open"},
}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", choices=("owner", "guest", "unix"), default="unix" if os.name != "nt" else "owner")
    parser.add_argument("--seed", type=int, default=64)
    parser.add_argument("--steps", type=int, default=400)
    parser.add_argument("--seconds", type=int, default=50)
    parser.add_argument("--out", type=Path, default=Path(tempfile.gettempdir()) / "PCST monkey results")
    args = parser.parse_args()
    if not shutil.which("node"):
        print("SKIP Node is not installed")
        return 3
    if args.target == "unix":
        opener = UnixServer()
    else:
        flags = {"fakeScan": SCAN, "network": NETWORK, "runValues": ["S0"], "neighbors": [{"IPAddress": "192.168.77.9", "LinkLayerAddress": "02-00-00-00-00-09", "State": "Reachable"}],
                 "ollamaTags": {"models": [{"name": "gemma3:1b"}]}}
        opener = WindowsServer(mode=args.target.title(), shell=os.environ.get("PCST_QA_SHELL", "powershell.exe"), flags=flags)
    with opener as server:
        run = subprocess.run(["node", str(Path(__file__).with_name("monkey_ui.mjs")), "--url", f"http://127.0.0.1:{server.port}/", "--seed", str(args.seed),
                              "--steps", str(args.steps), "--seconds", str(args.seconds), "--out", str(args.out / args.target)],
                             capture_output=True, text=True, encoding="utf-8", timeout=args.seconds + 120)
        if run.returncode == 3:
            print(run.stdout.strip())
            return 3
        refused = [call for call in server.calls() if call["call"].startswith("REFUSED")]
        alive = server.alive()
        stop = server.raw("POST", "/api/shutdown", b"{}")[0] if alive else None
        try:
            server.child.wait(timeout=20)
            stopped = True
        except subprocess.TimeoutExpired:
            stopped = False
        if run.returncode or not alive or not stopped:
            for log in (server.folder / "Logs").rglob("*.log"):
                (args.out / args.target).mkdir(parents=True, exist_ok=True)
                shutil.copy(log, args.out / args.target / f"ui seed {args.seed} {log.name}")
    print(run.stdout.strip() or run.stderr.strip())
    problems = [text for bad, text in ((not alive, "the server stopped by itself"), (alive and stop != 200, f"Stop answered {stop}"),
                                       (not stopped, "the server kept running after Stop"), (refused, f"tried to change a file outside the test folder: {refused[:2]}")) if bad]
    print(f"{'FAIL' if run.returncode or problems else 'PASS'} ui {args.target} seed={args.seed} {json.dumps(problems) if problems else ''}")
    return 1 if run.returncode or problems else 0


if __name__ == "__main__":
    sys.exit(main())
