"""Regression tests for the Owner server (QA campaign, issue #64). Windows only.

Each test starts a temporary copy of the real server through qa_harness, so nothing on the PC
changes: programs, registry writes and network calls are recorded, not run.
Set PCST_QA_SHELL=pwsh to run the same tests on PowerShell 7.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from qa_harness import ROOT, WindowsServer

SHELL = os.environ.get("PCST_QA_SHELL", "powershell.exe")
ODD_SSID = "Bob's & Ann's <WiFi>"
SCAN = {"score": 80, "findings": [], "hostname": "PC", "controls": {}, "startupItems": [],
        "wifi": {"connected": True, "auth": "WPA2", "ssid": ODD_SSID}}
REPLY = {"choices": [{"message": {"content": "ok"}}], "data": [{"id": "gemma3:1b"}, {"id": "gpt-oss:120b-cloud"}]}
LOCAL = {"name": "gemma3:1b", "modified_at": "2026-01-01"}
CLOUD = {"name": "gpt-oss:120b-cloud", "modified_at": "2026-12-01", "remote_host": "https://ollama.com:443"}
ALIASED_CLOUD = {"name": "my-helper:latest", "modified_at": "2026-12-02", "remote_model": "gpt-oss:120b",
                 "remote_host": "https://ollama.com:443"}


class OwnerServerCase(unittest.TestCase):
    FLAGS = {}

    @classmethod
    def setUpClass(cls):
        if os.name != "nt":
            raise unittest.SkipTest("The Owner server is Windows only.")
        if not shutil.which(SHELL):
            raise unittest.SkipTest(f"{SHELL} is not installed.")
        cls.server = WindowsServer(shell=SHELL, flags=cls.FLAGS).__enter__()
        cls.addClassCleanup(cls.server.__exit__)

    def setUp(self):
        self.server.flags(**self.FLAGS)
        (self.server.root / "calls.jsonl").unlink(missing_ok=True)

    def config(self, name):
        folder = self.server.folder / "Config"
        folder.mkdir(exist_ok=True)
        return folder / name

    def elevated(self):
        return [call for call in self.server.calls("Start-Process") if call["verb"] == "RunAs"]


class RequestRules(OwnerServerCase):
    def test_state_changing_routes_need_post(self):
        for method in ("GET", "PUT", "DELETE", "OPTIONS", "PATCH"):
            for path in ("/api/family-lock", "/api/execute", "/api/clean-caches", "/api/shutdown",
                         "/api/recovery-action", "/api/download-tool"):
                with self.subTest(method=method, path=path):
                    self.assertEqual(self.server.raw(method, path)[0], 405)
        self.assertEqual(self.server.calls(), [])
        self.assertTrue(self.server.alive())

    def test_head_is_refused_quickly_instead_of_hanging(self):
        for path in ("/", "/api/session"):
            self.assertEqual(self.server.raw("HEAD", path, timeout=10), (405, b""))

    def test_every_get_the_dashboard_makes_still_works(self):
        page = (ROOT / "Engine/Live Toolkit.html").read_text(encoding="utf-8")
        paths = sorted(set(re.findall(r"(?:api|runAction)\('(/api/[a-z\-]+)'\)", page)) | {"/api/session"})
        self.assertGreater(len(paths), 12)
        library = (ROOT / "Engine/Request Safety.ps1").read_text(encoding="utf-8")
        for path in paths:
            self.assertIn(f"'{path}'", library)
        for path in ("/api/session", "/api/settings", "/api/ai-settings", "/api/my-scripts", "/api/logs", "/api/recovery-list"):
            with self.subTest(path=path):
                self.assertEqual(self.server.raw("GET", path)[0], 200)


class SavedData(OwnerServerCase):
    def test_damaged_family_file_stays_locked(self):
        file = self.config("family settings.json")
        self.addCleanup(file.unlink, missing_ok=True)
        for damaged in ('{"pinHash":"abc","pinSalt":"', "", "[1,2]", '"text"', "null"):
            file.write_text(damaged, encoding="utf-8")
            with self.subTest(content=damaged):
                status = self.server.get("/api/family-status")[1]
                self.assertTrue(status["locked"])
                self.assertTrue(status["damaged"])
                for path, body in (("/api/family-unlock", {"pin": "1234"}), ("/api/family-pin", {"pin": "1234"}),
                                   ("/api/family-save", {"settings": {"kids": []}}),
                                   ("/api/family-apply", {"settings": {"kids": []}, "script": "'x'"}),
                                   ("/api/family-schedules", {"schedules": []}), ("/api/family-remove", {})):
                    answer = self.server.post(path, body)[1]
                    self.assertFalse(answer["ok"], path)
                    self.assertIn("damaged", answer["message"], path)
                self.assertEqual(file.read_text(encoding="utf-8"), damaged)
        self.assertEqual(self.elevated(), [])

    def test_family_status_works_when_an_adapter_has_no_dns_server(self):
        # Found by the monkey tester and the hosted Windows jobs of the QA workflow.
        self.addCleanup(self.server.flags)
        self.server.flags(adapterWithoutDns=True)
        status, answer = self.server.get("/api/family-status")
        self.assertEqual(status, 200)
        self.assertEqual([(d["adapter"], d["servers"], d["provider"]) for d in answer["dns"]], [("QA", [], "")])

    def test_family_pin_still_works_and_survives_a_restart(self):
        file = self.config("family settings.json")
        self.addCleanup(file.unlink, missing_ok=True)
        self.assertTrue(self.server.post("/api/family-pin", {"pin": "2468"})[1]["ok"])
        self.assertTrue(self.server.post("/api/family-save", {"settings": {"kids": [], "note": "keep"}})[1]["ok"])
        self.server.kill()
        self.server.start()
        self.assertTrue(self.server.get("/api/family-status")[1]["locked"])
        self.assertFalse(self.server.post("/api/family-save", {"settings": {}})[1]["ok"])
        self.assertFalse(self.server.post("/api/family-unlock", {"pin": "1111"})[1]["ok"])
        self.assertTrue(self.server.post("/api/family-unlock", {"pin": "2468"})[1]["ok"])
        self.assertEqual(self.server.get("/api/family-status")[1]["settings"]["note"], "keep")

    def test_saving_no_settings_does_not_erase_the_family_plan(self):
        file = self.config("family settings.json")
        self.addCleanup(file.unlink, missing_ok=True)
        self.assertTrue(self.server.post("/api/family-save", {"settings": {"note": "keep"}})[1]["ok"])
        for path in ("/api/family-save", "/api/family-apply"):
            for body in ({}, {"settings": None, "script": "'x'"}, {"settings": "text", "script": "'x'"}):
                with self.subTest(path=path, body=body):
                    self.assertFalse(self.server.post(path, body)[1]["ok"])
        self.assertIn("keep", file.read_text(encoding="utf-8-sig"))
        self.assertEqual(self.elevated(), [])

    def test_failed_saves_are_reported_and_leave_the_old_file(self):
        reports = self.server.folder / "Reports"
        shutil.rmtree(reports, ignore_errors=True)
        reports.write_text("a file, not a folder", encoding="utf-8")
        answer = self.server.post("/api/save-report", {"html": "<p>x</p>"})[1]
        reports.unlink()
        self.assertFalse(answer["ok"])
        self.assertNotIn("saved", answer["message"].lower().replace("not be saved", ""))

        scripts = self.config("my scripts.json")
        scripts.unlink(missing_ok=True)
        scripts.mkdir()
        self.addCleanup(shutil.rmtree, scripts, True)
        answer = self.server.post("/api/my-scripts", {"modules": [], "presets": []})[1]
        self.assertFalse(answer["ok"])
        self.assertIn("could not be saved", answer["message"].lower())
        self.assertEqual(list(scripts.parent.glob("*.tmp")), [])

    def test_two_reports_in_one_minute_are_both_kept(self):
        names = set()
        for number in range(3):
            answer = self.server.post("/api/save-report", {"html": f"<p>report {number}</p>"})[1]
            self.assertTrue(answer["ok"])
            names.add(answer["message"])
        self.assertEqual(len(names), 3)
        texts = [file.read_text(encoding="utf-8-sig").strip() for file in (self.server.folder / "Reports").glob("*.html")]
        for number in range(3):
            self.assertIn(f"<p>report {number}</p>", texts)


class ElevatedChanges(OwnerServerCase):
    def test_change_stops_when_the_snapshot_was_not_saved(self):
        """Runs the generated script with a pretend recovery tool, not elevated."""
        self.assertTrue(self.server.post("/api/execute", {"script": "'THE CHANGE RAN'", "label": "QA"})[1]["ok"])
        script = self.elevated()[0]["script"]
        self.assertIn("-Mode Snapshot", script)
        fake = self.server.root / "fake recovery.ps1"
        saved = self.server.root / "fake snapshot.json"
        saved.write_text('{"Format":"PC Security Toolkit snapshot"}', encoding="utf-8")
        half = self.server.root / "half snapshot.json"
        half.write_text('{"Format":"PC Secur', encoding="utf-8")
        script = re.sub(r"\$toolkitRecovery = '[^']+'", lambda _: f"$toolkitRecovery = '{fake}'", script)
        cases = {"works": (f"param($Mode,$Label,[switch]$Quiet) '{saved}'", True),
                 "says nothing": ("param($Mode,$Label,[switch]$Quiet)", False),
                 "names a missing file": ("param($Mode,$Label,[switch]$Quiet) 'C:\\no such folder\\x.json'", False),
                 "names a half-written file": (f"param($Mode,$Label,[switch]$Quiet) '{half}'", False),
                 "crashes": ("param($Mode,$Label,[switch]$Quiet) throw 'disk full'", False)}
        for name, (body, runs) in cases.items():
            with self.subTest(name):
                fake.write_text(body, encoding="utf-8")
                run = self.server.root / "run.ps1"
                run.write_text(script, encoding="utf-8-sig")
                out = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                                      f"& ([scriptblock]::Create([IO.File]::ReadAllText('{run}')))"],
                                     capture_output=True, text=True, timeout=60)
                self.assertEqual("THE CHANGE RAN" in out.stdout, runs, out.stdout + out.stderr)
                self.assertEqual("nothing was changed" in out.stdout, not runs, out.stdout)

    def test_startup_item_stays_when_the_snapshot_fails(self):
        self.server.flags(snapshotFails=True, runValues=["Updater"])
        answer = self.server.post("/api/disable-startup", {"name": "Updater"})[1]
        self.assertFalse(answer["ok"])
        self.assertIn("nothing was changed", answer["message"])
        self.assertEqual(self.server.calls("Remove-UserRunValue"), [])

    def test_startup_names_are_taken_literally(self):
        self.server.flags(runValues=["Updater", "Tool [x64]"])
        answer = self.server.post("/api/disable-startup", {"name": "*"})[1]
        self.assertFalse(answer["ok"])
        self.assertEqual(self.server.calls("Remove-UserRunValue"), [])
        self.assertTrue(self.server.post("/api/disable-startup", {"name": "Tool [x64]"})[1]["ok"])
        self.assertEqual(self.server.calls("Remove-UserRunValue"), ["Tool [x64]"])

    def test_startup_removal_failure_is_reported(self):
        self.server.flags(runValues=["Updater"], runRemoveFails=True)
        self.assertFalse(self.server.post("/api/disable-startup", {"name": "Updater"})[1]["ok"])

    def test_firewall_scripts_do_not_hide_failures(self):
        self.assertTrue(self.server.post("/api/block-port", {"port": 8080})[1]["ok"])
        self.assertTrue(self.server.post("/api/block-local-ip", {"ip": "192.168.77.9"})[1]["ok"])
        for call in self.elevated():
            self.assertNotIn("New-NetFirewallRule -DisplayName \"Toolkit Block LAN Device 192.168.77.9 (In)\" -Direction Inbound "
                             "-RemoteAddress 192.168.77.9 -Action Block -Profile Any -Enabled True -ErrorAction SilentlyContinue", call["script"])
            self.assertIn("-ErrorAction Stop", call["script"])
            self.assertIn("catch", call["script"])

    def test_block_extension_keeps_other_entries_and_reports_failure(self):
        """Runs the generated script against a throwaway key under HKCU, not the real policy."""
        new, old = "a" * 32, "b" * 32
        self.assertTrue(self.server.post("/api/block-extension", {"id": new, "browser": "Chrome"})[1]["ok"])
        script = self.elevated()[0]["script"].split("\n}\r\n", 1)[-1].replace("\r\n", "\n")
        body = script[script.index("$ErrorActionPreference"):script.index("Stop-Transcript")]
        key = "HKCU:\\Software\\PCST QA " + os.urandom(8).hex()
        policy = "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallBlocklist"
        self.assertEqual(body.count(policy), 1)
        # Entry 1 is free and entry 2 is taken: counting entries would write over entry 2.
        run = (f"New-Item '{key}' | Out-Null; Set-ItemProperty '{key}' 2 '{old}'\ntry {{\n" + body.replace(policy, key) +
               f"\n(Get-Item '{key}').GetValueNames() | Sort-Object | ForEach-Object {{ \"$_=$((Get-Item '{key}').GetValue($_))\" }}\n"
               f"}} finally {{ Remove-Item '{key}' -Recurse }}\n" + body.replace(policy, "HKLM:\\no such root\\<>\\x"))
        file = self.server.root / "extension.ps1"
        file.write_text(run, encoding="utf-8-sig")
        out = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(file)],
                             capture_output=True, text=True, timeout=60).stdout
        self.assertIn(f"1={new}", out)
        self.assertIn(f"2={old}", out)
        self.assertEqual(out.count("will no longer load"), 1, out)
        self.assertEqual(out.count("was NOT blocked"), 1, out)

    def test_block_address_refuses_what_cannot_or_must_not_be_blocked(self):
        for ip in ("999.999.999.999", "127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "1.2.3", "10.0.0.1; calc", "", None, "010.0.0.1"):
            with self.subTest(ip=ip):
                self.assertFalse(self.server.post("/api/block-local-ip", {"ip": ip})[1]["ok"])
        self.assertEqual(self.elevated(), [])

    def test_block_address_refuses_the_router(self):
        self.server.flags(network={"ProfileName": "QA", "Category": "Private", "InterfaceIndex": 1, "GatewayIp": "192.168.77.1",
                                   "GatewayMac": "02-00-00-00-00-01", "Key": "QA|020000000001"})
        self.assertFalse(self.server.post("/api/block-local-ip", {"ip": "192.168.77.1"})[1]["ok"])
        self.assertEqual(self.elevated(), [])


class HonestResults(OwnerServerCase):
    def test_clean_caches_says_what_it_had_to_leave(self):
        temp = self.server.home / "AppData/Local/Temp"
        (temp / "free.tmp").write_text("x", encoding="utf-8")
        with open(temp / "in use.tmp", "w", encoding="utf-8") as held:
            held.write("x"); held.flush()
            message = self.server.post("/api/clean-caches")[1]["message"]
        self.assertFalse((temp / "free.tmp").exists())
        self.assertTrue((temp / "in use.tmp").exists())
        self.assertRegex(message, r"[1-9]\d* item\(s\) are in use or protected and were left alone")

    def test_open_reports_a_failed_launch(self):
        self.assertTrue(self.server.post("/api/open", {"what": "security"})[1]["ok"])
        self.server.flags(launchFails=True)
        for what in ("security", "cleanmgr", "reports"):
            with self.subTest(what=what):
                self.assertFalse(self.server.post("/api/open", {"what": what})[1]["ok"])

    def test_voice_install_reports_a_window_that_did_not_open(self):
        self.server.flags(launchFails=True)
        self.assertFalse(self.server.post("/api/voice-install")[1]["ok"])
        self.server.flags()
        self.assertTrue(self.server.post("/api/voice-install")[1]["ok"])
        # The only folder of Tools that an installed copy can write to without administrator rights.
        self.assertTrue((self.server.folder / "Tools/Offline Voice/Install offline voice.ps1").is_file())

    def test_odd_values_from_the_page_are_refused_not_crashed_on(self):
        # Found by the monkey tester (owner, seeds 2 and 5).
        self.assertEqual(self.server.post("/api/hack-check", {"days": 2 ** 40})[0], 200)
        for path in ("/api/family-save", "/api/family-apply", "/api/family-schedules"):
            for settings in ("x", 5, [1]):
                with self.subTest(path=path, settings=settings):
                    status, answer = self.server.post(path, {"settings": settings, "schedules": []})
                    self.assertFalse(answer["ok"])
                    self.assertIn(status, (200, 400))

    def test_restore_preview_reports_failure(self):
        self.assertTrue(self.server.post("/api/recovery-snapshot", {"label": "qa"})[1]["ok"])
        name = self.server.get("/api/recovery-list")[1]["snapshots"][0]["file"]
        self.assertTrue(self.server.post("/api/recovery-preview", {"file": name})[1]["ok"])
        self.server.flags(childFails=True)
        self.assertFalse(self.server.post("/api/recovery-preview", {"file": name})[1]["ok"])

    def test_download_tool_reaches_the_download_and_reports_failure(self):
        for tool in ("hitmanpro", "malwarebytes"):
            with self.subTest(tool=tool):
                status, answer = self.server.post("/api/download-tool", {"tool": tool})
                self.assertEqual(status, 200)
                self.assertFalse(answer["ok"])
                self.assertIn("download failed", answer["message"].lower())
        requests = self.server.calls("Invoke-WebRequest")
        self.assertEqual(len(requests), 2)
        for request in requests:
            self.assertTrue(request["uri"].startswith("https://"))
            self.assertTrue(request["outFile"].startswith(str(self.server.folder / "Tools")))

    def test_unsigned_download_is_never_started_or_kept(self):
        tools = self.server.folder / "Tools"
        tools.mkdir(exist_ok=True)
        good = tools / "HitmanPro_x64.exe"
        good.write_bytes(b"the copy that was already here")
        self.server.flags(downloadBytes="not a signed program")
        for tool in ("hitmanpro", "malwarebytes"):
            with self.subTest(tool=tool):
                self.assertFalse(self.server.post("/api/download-tool", {"tool": tool})[1]["ok"])
        self.assertEqual([call["file"] for call in self.server.calls("Start-Process") if not str(call["file"]).startswith("https://")], [])
        self.assertEqual([file.name for file in tools.iterdir()], ["HitmanPro_x64.exe"])
        self.assertEqual(good.read_bytes(), b"the copy that was already here")

    def test_update_never_downloads_or_overwrites_program_files(self):
        before = {file: file.read_bytes() for file in (self.server.folder / "Engine").glob("*.ps1")}
        answer = self.server.post("/api/update-toolkit")[1]
        self.assertEqual(self.server.calls("Invoke-WebRequest"), [])
        self.assertNotIn("Updated", answer["message"])
        self.assertIn("portable copy", answer["message"])

        record = self.server.folder / "Installer/install.json"
        record.parent.mkdir()
        self.addCleanup(shutil.rmtree, record.parent, True)
        record.write_text('{"version":"1.0.0"}', encoding="utf-8")
        answer = self.server.post("/api/update-toolkit")[1]
        self.assertTrue(answer["ok"])
        self.assertIn("Update Check.ps1", self.server.calls("Start-Process")[-1]["args"])
        self.assertNotEqual(self.server.calls("Start-Process")[-1]["verb"], "RunAs")
        self.assertEqual(self.server.calls("Invoke-WebRequest"), [])
        for file, data in before.items():
            self.assertEqual(file.read_bytes(), data, file.name)


class NetworkRules(OwnerServerCase):
    NEIGHBORS = [{"IPAddress": "192.168.77.9", "LinkLayerAddress": "02-00-00-00-00-09", "State": "Reachable", "InterfaceIndex": 1}]
    NETWORK = {"ProfileName": "QA", "Category": "Private", "InterfaceIndex": 1, "GatewayIp": "192.168.77.1",
               "GatewayMac": "02-00-00-00-00-01", "Key": "QA|020000000001"}

    def label(self, value):
        folder = self.server.home / "AppData/Local/PC Security Toolkit"
        folder.mkdir(exist_ok=True)
        (folder / "network-labels.json").write_text(json.dumps({self.NETWORK["Key"]: value}), encoding="utf-8")

    def test_other_devices_are_listed_only_on_a_network_labelled_home(self):
        for label in (None, "School", "Work", "Public", "nonsense"):
            with self.subTest(label=label):
                if label:
                    self.label(label)
                self.server.flags(neighbors=self.NEIGHBORS, network=self.NETWORK)
                answer = self.server.get("/api/wifi-devices")[1]
                self.assertFalse(answer["ok"])
                self.assertIn("Home", answer["message"])
                self.assertNotIn("192.168.77.9", json.dumps(answer))
                self.assertEqual(self.server.calls("Get-NetNeighbor"), [])

        self.label("Home")
        answer = self.server.get("/api/wifi-devices")[1]
        self.assertTrue(answer["ok"], answer)
        self.assertIn("192.168.77.9", [device["ip"] for device in answer["devices"]])

        self.server.flags(neighbors=self.NEIGHBORS, network=dict(self.NETWORK, Category="DomainAuthenticated"))
        self.assertFalse(self.server.get("/api/wifi-devices")[1]["ok"])

    def test_no_network_is_refused(self):
        self.server.flags(neighbors=self.NEIGHBORS, network="none")
        self.assertFalse(self.server.get("/api/wifi-devices")[1]["ok"])


class IphoneCheck(OwnerServerCase):
    def test_the_version_list_is_downloaded_only_when_asked_for(self):
        helper = self.server.root / "helper.py"  # the real helper, with the download replaced
        source = next(self.server.root.rglob("ios_backup_info.py")).read_text(encoding="utf-8")
        helper.write_text("import urllib.request\ndef asked(*a, **k):\n    print('ASKED')\n    raise OSError('mocked')\nurllib.request.urlopen = asked\n" + source.replace("from __future__ import annotations", ""), encoding="utf-8")
        env = dict(os.environ, USERPROFILE=str(self.server.home), APPDATA=str(self.server.home / "AppData/Roaming"))
        for extra, asked in (([], False), (["--online"], True)):
            run = subprocess.run([sys.executable, "-I", str(helper), "", *extra], input="", capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual("ASKED" in run.stdout, asked, extra)

    def test_the_page_must_ask_for_it(self):
        for body, asked in (({}, False), ({"online": False}, False), ({"online": "yes"}, False), ({"online": True}, True)):
            answer = self.server.post("/api/ios-backup-info", body)[1]
            if answer["message"].startswith("Python 3 "):
                self.skipTest("no Python from python.org on this PC")
            self.assertEqual("--online" in self.server.calls("Invoke-ToolWithInput")[-1]["args"], asked, body)


class AiPrivacy(OwnerServerCase):
    FLAGS = {"fakeScan": SCAN, "aiReply": REPLY}

    def setUp(self):
        super().setUp()
        self.config("ai settings.json").unlink(missing_ok=True)

    def settings(self, **values):
        return self.server.post("/api/ai-settings", dict({"mode": "ai", "provider": "custom", "model": "m",
                                                         "customBase": "https://a.example/v1"}, **values))[1]

    def sent(self):
        return self.server.calls("Invoke-WebRequest")

    def test_wifi_name_is_removed_however_it_is_written(self):
        self.server.get("/api/scan")
        self.assertTrue(self.settings(apiKey="key-for-a-example", consent=True)["ok"])
        self.assertTrue(self.server.post("/api/ai-chat", {"question": f"Is {ODD_SSID} safe?"})[1]["ok"])
        body = self.sent()[-1]["body"]
        text = body + json.loads(body)["messages"][-1]["content"] + json.dumps(json.loads(body))
        for part in ("Ann", "Bob"):
            self.assertNotIn(part, text)
        self.assertIn("WIFI-NAME", text)

    def test_bug_report_hides_the_wifi_name_however_it_is_written(self):
        self.server.get("/api/scan")
        log = [f"plain {ODD_SSID}", "json " + json.dumps({"n": ODD_SSID}), "ps " + r"Bob\u0027s \u0026 Ann\u0027s \u003cWiFi\u003e"]
        answer = self.server.post("/api/diagnostic-bundle", {"kind": "Bug Report", "title": ODD_SSID, "userLog": log})[1]
        self.assertTrue(answer["ok"], answer)
        target = self.server.root / "bundle"
        shutil.unpack_archive(self.server.folder / "Reports/Diagnostics" / answer["name"], target)
        for file in target.iterdir():
            self.assertNotIn("Ann", file.read_text(encoding="utf-8-sig"), file.name)

    def test_saved_key_and_consent_belong_to_one_address(self):
        self.assertTrue(self.settings(apiKey="key-for-a-example", consent=True)["ok"])
        self.server.post("/api/ai-models", {"provider": "custom", "customBase": "https://c.example/v1"})
        self.settings(customBase="https://b.example/v1")
        self.assertFalse(self.server.post("/api/ai-chat", {"question": "hi"})[1]["ok"])
        for request in self.sent():
            self.assertNotIn("key-for-a-example", json.dumps(request))
        custom = [p for p in self.server.get("/api/ai-settings")[1]["providers"] if p["id"] == "custom"][0]
        self.assertFalse(custom["hasKey"] or custom["consent"])

    def test_same_address_keeps_the_key(self):
        self.assertTrue(self.settings(apiKey="key-for-a-example", consent=True)["ok"])
        self.assertTrue(self.settings(model="other")["ok"])
        self.assertTrue(self.server.post("/api/ai-chat", {"question": "hi"})[1]["ok"])
        self.assertEqual(self.sent()[-1]["headers"]["Authorization"], "Bearer key-for-a-example")
        self.assertEqual(self.sent()[-1]["maximumRedirection"], 0)

    def test_local_ai_never_uses_an_ollama_cloud_model(self):
        self.server.flags(ollamaTags={"models": [CLOUD, ALIASED_CLOUD, LOCAL]}, **self.FLAGS)
        answer = self.server.post("/api/ollama", {"prompt": "private"})[1]
        self.assertEqual(answer["model"], "gemma3:1b")
        self.server.flags(ollamaTags={"models": [CLOUD, ALIASED_CLOUD]}, **self.FLAGS)
        self.assertFalse(self.server.post("/api/ollama", {"prompt": "private"})[1]["ok"])
        sent = [call for call in self.server.calls("Invoke-RestMethod") if call["uri"].endswith("/api/generate")]
        self.assertEqual(len(sent), 1)

        for model in ("gpt-oss:120b-cloud", "qwen-like:cloud", "my-helper:latest", "my-helper"):
            with self.subTest(model=model):
                self.settings(provider="ollama", model=model, customBase="")
                self.assertFalse(self.server.post("/api/ai-chat", {"question": "hi"})[1]["ok"])
        self.assertEqual(self.sent(), [])
        self.server.flags(ollamaTags={"models": [CLOUD, ALIASED_CLOUD, LOCAL]}, **self.FLAGS)
        models = self.server.post("/api/ai-models", {"provider": "ollama"})[1]["models"]
        self.assertEqual(models, ["gemma3:1b"])

    def test_local_model_still_answers(self):
        self.server.flags(ollamaTags={"models": [CLOUD, LOCAL]}, **self.FLAGS)
        self.settings(provider="ollama", model="gemma3:1b", customBase="")
        answer = self.server.post("/api/ai-chat", {"question": "hi"})[1]
        self.assertTrue(answer["ok"], answer)
        self.assertTrue(answer["local"])


if __name__ == "__main__":
    unittest.main()
