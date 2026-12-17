"""Phase 1 mobile and wearable scanner: synthetic data only.

No device, adb, network or real bug report is used. Fixtures come from mobile_fixtures.py.
"""
import hashlib
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Engine"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import mobile_fixtures as F  # noqa: E402
from mobile_scanner import analysis, bugreport, cli, consent, indicators, methods, safeinput, storage  # noqa: E402
from mobile_scanner import report as R  # noqa: E402
from mobile_scanner.redact import Redactor  # noqa: E402

CONSENT = ["YES", "YES", "NO", "I CONSENT"]


def answers(values):
    it = iter(values)

    def ask(prompt):
        return next(it)
    return ask


class Workspace(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.out_lines = []

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data):
        path = self.dir / name
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return str(path)

    def run_cli(self, argv, consent_answers=CONSENT):
        return cli.main(argv, ask=answers(consent_answers), out=self.out_lines.append)

    def scan(self, report_bytes=None, *, indicators_text=None, source="stalkerware", consent_answers=CONSENT, name="bugreport.zip"):
        src = self.write(name, F.bugreport_zip() if report_bytes is None else report_bytes)
        out = self.dir / "out"
        argv = ["bugreport", "--file", src, "--output", str(out)]
        if indicators_text is not None:
            argv += [f"--{source}-indicators" if source != "owner" else "--indicators", self.write("ioc.stix2", indicators_text)]
        code = self.run_cli(argv, consent_answers)
        data = json.loads(F.read_out(out, "report.json")) if F.has_out(out, "report.json") else None
        text = F.read_out(out, "report.txt") if F.has_out(out, "report.txt") else None
        return code, src, out, data, text

    def classes(self, data):
        return [f["classification"] for f in data["findings"]]


class MethodRegistryTests(Workspace):
    def test_only_bugreport_file_methods_are_enabled(self):
        enabled = sorted(k for k, m in methods.METHODS.items() if m.enabled)
        self.assertEqual(enabled, ["android-bugreport-file", "ios-backup-metadata", "wearos-bugreport-file"])
        for key in ("android-adb-live", "androidqf-collection", "wearos-adb", "ios-encrypted-backup-mvt",
                    "apple-watch-via-iphone-backup", "vendor-account-export-review"):
            with self.assertRaises(methods.MethodDisabled):
                methods.require(key)

    def test_disabled_commands_exit_3_and_write_nothing(self):
        for command in ("ios-mvt", "adb", "androidqf", "wearos-adb"):
            self.out_lines.clear()
            code = cli.main([command], ask=lambda p: self.fail("consent must not be asked"), out=self.out_lines.append)
            self.assertEqual(code, 3, command)
            self.assertIn("disabled", self.out_lines[-1])
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_no_subprocess_or_device_tool_is_used_by_analysis(self):
        src = Path(ROOT / "Engine" / "mobile_scanner")
        for path in src.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"ideviceinfo|idevicebackup|mvt-ios|mvt-android|androidqf\.|os\.system|os\.popen|os\.exec", path.name)
            self.assertNotIn("urllib", text, path.name)
            self.assertNotIn("http.client", text, path.name)
            self.assertNotIn("requests", text, path.name)
            if path.name != "storage.py":
                self.assertNotIn("subprocess", text, path.name)


class ConsentTests(Workspace):
    def test_each_refusal_stops_before_reading_or_writing(self):
        cases = [["no"], ["YES", "no"], ["YES", "YES", "maybe"], ["YES", "YES", "YES", "some agreed"],
                 ["YES", "YES", "NO", "ok"], ["yes", "YES", "NO", "I CONSENT"]]
        for refusal in cases:
            out = self.dir / "out"
            with mock.patch.object(safeinput, "describe_source", side_effect=AssertionError("file read before consent")):
                code = self.run_cli(["bugreport", "--file", str(self.dir / "missing.zip"), "--output", str(out)], refusal)
            self.assertEqual(code, 2, refusal)
            self.assertFalse(out.exists(), refusal)

    def test_end_of_input_and_interrupt_are_refusals(self):
        for exc in (EOFError, KeyboardInterrupt):
            def ask(prompt):
                raise exc()
            code = cli.main(["bugreport", "--file", "x", "--output", str(self.dir / "out")], ask=ask, out=self.out_lines.append)
            self.assertEqual(code, 2)
            self.assertFalse((self.dir / "out").exists())

    def test_other_data_owners_must_all_agree(self):
        record = consent.obtain(answers(["YES", "YES", "YES", "ALL AGREED", "I CONSENT"]), lambda t: None)
        self.assertTrue(record["other_data_owners"])
        self.assertEqual(set(type(v) for k, v in record.items() if k != "recorded_utc"), {bool})

    def test_disclosure_explains_reading_upload_and_safety(self):
        for phrase in ("Nothing is uploaded", "never copied or extracted", "cannot prove", "alert the person"):
            self.assertIn(phrase, consent.DISCLOSURE)


class AnalysisTests(Workspace):
    def test_known_indicator_detected_from_synthetic_stix(self):
        code, src, out, data, text = self.scan(indicators_text=F.stix_bundle())
        self.assertEqual(code, 0, self.out_lines)
        self.assertEqual(data["overall"], R.KNOWN)
        known = [f for f in data["findings"] if f["classification"] == R.KNOWN]
        self.assertEqual(len(known), 2)
        self.assertTrue(all(f["confidence"] == "high" for f in known))
        self.assertTrue(any(F.SPY_APP in e for f in known for e in f["evidence"]))
        self.assertTrue(any(F.SPY_DOMAIN in e for f in known for e in f["evidence"]))
        self.assertNotIn(R.NONE_KNOWN, self.classes(data))
        self.assertIn("CC BY 4.0", text)
        self.assertIn("https://github.com/AssoEchap/stalkerware-indicators", text)
        self.assertEqual(data["indicator_sets"][0]["newest_entry"], "2026-11-20")
        self.assertEqual(data["indicator_sets"][0]["not_applicable"], 1)

    def test_behaviour_is_only_suspicious_and_low_confidence(self):
        code, src, out, data, text = self.scan(indicators_text=F.stix_bundle(apps=("com.example.unrelated",), domains=()))
        self.assertEqual(data["overall"], R.SUSPICIOUS)
        sus = [f for f in data["findings"] if f["classification"] == R.SUSPICIOUS]
        titles = " | ".join(f["title"] for f in sus)
        self.assertIn("accessibility", titles)
        self.assertIn("device administrator", titles)
        self.assertIn("sensitive permissions", titles)
        self.assertTrue(all(f["confidence"] == "low" for f in sus))
        self.assertIn(R.NONE_KNOWN, self.classes(data))
        self.assertIn("not proof of infection", text)

    def test_store_and_system_apps_are_not_flagged(self):
        br = bugreport.parse(F.report_text().splitlines())
        self.assertTrue(br.packages["com.android.systemui"].system)
        self.assertEqual(br.packages["com.example.notes"].installer, "com.android.vending")
        self.assertIsNone(br.packages["com.example.sideloaded"].installer)
        findings = analysis.analyse(br, [], Redactor())
        joined = json.dumps([f.evidence for f in findings])
        self.assertNotIn("com.example.notes", joined)
        self.assertNotIn("com.android.systemui", joined)

    def test_configuration_concerns(self):
        text = F.report_text(patch="2025-01-05", boot="orange", adb="1", sideload=False, spy=False, accessibility=False, admin=False)
        code, src, out, data, report_text = self.scan(F.bugreport_zip(text), indicators_text=F.stix_bundle())
        titles = [f["title"] for f in data["findings"] if f["classification"] == R.CONFIG]
        self.assertTrue(any("six months" in t for t in titles))
        self.assertTrue(any("Verified boot" in t for t in titles))
        self.assertTrue(any("debugging" in t for t in titles))
        self.assertEqual(data["overall"], R.CONFIG)
        self.assertIn(R.NONE_KNOWN, self.classes(data))

    def test_none_known_never_becomes_a_clean_claim(self):
        text = F.report_text(sideload=False, spy=False, accessibility=False, admin=False)
        code, src, out, data, report_text = self.scan(F.bugreport_zip(text), indicators_text=F.stix_bundle())
        self.assertEqual(data["overall"], R.NONE_KNOWN)
        self.assertIn(R.BANNER, report_text)
        self.assertIn("What was NOT checked", report_text)
        for needle in ("clean", "malware-free", "safe device", "no malware"):
            self.assertNotIn(needle, report_text.lower().replace("checkup", ""))

    def test_missing_indicators_or_sections_make_the_scan_incomplete(self):
        text = F.report_text(sideload=False, spy=False, accessibility=False, admin=False)
        code, src, out, data, _ = self.scan(F.bugreport_zip(text))
        self.assertEqual(data["overall"], R.INCOMPLETE)
        self.assertTrue(any(f["title"] == "No indicator list was supplied" for f in data["findings"]))
        for missing in ("package", "device_policy", "accessibility", "getprop"):
            with self.subTest(missing=missing):
                br = bugreport.parse(F.report_text(drop_sections=(missing,)).splitlines())
                fs = analysis.analyse(br, [indicators.IndicatorSet("owner-supplied", "x", "0", None)], Redactor())
                self.assertIn(R.INCOMPLETE, [f.classification for f in fs])

    def test_owner_supplied_and_mvt_attribution(self):
        code, src, out, data, text = self.scan(indicators_text=F.stix_bundle(), source="mvt")
        self.assertIn("mvt-project/mvt-indicators (MIT)", text)
        self.assertNotIn("CC BY", text)
        shutil_out = self.dir / "out"
        for p in shutil_out.iterdir():
            p.unlink()
        shutil_out.rmdir()
        code, src, out, data, text = self.scan(indicators_text=F.stix_bundle(), source="owner", name="b2.zip")
        self.assertIn("not verified by the toolkit", text)


class PrivacyTests(Workspace):
    def test_no_personal_details_in_any_output(self):
        code, src, out, data, text = self.scan(indicators_text=F.stix_bundle())
        console = "\n".join(self.out_lines)
        for label, value in F.PII.items():
            for blob, where in ((text, "report.txt"), (json.dumps(data), "report.json"), (console, "console")):
                self.assertNotIn(value, blob, f"{label} leaked into {where}")
        self.assertNotIn(str(self.dir), text)
        self.assertNotIn(str(self.dir), json.dumps(data))

    def test_redactor_patterns(self):
        r = Redactor()
        r.add_secret("ABCD1234SER")
        sample = ("serial ABCD1234SER mail a.b@example.org https://x.example.com/p?q=1 mac aa:bb:cc:dd:ee:ff ip 10.1.2.3 "
                  "gps 48.85837, 2.29448 imei: 356938035643809 +1 415 555 0100 (415) 555-0100 Account {name=x@y.z, type=g} SSID: \"Home\"")
        out = r(sample)
        for leaked in ("ABCD1234SER", "a.b@example.org", "/p?q=1", "aa:bb", "10.1.2.3", "48.85837", "356938035643809",
                       "415 555 0100", "555-0100", "x@y.z", "Home"):
            self.assertNotIn(leaked, out)
        self.assertIn("x.example.com", out)
        kept = r("patch 2026-11-05 versionName=12.4.1 com.example.app/.Service")
        self.assertEqual(kept, "patch 2026-11-05 versionName=12.4.1 com.example.app/.Service")

    def test_nothing_is_extracted_or_written_outside_the_output_folder(self):
        # Watch a private, empty temp folder rather than the shared one: on a busy PC other
        # programs write to %TEMP% during the scan, which made this test fail at random.
        private_tmp = tempfile.mkdtemp(prefix="pcst-scan-tmp-")
        self.addCleanup(lambda: __import__("shutil").rmtree(private_tmp, ignore_errors=True))
        env = {k: private_tmp for k in ("TMP", "TEMP", "TMPDIR")}
        with mock.patch.object(tempfile, "tempdir", private_tmp), mock.patch.dict(os.environ, env):
            self.assertEqual(tempfile.gettempdir(), private_tmp)
            code, src, out, data, text = self.scan(indicators_text=F.stix_bundle())
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["bugreport.zip", "ioc.stix2", "out"])
        self.assertEqual(F.out_names(out), ["report.json", "report.txt", "scan.log"])
        self.assertEqual(os.listdir(private_tmp), [])

    def test_no_network_access(self):
        def blocked(*a, **k):
            raise AssertionError("network access attempted")
        with mock.patch.object(socket, "socket", side_effect=blocked), \
             mock.patch.object(socket, "create_connection", side_effect=blocked), \
             mock.patch.object(socket, "getaddrinfo", side_effect=blocked):
            code, src, out, data, text = self.scan(indicators_text=F.stix_bundle())
        self.assertEqual(code, 0)


class SourcePreservationTests(Workspace):
    def test_source_file_is_unchanged(self):
        data = F.bugreport_zip()
        src = self.write("bugreport.zip", data)
        os.chmod(src, 0o444)
        st = os.stat(src)
        code = self.run_cli(["bugreport", "--file", src, "--output", str(self.dir / "out")])
        self.assertEqual(code, 0)
        self.assertEqual(Path(src).read_bytes(), data)
        self.assertEqual(os.stat(src).st_mtime_ns, st.st_mtime_ns)
        report = json.loads(F.read_out(self.dir / "out", "report.json"))
        self.assertEqual(report["source_file"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertTrue(report["source_file"]["unchanged"])
        os.chmod(src, 0o644)

    def test_change_during_scan_is_reported(self):
        with mock.patch.object(safeinput, "verify_unchanged", return_value=False):
            code, src, out, data, text = self.scan(indicators_text=F.stix_bundle())
        self.assertEqual(data["overall"], R.KNOWN)
        self.assertTrue(any("changed while" in f["title"] for f in data["findings"]))

    def test_plain_text_report_is_accepted(self):
        code, src, out, data, text = self.scan(F.report_text().encode(), indicators_text=F.stix_bundle(), name="bugreport.txt")
        self.assertEqual(code, 0)
        self.assertEqual(data["source_file"]["kind"], "text")
        self.assertEqual(data["overall"], R.KNOWN)


class HostileInputTests(Workspace):
    def zip_with(self, entries, pointer=None):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            if pointer:
                z.writestr("main_entry.txt", pointer)
            for info, data in entries:
                z.writestr(info, data)
        return buf.getvalue()

    def assert_incomplete(self, payload, needle=None, name="bugreport.zip"):
        code, src, out, data, text = self.scan(payload, indicators_text=F.stix_bundle(), name=name)
        self.assertEqual(code, 0, self.out_lines)
        self.assertEqual(data["overall"], R.INCOMPLETE)
        if needle:
            self.assertIn(needle, json.dumps(data))
        return data

    def test_zip_slip_names_are_never_used(self):
        payload = self.zip_with([("../bugreport-evil.txt", F.report_text())], pointer="../bugreport-evil.txt")
        self.assert_incomplete(payload, "unsafe name")
        self.assertFalse((self.dir.parent / "bugreport-evil.txt").exists())

    def test_symlink_entry_is_ignored(self):
        info = zipfile.ZipInfo("bugreport-link.txt")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        payload = self.zip_with([(info, "/etc/passwd")], pointer="bugreport-link.txt")
        self.assert_incomplete(payload, "link inside the archive")

    def test_encrypted_entry_is_ignored(self):
        payload = bytearray(self.zip_with([("bugreport-x.txt", F.report_text())]))
        # Set the encryption flag bit in the local and central headers.
        for sig in (b"PK\x03\x04", b"PK\x01\x02"):
            i = payload.find(sig)
            off = i + (6 if sig == b"PK\x03\x04" else 8)
            payload[off] |= 0x1
        self.assert_incomplete(bytes(payload), "encrypted entry")

    def test_nested_archive_is_not_opened(self):
        payload = self.zip_with([("bugreport-inner.zip", F.bugreport_zip())])
        self.assert_incomplete(payload, "nested archive")

    def test_irrelevant_skipped_entries_are_only_a_limitation(self):
        payload = F.bugreport_zip(extra={"FS/data/anr/traces.zip": b"PK", "../evil.txt": "x"})
        code, src, out, data, text = self.scan(payload, indicators_text=F.stix_bundle())
        self.assertEqual(data["overall"], R.KNOWN)
        self.assertTrue(any("2 other archive entries were ignored" in l for l in data["limitations"]))

    def test_zip_bomb_ratio_is_refused(self):
        bomb = F.report_text() + ("A" * 1023 + "\n") * (8 * 1024)   # ~8 MiB that compresses ~1000:1
        self.assert_incomplete(F.bugreport_zip(bomb), "zip bomb")

    def test_total_budget_and_long_lines(self):
        with mock.patch.object(safeinput, "MAX_TOTAL_BYTES", 64 * 1024), mock.patch.object(safeinput, "MAX_RATIO", 10 ** 9):
            self.assert_incomplete(F.bugreport_zip(F.report_text() + "B" * (5 * 1024 * 1024)), "safety limit")
        # A single enormous line is read in bounded pieces.
        with mock.patch.object(safeinput, "MAX_LINE", 1024):
            reader = safeinput.open_report_lines(safeinput.describe_source(self.write("long.txt", "C" * 10000)))
            with reader as lines:
                self.assertTrue(all(len(l) <= 1024 for l in lines))

    def test_bad_zip_empty_and_folder(self):
        self.assert_incomplete(b"PK\x03\x04garbage-not-a-zip", "not a valid zip")
        code = self.run_cli(["bugreport", "--file", self.write("empty.zip", b""), "--output", str(self.dir / "o1")])
        self.assertEqual(code, 4)
        self.assertFalse((self.dir / "o1").exists())
        code = self.run_cli(["bugreport", "--file", str(self.dir), "--output", str(self.dir / "o2")])
        self.assertEqual(code, 4)

    def test_invalid_utf8_and_garbage_text(self):
        data = self.assert_incomplete(b"\xff\xfe\x00garbage\n" * 100, name="bugreport.txt")
        self.assertTrue(any("Parts of the bug report" in f["title"] for f in data["findings"]))

    def test_no_single_main_text(self):
        payload = self.zip_with([("bugreport-a.txt", "a"), ("bugreport-b.txt", "b")])
        self.assert_incomplete(payload, "No single main bug report")

    @unittest.skipIf(os.name == "nt", "symlinks need extra privileges on Windows")
    def test_symlinked_source_file_is_refused(self):
        real = self.write("real.zip", F.bugreport_zip())
        link = self.dir / "link.zip"
        link.symlink_to(real)
        self.assertEqual(self.run_cli(["bugreport", "--file", str(link), "--output", str(self.dir / "o")]), 4)

    def test_malformed_indicator_files_are_refused(self):
        src = self.write("bugreport.zip", F.bugreport_zip())
        for bad in ("not json", json.dumps({"type": "not-bundle"}), json.dumps([1, 2]), "[" * 100000):
            out = self.dir / "o"
            code = self.run_cli(["bugreport", "--file", src, "--output", str(out), "--indicators", self.write("bad.json", bad)])
            self.assertEqual(code, 4, bad[:20])
            self.assertFalse(out.exists())


class OutputFolderTests(Workspace):
    def test_existing_files_are_never_replaced(self):
        out = self.dir / "out"
        out.mkdir()
        (out / "keep.txt").write_text("mine")
        src = self.write("bugreport.zip", F.bugreport_zip())
        self.assertEqual(self.run_cli(["bugreport", "--file", src, "--output", str(out)]), 4)
        self.assertEqual(F.out_names(out), ["keep.txt"])
        self.assertEqual((out / "keep.txt").read_text(), "mine")

    def test_output_folder_is_private(self):
        code, src, out, data, text = self.scan(indicators_text=F.stix_bundle())
        if os.name == "nt":
            acl = subprocess.run(["icacls", str(out)], capture_output=True, text=True).stdout
            self.assertNotRegex(acl, r"(?i)\b(Everyone|BUILTIN\\Users|Authenticated Users)\b")
            self.assertNotIn("(I)", acl)
        else:
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)
            for name in ("report.json", "report.txt", "scan.log"):
                self.assertEqual(stat.S_IMODE(os.stat(out / name).st_mode), 0o600)


class ReportRulesTests(unittest.TestCase):
    def test_precedence(self):
        def rep(*classes):
            r = R.Report({}, "m", {}, {})
            r.findings = [R.Finding(c, "t", [], "s", "high" if c == R.KNOWN else "n/a", "l", []) for c in classes]
            return r.overall
        self.assertEqual(rep(R.CONFIG, R.KNOWN, R.SUSPICIOUS), R.KNOWN)
        self.assertEqual(rep(R.CONFIG, R.SUSPICIOUS), R.SUSPICIOUS)
        self.assertEqual(rep(R.CONFIG, R.INCOMPLETE, R.NONE_KNOWN), R.INCOMPLETE)
        self.assertEqual(rep(R.CONFIG, R.NONE_KNOWN), R.CONFIG)
        self.assertEqual(rep(R.UNSUPPORTED), R.UNSUPPORTED)
        self.assertEqual(len(R.CLASSIFICATIONS), 6)

    def test_known_requires_high_confidence_and_valid_labels(self):
        with self.assertRaises(ValueError):
            R.Finding(R.KNOWN, "t", [], "s", "medium", "l", [])
        with self.assertRaises(ValueError):
            R.Finding("Device is clean", "t", [], "s", "n/a", "l", [])

    def test_overstated_wording_is_blocked(self):
        for phrase in ("Your phone is malware-free", "The device is safe", "No malware found", "spyware free", "Guaranteed"):
            with self.assertRaises(AssertionError):
                R.assert_not_overstated(phrase)
        R.assert_not_overstated(R.BANNER)


class DeviceTypeTests(Workspace):
    def test_wear_os_is_detected_with_limitations(self):
        code, src, out, data, text = self.scan(F.bugreport_zip(F.report_text(watch=True)), indicators_text=F.stix_bundle())
        self.assertEqual(data["device"]["type"], "wear-os")
        self.assertEqual(data["method"], methods.METHODS["wearos-bugreport-file"].title)
        self.assertTrue(any("Wear OS" in l for l in data["limitations"]))

    def test_unsupported_devices_get_guidance_only(self):
        for device in ("apple-watch", "garmin", "fitbit", "galaxy-watch-tizen"):
            out = self.dir / device
            code = cli.main(["unsupported", "--device", device, "--output", str(out)], ask=lambda p: self.fail(), out=self.out_lines.append)
            self.assertEqual(code, 0, device)
            data = json.loads(F.read_out(out, "report.json"))
            self.assertEqual(data["overall"], R.UNSUPPORTED)
            self.assertIsNone(data["source_file"]["sha256"])
            self.assertTrue(data["findings"][0]["next_steps"])

    def test_unsupported_refuses_devices_with_enabled_methods_and_unknown(self):
        for device in ("android-phone", "iphone", "ipad", "toaster"):
            code = cli.main(["unsupported", "--device", device, "--output", str(self.dir / "o")], out=self.out_lines.append)
            self.assertEqual(code, 4)
            self.assertFalse((self.dir / "o").exists())


class RunsAsModuleTest(unittest.TestCase):
    def test_python_m_methods(self):
        res = subprocess.run([sys.executable, "-m", "mobile_scanner", "methods"], cwd=str(ROOT / "Engine"),
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("ENABLED   android-bugreport-file", res.stdout)
        self.assertIn("DISABLED  ios-encrypted-backup-mvt", res.stdout)


if __name__ == "__main__":
    unittest.main()


class GuidedModeTests(Workspace):
    def run_guided(self, answers_list, pause=False):
        with mock.patch.object(cli, "default_output", return_value=str(self.dir / "out")):
            argv = ["guided"] + (["--pause"] if pause else [])
            return cli.main(argv, ask=answers(answers_list), out=self.out_lines.append)

    def test_android_path_with_echap_list(self):
        src = self.write("bugreport.zip", F.bugreport_zip())
        ioc = self.write("ioc.stix2", F.stix_bundle())
        code = self.run_guided(["2", f'"{src}"', ioc, "Y", ""] + CONSENT + [""])
        self.assertEqual(code, 0, self.out_lines)
        data = json.loads(F.read_out(self.dir / "out", "report.json"))
        self.assertEqual(data["overall"], R.KNOWN)
        self.assertTrue(any("CC BY 4.0" in a for a in data["attributions"]))
        self.assertIn("developer.android.com", "\n".join(self.out_lines))

    def test_other_device_and_quit(self):
        self.assertEqual(self.run_guided(["3", "2", ""]), 0)
        self.assertEqual(json.loads(F.read_out(self.dir / "out", "report.json"))["overall"], R.UNSUPPORTED)
        self.out_lines.clear()
        for p in (self.dir / "out").iterdir():
            p.unlink()
        (self.dir / "out").rmdir()
        self.assertEqual(self.run_guided(["Q"]), 0)
        self.assertFalse((self.dir / "out").exists())

    def test_end_of_input_stops_and_pause_waits(self):
        def ask(prompt):
            raise EOFError()
        code = cli.main(["guided", "--pause"], ask=ask, out=self.out_lines.append)
        self.assertEqual(code, 2)
        prompts = []
        def ask2(prompt):
            prompts.append(prompt)
            return "Q"
        cli.main(["guided", "--pause"], ask=ask2, out=self.out_lines.append)
        self.assertIn("Press Enter to close", prompts[-1])

    def test_ios_choice_respects_method_state(self):
        if not methods.METHODS["ios-backup-metadata"].enabled:
            self.assertEqual(self.run_guided(["1"]), 3)
        with mock.patch.object(cli.ios_backup, "default_backup_roots", return_value=[str(self.dir / "none")]):
            import dataclasses
            on = mock.patch.dict(methods.METHODS, {"ios-backup-metadata": dataclasses.replace(methods.METHODS["ios-backup-metadata"], enabled=True)})
            with on:
                self.assertEqual(self.run_guided(["1"] + CONSENT + [""]), 0)
        self.assertIn("support.apple.com/en-us/108967", "\n".join(self.out_lines))


class RunLogTests(Workspace):
    def test_log_records_steps_without_personal_data(self):
        code, src, out, data, text = self.scan(indicators_text=F.stix_bundle())
        log = F.read_out(out, "scan.log")
        for step in ("start", "consent", "indicators", "source", "output_ready", "parsed", "source_unchanged", "report_written"):
            self.assertRegex(log, rf"\b{step}\b", step)
        self.assertIn("packages=4", log)
        self.assertIn("overall=known", log)
        for label, value in F.PII.items():
            self.assertNotIn(value, log, label)
        self.assertNotIn(str(self.dir), log)
        self.assertIn("scan.log", "\n".join(self.out_lines))

    def test_internal_error_leaves_log_and_incomplete_report(self):
        secret_path = str(self.dir / "jane-private-folder")
        with mock.patch.object(cli.bugreport, "parse", side_effect=RuntimeError(f"boom in {secret_path} for {F.PII['email']}")):
            code, src, out, data, text = self.scan(indicators_text=F.stix_bundle())
        self.assertEqual(code, 5)
        self.assertEqual(data["overall"], R.INCOMPLETE)
        self.assertIn("internal error", data["findings"][0]["title"])
        log = F.read_out(out, "scan.log")
        self.assertIn("error where=unexpected type=RuntimeError", log)
        self.assertIn("frame file=cli.py", log)
        self.assertNotIn("boom", log)
        self.assertNotIn(F.PII["email"], log)
        self.assertNotIn(str(self.dir), log)
        self.assertIn("internal error (RuntimeError)", "\n".join(self.out_lines))

    def test_error_before_output_folder_does_not_crash(self):
        src = self.write("bugreport.zip", F.bugreport_zip())
        with mock.patch.object(cli.safeinput, "describe_source", side_effect=ValueError("odd")):
            code = self.run_cli(["bugreport", "--file", src, "--output", str(self.dir / "o")])
        self.assertEqual(code, 5)
        self.assertFalse((self.dir / "o").exists())

    def test_verbose_prints_log_lines(self):
        src = self.write("bugreport.zip", F.bugreport_zip())
        code = self.run_cli(["bugreport", "--file", src, "--output", str(self.dir / "o"), "--verbose"])
        self.assertEqual(code, 0)
        self.assertTrue(any(l.startswith("[log]") and "parsed" in l for l in self.out_lines))

    def test_refusal_writes_no_log(self):
        code = self.run_cli(["bugreport", "--file", "x", "--output", str(self.dir / "o")], ["no"])
        self.assertEqual(code, 2)
        self.assertFalse((self.dir / "o").exists())
