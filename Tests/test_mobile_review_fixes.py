"""Regression tests for the independent review of PR #19 (revision 92006bc). Synthetic data only.

One class per review item. Each test reproduces the reviewer's case and checks the fix.
"""
import dataclasses
import json
import os
import re
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Engine"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import mobile_fixtures as F  # noqa: E402
from mobile_scanner import analysis, bugreport, cli, indicators, ios_backup, methods, runlog, storage  # noqa: E402
from mobile_scanner import report as R  # noqa: E402
from mobile_scanner.redact import Redactor  # noqa: E402

CONSENT = ["YES", "YES", "NO", "I CONSENT"]
SERVER = (ROOT / "Engine" / "Toolkit Server.ps1").read_text(encoding="utf-8")
DASHBOARD = (ROOT / "Engine" / "Live Toolkit.html").read_text(encoding="utf-8")
PERSON = "Jordan Fixture-Person"


def answers(values):
    it = iter(values)
    return lambda prompt: next(it)


def ios_enabled():
    return mock.patch.dict(methods.METHODS, {"ios-backup-metadata": dataclasses.replace(methods.METHODS["ios-backup-metadata"], enabled=True)})


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.lines = []

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data):
        p = self.dir / name
        p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return str(p)

    def run_cli(self, argv, ask_values=CONSENT):
        return cli.main(argv, ask=answers(ask_values), out=self.lines.append)

    def outputs(self, out):
        data = F.read_out(out, "report.json") if F.has_out(out, "report.json") else ""
        text = F.read_out(out, "report.txt") if F.has_out(out, "report.txt") else ""
        log = F.read_out(out, "scan.log") if F.has_out(out, "scan.log") else ""
        return data, text, log, "\n".join(self.lines)

    def android(self, report=None, ioc=None, out="out", extra=()):
        src = self.write("bugreport.zip", F.bugreport_zip(report) if report is not None else F.bugreport_zip())
        argv = ["bugreport", "--file", src, "--output", str(self.dir / out)] + list(extra)
        if ioc is not None:
            argv += ["--stalkerware-indicators", self.write("ioc.stix2", ioc)]
        code = self.run_cli(argv)
        data = json.loads(F.read_out(self.dir / out, "report.json")) if F.has_out(self.dir / out, "report.json") else None
        return code, data

    def ios(self, folder, ioc=None, out="out"):
        argv = ["ios-backup", "--backup", folder, "--output", str(self.dir / out)]
        if ioc is not None:
            argv += ["--stalkerware-indicators", self.write("ioc-ios.stix2", ioc)]
        with ios_enabled():
            code = self.run_cli(argv)
        data = json.loads(F.read_out(self.dir / out, "report.json")) if F.has_out(self.dir / out, "report.json") else None
        return code, data


# 1 -----------------------------------------------------------------------------------------------
class LegacyRoutesDisabledTests(unittest.TestCase):
    ROUTES = ("/api/mobile-scan", "/api/android-uninstall", "/api/apple-action", "/api/apple-spyware-check", "/api/android-spyware-check")

    def test_gate_is_off(self):
        self.assertRegex(SERVER, r"\$legacyMobileRoutesEnabled\s*=\s*\$false")
        self.assertNotRegex(SERVER, r"\$legacyMobileRoutesEnabled\s*=\s*\$true")

    def test_every_legacy_route_refuses_before_running(self):
        for route in self.ROUTES:
            m = re.search(r"'" + re.escape(route) + r"'\s*\{(.{0,400})", SERVER, re.S)
            self.assertIsNotNone(m, route)
            body = m.group(1)
            self.assertRegex(body.split("\n")[1] if body.startswith("\n") else body, r"Test-LegacyMobileRoute|legacyMobileRoutesEnabled",
                             f"{route} must check the gate first")
            self.assertLess(body.find("legacyMobile"), 120, f"{route}: gate must be the first statement")

    def test_dashboard_does_not_offer_legacy_actions(self):
        for route in self.ROUTES:
            for m in re.finditer(re.escape(route), DASHBOARD):
                window = DASHBOARD[max(0, m.start() - 600):m.start()]
                self.assertIn("LEGACY_MOBILE_DISABLED", window, f"{route} call in the dashboard is not behind the disabled flag")


# 2 -----------------------------------------------------------------------------------------------
class ConsentBeforeAnyBackupReadTests(Base):
    def _no_reads(self):
        boom = AssertionError("backup data opened before consent")
        return (mock.patch.object(ios_backup, "read", side_effect=boom),
                mock.patch.object(cli.os, "listdir", side_effect=boom),
                mock.patch.object(ios_backup, "_read_plist", side_effect=boom))

    def test_ios_list_refusal_opens_nothing(self):
        F.write_ios_backup(str(self.dir / "Backup"))
        a, b, c = self._no_reads()
        with ios_enabled(), a, b, c:
            code = self.run_cli(["ios-list", "--root", str(self.dir / "Backup")], ["no"])
        self.assertEqual(code, 2)
        self.assertNotIn(F.IOS_PII["udid"], "\n".join(self.lines))

    def test_guided_refusal_opens_nothing(self):
        F.write_ios_backup(str(self.dir / "Backup"))
        a, b, c = self._no_reads()
        with ios_enabled(), a, b, c, mock.patch.object(ios_backup, "default_backup_roots", return_value=[str(self.dir / "Backup")]), \
                mock.patch.object(cli, "default_output", return_value=str(self.dir / "out")):
            code = self.run_cli(["guided"], ["1", "no"])
        self.assertEqual(code, 2)
        self.assertFalse((self.dir / "out").exists())

    def test_guided_consent_is_asked_once_and_covers_the_scan(self):
        F.write_ios_backup(str(self.dir / "Backup"))
        prompts = []
        it = iter(["1"] + CONSENT + ["1", "", ""])

        def ask(p):
            prompts.append(p)
            return next(it)
        with ios_enabled(), mock.patch.object(ios_backup, "default_backup_roots", return_value=[str(self.dir / "Backup")]), \
                mock.patch.object(cli, "default_output", return_value=str(self.dir / "out")):
            code = cli.main(["guided"], ask=ask, out=self.lines.append)
        self.assertEqual(code, 0, self.lines)
        self.assertEqual(sum("I CONSENT" in p for p in prompts), 1)
        self.assertTrue(any("EVERY iPhone/iPad backup" in l for l in self.lines))

    def test_bugreport_refusal_opens_nothing(self):
        src = self.write("bugreport.zip", F.bugreport_zip())
        with mock.patch("builtins.open", side_effect=AssertionError("opened")):
            code = self.run_cli(["bugreport", "--file", src, "--output", str(self.dir / "o")], ["no"])
        self.assertEqual(code, 2)


# 3 -----------------------------------------------------------------------------------------------
class StorageTests(Base):
    def test_unverifiable_storage_is_refused(self):
        if os.name == "nt":
            self.skipTest("Windows always has a verified option (BitLocker or DPAPI)")
        with mock.patch.object(storage, "_filevault_on", return_value=False):
            self.assertRaises(storage.OutputRefused, F.REAL_VERIFY_ENCRYPTED, str(self.dir))

    def test_refused_storage_writes_nothing(self):
        def refuse(path):
            raise storage.OutputRefused("not encrypted")
        with mock.patch.object(storage, "verify_encrypted", side_effect=refuse):
            code, data = self.android(ioc=F.stix_bundle())
        self.assertEqual(code, 4)
        self.assertFalse((self.dir / "out").exists())

    def test_network_and_device_paths_are_refused(self):
        for p in ("\\\\server\\share\\out", "//server/share/out", "\\\\?\\C:\\out"):
            self.assertRaises(storage.OutputRefused, storage.check_output_path, p)

    def test_link_in_path_is_refused(self):
        real = self.dir / "real"
        real.mkdir()
        link = self.dir / "link"
        try:
            os.symlink(real, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("cannot create links here")
        self.assertRaises(storage.OutputRefused, storage.check_output_path, str(link / "out"))
        code, data = self.android(out="link/out")
        self.assertEqual(code, 4)
        self.assertEqual(list(real.iterdir()), [])

    def test_inputs_inside_a_linked_folder_are_refused(self):
        real = self.dir / "real"
        real.mkdir()
        (real / "bugreport.zip").write_bytes(F.bugreport_zip())
        link = self.dir / "link"
        try:
            os.symlink(real, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("cannot create links here")
        code = self.run_cli(["bugreport", "--file", str(link / "bugreport.zip"), "--output", str(self.dir / "o")])
        self.assertEqual(code, 4)
        self.assertFalse((self.dir / "o").exists())

    def test_only_root_owned_links_under_the_root_are_accepted(self):
        with mock.patch.object(storage.os, "name", "posix"):
            self.assertFalse(storage._system_link(str(self.dir)))          # not directly under /
        if os.name != "nt" and os.path.islink("/var") and os.lstat("/var").st_uid == 0:
            self.assertFalse(storage.has_reparse_point("/var/tmp"))       # macOS system link

    def test_cloud_synced_folders_are_refused(self):
        cloud = self.dir / "OneDrive"
        with mock.patch.dict(os.environ, {"OneDrive": str(cloud)}):
            self.assertRaises(storage.OutputRefused, storage.check_output_path, str(cloud / "Reports"))
        for name in ("Dropbox", "Google Drive", "OneDrive - Example Org"):
            self.assertRaises(storage.OutputRefused, storage.check_output_path, str(self.dir / name / "r"))

    def test_staged_files_are_not_visible_until_commit(self):
        out = storage.Output(str(self.dir), "test-unencrypted")
        out.stage("report.json", "{}")
        self.assertEqual(F.out_names(self.dir), [".report.json.partial"])
        out.commit()
        self.assertEqual(F.out_names(self.dir), ["report.json"])

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_acl_is_read_back_and_verified(self):
        calls = []
        real = storage.verify_acl_windows
        with mock.patch.object(storage, "verify_acl_windows", side_effect=lambda *a: (calls.append(a), real(*a))):
            code, data = self.android(ioc=F.stix_bundle())
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_acl_with_extra_entry_is_refused(self):
        import subprocess
        d = self.dir / "acl"
        d.mkdir()
        subprocess.run(["icacls", str(d), "/grant", "*S-1-1-0:(R)"], capture_output=True)
        ps, root = storage._powershell()
        self.assertRaises(storage.OutputRefused, storage.verify_acl_windows, str(d), storage._current_sid(root), ps)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_dpapi_round_trip_and_files_are_not_plain_text(self):
        sealed = storage.protect(b"synthetic report")
        self.assertNotIn(b"synthetic report", sealed)
        self.assertEqual(storage.unprotect(sealed), b"synthetic report")
        code, data = self.android(ioc=F.stix_bundle())
        self.assertEqual(code, 0, self.lines)
        out = self.dir / "out"
        self.assertTrue(F.has_out(out, "report.json"))
        for p in out.iterdir():
            if p.name.endswith(storage.PROTECTED_SUFFIX):
                self.assertNotIn(b"Overall", p.read_bytes())


# 4 -----------------------------------------------------------------------------------------------
class StructuredLogTests(Base):
    def test_personal_name_in_exception_never_reaches_log(self):
        with mock.patch.object(cli.bugreport, "parse", side_effect=ValueError(f"cannot parse line from {PERSON}")):
            code, data = self.android(ioc=F.stix_bundle())
        self.assertEqual(code, 5)
        data_s, text, log, console = self.outputs(self.dir / "out")
        self.assertNotIn("Jordan", log)
        self.assertNotIn("Jordan", data_s + text)
        self.assertIn("type=ValueError", log)

    def test_custom_exception_type_names_are_not_logged(self):
        exc_type = type("JordanFixturePersonError", (Exception,), {})
        log = runlog.RunLog("t")
        log.error("x", exc_type("Jordan"))
        self.assertNotIn("Jordan", log.text())
        self.assertIn("type=Other", log.text())

    def test_free_text_values_and_unknown_events_are_withheld(self):
        log = runlog.RunLog("t")
        log.step("parsed", kind=f"zip {PERSON}", lines=3)
        log.step("parsed", device_class="C:\\Users\\jordan\\x")
        log.step("made_up_event", secret=PERSON)
        log.step("source", size=1, note=PERSON)
        text = log.text()
        self.assertNotIn("Jordan", text)
        self.assertNotIn("jordan", text)
        self.assertIn("kind=[withheld]", text)
        self.assertIn("unlisted_event", text)
        self.assertIn("dropped_fields=1", text)

    def test_no_advice_to_send_logs(self):
        sources = "".join((ROOT / "Engine" / "mobile_scanner" / n).read_text(encoding="utf-8") for n in os.listdir(ROOT / "Engine" / "mobile_scanner") if n.endswith(".py"))
        docs = (ROOT / "Docs" / "Mobile and Wearable Scanner.md").read_text(encoding="utf-8")
        for blob in (sources, docs):
            self.assertNotRegex(blob, r"(?i)send\W+(\w+\W+){0,3}scan\.log|scan\.log\W+(\w+\W+){0,8}send|(holds|contains) no personal data")


# 5 -----------------------------------------------------------------------------------------------
class MetadataValidationTests(Base):
    def test_name_in_ios_build_field_is_withheld(self):
        folder = F.write_ios_backup(str(self.dir / "b"), build=PERSON)
        code, data = self.ios(folder, ioc=F.stix_bundle(apps=(F.IOS_SPY_APP,), domains=()))
        self.assertEqual(code, 0)
        for blob in self.outputs(self.dir / "out"):
            self.assertNotIn("Jordan", blob)
        self.assertEqual(data["device"]["build"], "")
        self.assertTrue(any("unexpected format" in e for f in data["findings"] for e in f["evidence"]))

    def test_name_in_ios_product_and_version_fields_is_withheld(self):
        folder = F.write_ios_backup(str(self.dir / "b"), product=PERSON, version=PERSON)
        code, data = self.ios(folder, ioc=F.stix_bundle(apps=(F.IOS_SPY_APP,), domains=()))
        for blob in self.outputs(self.dir / "out"):
            self.assertNotIn("Jordan", blob)

    def test_name_in_android_model_and_version_is_withheld(self):
        text = (F.report_text().replace("[ro.product.model]: [Pixel 7]", f"[ro.product.model]: [{PERSON}]")
                .replace("[ro.build.version.release]: [", f"[ro.build.version.release]: [{PERSON} "))
        self.assertIn(PERSON, text)
        code, data = self.android(text, ioc=F.stix_bundle())
        self.assertEqual(code, 0)
        for blob in self.outputs(self.dir / "out"):
            self.assertNotIn("Jordan", blob)

    def test_name_in_indicator_file_name_and_threat_name(self):
        ioc = self.write(f"{PERSON} list.stix2", F.stix_bundle(name=f"Spy <script>{PERSON}</script>"))
        src = self.write("bugreport.zip", F.bugreport_zip())
        self.run_cli(["bugreport", "--file", src, "--output", str(self.dir / "out"), "--indicators", ioc])
        for blob in self.outputs(self.dir / "out"):
            self.assertNotIn("Jordan", blob)
            self.assertNotIn("<script>", blob)

    def test_validated_formats(self):
        from mobile_scanner import validate as V
        self.assertEqual(V.value("ios_build", "19H384"), "19H384")
        self.assertIsNone(V.value("ios_build", PERSON))
        self.assertEqual(V.value("ios_product_type", "iPad7,5"), "iPad7,5")
        self.assertIsNone(V.value("ios_product_type", "iPhone"))
        self.assertEqual(V.model("SM-G991B"), "SM-G991B")
        self.assertIsNone(V.model(PERSON))
        self.assertIsNone(V.manufacturer(PERSON))


# 6 -----------------------------------------------------------------------------------------------
class IndicatorApplicabilityTests(Base):
    def assert_no_none_known(self, data):
        classes = [f["classification"] for f in data["findings"]]
        self.assertNotIn(R.NONE_KNOWN, classes)
        self.assertIn(R.INCOMPLETE, classes)
        self.assertNotEqual(data["overall"], R.NONE_KNOWN)

    def clean_report(self):
        return F.report_text(spy=False)

    def test_empty_bundle_android(self):
        code, data = self.android(self.clean_report(), ioc=json.dumps({"type": "bundle", "objects": []}))
        self.assertEqual(code, 0)
        self.assert_no_none_known(data)

    def test_only_unsupported_indicators_android(self):
        code, data = self.android(self.clean_report(), ioc=F.stix_bundle(apps=(), domains=()))
        self.assert_no_none_known(data)

    def test_only_unsupported_indicators_ios(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        code, data = self.ios(folder, ioc=F.stix_bundle(apps=(), domains=()))
        self.assert_no_none_known(data)

    def test_domain_only_list_is_not_applicable_to_ios(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        code, data = self.ios(folder, ioc=F.stix_bundle(apps=(), domains=("evil-test.com",)))
        self.assert_no_none_known(data)

    def test_usable_list_still_reports_no_known_indicators(self):
        code, data = self.android(self.clean_report(), ioc=F.stix_bundle())
        self.assertIn(R.NONE_KNOWN, [f["classification"] for f in data["findings"]])


# 7 -----------------------------------------------------------------------------------------------
class DomainMatchingTests(Base):
    def test_reviewer_case_example_com_evil_test(self):
        found = bugreport.DOMAIN_RE.findall("resolved example.com.evil.test ok")
        self.assertEqual(found, ["example.com.evil.test"])
        self.assertEqual(indicators.domain_matches("example.com.evil.test", {"example.com": "x"}), [])

    def test_boundaries(self):
        ind = {"evil.com": "x"}
        self.assertEqual(indicators.domain_matches("evil.com", ind), [("evil.com", True)])
        self.assertEqual(indicators.domain_matches("a.b.evil.com", ind), [("evil.com", False)])
        for other in ("notevil.com", "evil.com.example.org", "evil.co", "evil.comm", "xevil.com"):
            self.assertEqual(indicators.domain_matches(other, ind), [], other)

    def test_extraction_boundaries(self):
        cases = {"x evil.com y": ["evil.com"], "evil.com.": ["evil.com"], "a-evil.com": ["a-evil.com"],
                 "user@evil.com": [], "evil.com_x": [], "https://a.evil.com/p": ["a.evil.com"], "evil.com:8443": ["evil.com"]}
        for text, want in cases.items():
            self.assertEqual(bugreport.DOMAIN_RE.findall(text), want, text)

    def test_end_to_end_no_false_known_match(self):
        report = F.report_text(spy=False) + "\nconnect watched-test.com.evil.test\n"
        code, data = self.android(report, ioc=F.stix_bundle(apps=(), domains=("watched-test.com",)))
        self.assertNotIn(R.KNOWN, [f["classification"] for f in data["findings"]])

    def test_subdomain_is_review_not_known(self):
        report = F.report_text(spy=False) + "\nconnect api.example-bad.com\n"
        code, data = self.android(report, ioc=F.stix_bundle(apps=(), domains=("example-bad.com",)))
        classes = [f["classification"] for f in data["findings"]]
        self.assertNotIn(R.KNOWN, classes)
        self.assertIn(R.SUSPICIOUS, classes)

    def test_stix_semantics(self):
        def load(pattern):
            bundle = {"type": "bundle", "objects": [{"type": "indicator", "id": "indicator--1", "pattern_type": "stix", "pattern": pattern}]}
            return indicators.load(self.write("p.stix2", json.dumps(bundle)), "owner-supplied")
        self.assertEqual(set(load("[app:id = 'a.b']").apps), {"a.b"})
        self.assertEqual(set(load("[app:id = 'a.b'] OR [app:id = 'c.d']").apps), {"a.b", "c.d"})
        self.assertEqual(set(load("[app:id = 'a.b' OR domain-name:value = 'x.com']").domains), {"x.com"})
        for unsupported in ("[app:id = 'a.b'] AND [app:id = 'c.d']", "[app:id != 'a.b']", "NOT [app:id = 'a.b']",
                            "[app:id = 'a.b'] WITHIN 5 SECONDS", "[app:id LIKE 'a.%']", "[app:id = 'a.b' AND network-traffic:dst_port = '1']",
                            "[app:id = 'a.b' OR file:name = 'x']", "[domain-name:value MATCHES 'x']", "[app:id = 'a.b'] FOLLOWEDBY [app:id = 'c.d']"):
            s = load(unsupported)
            self.assertEqual((s.apps, s.domains, s.unsupported), ({}, {}, 1), unsupported)
        s = load("[app:id = 'a.b']")
        s2 = indicators.load(self.write("q.stix2", json.dumps({"type": "bundle", "objects": [
            {"type": "indicator", "id": "i", "pattern_type": "pcre", "pattern": "[app:id = 'a.b']"}]})), "owner-supplied")
        self.assertEqual(s2.apps, {})


# 8 -----------------------------------------------------------------------------------------------
class OutputPathOrderTests(Base):
    def test_output_inside_backup_creates_nothing(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        before = sorted(os.listdir(folder))
        with ios_enabled():
            code = self.run_cli(["ios-backup", "--backup", folder, "--output", os.path.join(folder, "report")])
        self.assertEqual(code, 4)
        self.assertEqual(sorted(os.listdir(folder)), before)

    def test_output_inside_default_backup_root_is_refused(self):
        root = self.dir / "MobileSync" / "Backup"
        folder = F.write_ios_backup(str(root))
        with ios_enabled(), mock.patch.object(ios_backup, "default_backup_roots", return_value=[str(root)]):
            code = self.run_cli(["ios-backup", "--backup", folder, "--output", str(root / "report")])
        self.assertEqual(code, 4)
        self.assertFalse((root / "report").exists())

    def test_output_checked_before_backup_is_read(self):
        folder = F.write_ios_backup(str(self.dir / "b"))
        with ios_enabled(), mock.patch.object(ios_backup, "read", side_effect=AssertionError("read first")):
            code = self.run_cli(["ios-backup", "--backup", folder, "--output", "\\\\server\\share\\x"])
        self.assertEqual(code, 4)


# 9 -----------------------------------------------------------------------------------------------
class PythonDiscoveryTests(unittest.TestCase):
    def setUp(self):
        m = re.search(r"function Find-TrustedPython\s*\{(.*?)\n\}", SERVER, re.S)
        self.assertIsNotNone(m, "Find-TrustedPython missing")
        self.body = m.group(1)
        r = re.search(r"'phone-check'\s*\{(.*?)\n\s{28}\}", SERVER, re.S)
        self.assertIsNotNone(r)
        self.route = r.group(1)

    def test_uses_registry_and_signature_not_path_or_launcher(self):
        self.assertIn("PythonCore", self.body)
        self.assertIn("Get-AuthenticodeSignature", self.body)
        self.assertIn("Python Software Foundation", self.body)
        self.assertNotRegex(self.body, r"Get-Command|\$env:PATH|py\.exe|WindowsApps.*-notlike")
        self.assertNotIn("$env:LOCALAPPDATA", self.body)

    def test_runs_isolated_launcher_not_module_search(self):
        self.assertIn("'-I'", self.route)
        self.assertIn("run_mobile_scanner.py", self.route)
        self.assertNotIn("'-m'", self.route)
        self.assertTrue((ROOT / "Engine" / "run_mobile_scanner.py").exists())

    def test_launcher_ignores_environment_and_current_directory(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            evil = Path(d) / "mobile_scanner"
            evil.mkdir()
            (evil / "__init__.py").write_text("raise SystemExit('substituted module ran')\n")
            env = dict(os.environ, PYTHONPATH=d)
            res = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "Engine" / "run_mobile_scanner.py"), "methods"],
                                 cwd=d, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("substituted", res.stdout + res.stderr)

    def test_launcher_refuses_without_isolated_mode(self):
        import subprocess
        res = subprocess.run([sys.executable, str(ROOT / "Engine" / "run_mobile_scanner.py"), "methods"],
                             capture_output=True, text=True, timeout=60)
        self.assertNotEqual(res.returncode, 0)


# 10 ----------------------------------------------------------------------------------------------
class RobustnessTests(Base):
    def test_bounded_memory_on_large_report(self):
        def lines():
            yield "== dumpstate: 2026-12-10 09:15:00"
            for i in range(400000):
                yield f"12-10 09:15:00.000  1000  1000 I tag: line {i} some log text with value={i * 7} and host h{i % 50}.example-log.com"
        tracemalloc.start()
        br = bugreport.parse(lines())
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertEqual(br.lines, 400001)
        self.assertLess(peak, 40 * 1024 * 1024, f"peak {peak} bytes")

    def test_domain_flood_is_bounded_and_reported(self):
        with mock.patch.object(bugreport, "MAX_DOMAINS", 100):
            extra = "\n".join(f"seen host{i}.flood-test.com" for i in range(500))
            br = bugreport.parse(iter((F.report_text() + "\n" + extra).splitlines()))
            self.assertTrue(br.domains_truncated)
            self.assertLessEqual(len(br.domains), 110)
            fs = analysis.analyse(br, [], Redactor())
            self.assertTrue(any("too many domains" in f.title for f in fs))

    def test_interrupted_scan_leaves_only_an_incomplete_report(self):
        with mock.patch.object(cli.bugreport, "parse", side_effect=KeyboardInterrupt()):
            code, data = self.android(ioc=F.stix_bundle())
        self.assertEqual(code, 2)
        self.assertEqual(data["overall"], R.INCOMPLETE)
        self.assertIn("stopped before it finished", data["findings"][0]["title"])
        self.assertFalse(any(n.endswith(".partial") for n in os.listdir(self.dir / "out")))

    def test_failed_write_leaves_no_partial_report(self):
        real = storage.Output.stage
        state = {"n": 0}

        def flaky(self_, name, text):
            state["n"] += 1
            if state["n"] == 2:
                raise OSError(28, "No space left on device")
            return real(self_, name, text)
        with mock.patch.object(storage.Output, "stage", flaky):
            code, data = self.android(ioc=F.stix_bundle())
        self.assertEqual(code, 5)
        names = os.listdir(self.dir / "out")
        self.assertFalse(any(n.endswith(".partial") for n in names), names)
        # Whatever was committed is the internal-error report, never half of the real one.
        self.assertEqual(data["overall"], R.INCOMPLETE)

    def test_rename_failure_during_commit(self):
        with mock.patch.object(storage.os, "rename", side_effect=OSError(5, "denied")):
            code, data = self.android(ioc=F.stix_bundle())
        self.assertEqual(code, 5)
        self.assertIsNone(data)
        self.assertFalse(any(n.endswith(".json") or n.endswith(".txt") for n in os.listdir(self.dir / "out")))

    def test_recovery_after_crash_uses_a_new_folder(self):
        out = self.dir / "out"
        out.mkdir()
        (out / ".report.json.partial").write_text("left over")
        code, data = self.android(ioc=F.stix_bundle())
        self.assertEqual(code, 4)          # never mixed with leftovers
        code, data = self.android(ioc=F.stix_bundle(), out="out2")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
