"""Real Windows integrations that change machine state: Task Scheduler and Defender.

These run ONLY when PCST_DISPOSABLE_WINDOWS=1, which the CI workflow sets on GitHub's
throw-away Windows runners. Never set it on a personal computer. Nothing here disables
Defender, the firewall or UAC; the EICAR test file is the industry-standard harmless
antivirus test string, assembled at runtime so it never exists in the repository.

Each test works on a private copy of Engine/ in a temp folder, so tamper tests never touch
the checkout and the install-permission check sees a folder only the runner account owns.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DISPOSABLE = os.name == "nt" and os.environ.get("PCST_DISPOSABLE_WINDOWS") == "1"
REAL_REPORTS = Path(os.environ.get("LOCALAPPDATA", "")) / "PC Security Toolkit Reviews"


# Windows PowerShell started from a PowerShell 7 parent inherits a module path that
# breaks Get-Acl and Get-AuthenticodeSignature; let powershell.exe build its own.
def clean_env(env=None):
    env = dict(os.environ if env is None else env)
    # Windows environment keys are case-insensitive (os.environ upper-cases them).
    return {k: v for k, v in env.items() if k.upper() != "PSMODULEPATH"}


def ps(command, env=None, timeout=120):
    return subprocess.run(["powershell.exe", "-NoProfile", "-Command", command], env=clean_env(env), text=True,
                          capture_output=True, timeout=timeout)


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


class ScheduledBootstrapOrderTests(unittest.TestCase):
    """Static checks that run everywhere: verification happens before any module is loaded."""

    def test_modules_load_only_after_the_task_hash_comparison(self):
        text = (ROOT / "Engine/Owner Security Review.ps1").read_text(encoding="utf-8")
        compare = text.index("$recorded -cne $bootstrap.hash")
        load = text.index("foreach ($module in $script:SupportingModules) { . (Join-Path $PSScriptRoot $module) }")
        self.assertLess(compare, load)
        # No other dot-source of a supporting module before the comparison.
        self.assertNotRegex(text[:compare], r"(?m)^\. \(Join-Path \$PSScriptRoot")
        # Locks are released only after loading.
        self.assertLess(load, text.index("foreach ($l in $script:BootstrapLocks) { $l.Dispose() }"))

    def test_every_loaded_module_is_covered_by_the_integrity_hash(self):
        text = (ROOT / "Engine/Owner Security Review.ps1").read_text(encoding="utf-8")
        import re as _re
        names = _re.search(r"\$script:IntegrityFileNames = @\(([^)]*)\)", text).group(1)
        modules = _re.search(r"\$script:SupportingModules = @\(([^)]*)\)", text).group(1)
        integrity = set(_re.findall(r"'([^']+)'", names))
        for m in _re.findall(r"'([^']+)'", modules):
            self.assertIn(m, integrity)
        self.assertIn("Owner Security Review.ps1", integrity)

    def test_scheduled_run_rechecks_permissions(self):
        text = (ROOT / "Engine/Owner Security Review.ps1").read_text(encoding="utf-8")
        body = text[text.index("function Invoke-ScheduledReview"):]
        self.assertLess(body.index("Get-InstallAclProblems"), body.index("Get-OwnerHealth"))


@unittest.skipUnless(DISPOSABLE, "Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)")
class DisposableWindowsIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST integration ")
        self.root = Path(self.temp.name).resolve()
        self.toolkit = self.root / "Toolkit"
        shutil.copytree(ROOT / "Engine", self.toolkit / "Engine")
        self.script = self.toolkit / "Engine/Owner Security Review.ps1"
        self.local = self.root / "LocalAppData"
        self.local.mkdir()
        (self.root / "Roaming").mkdir()
        self.env = clean_env(dict(os.environ, USERPROFILE=str(self.root), LOCALAPPDATA=str(self.local),
                                  APPDATA=str(self.root / "Roaming")))
        self.task = ps("'PCSecurityToolkit-Review-' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value").stdout.strip()
        self.assertTrue(self.task.startswith("PCSecurityToolkit-Review-S-1-"), self.task)
        self.real_reports_before = set(REAL_REPORTS.glob("review-*.json")) if REAL_REPORTS.exists() else set()

    def tearDown(self):
        ps(f"Unregister-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' -Confirm:$false -ErrorAction SilentlyContinue")
        if REAL_REPORTS.exists():
            for report in set(REAL_REPORTS.glob("review-*.json")) - self.real_reports_before:
                report.unlink()
        self.temp.cleanup()

    def menu(self, *answers, timeout=120):
        return subprocess.run(["powershell.exe", "-NoProfile", "-File", str(self.script)],
                              input="\n".join(("YES",) + answers + ("0",)) + "\n", env=self.env, text=True,
                              encoding="utf-8", errors="replace", capture_output=True, timeout=timeout)

    def scheduled(self, action="ScheduledReview", timeout=120):
        return subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(self.script),
                               "-Action", action], env=self.env, text=True, capture_output=True, timeout=timeout)

    def task_exists(self):
        return ps(f"[bool](Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' -ErrorAction SilentlyContinue)").stdout.strip() == "True"

    def reports(self):
        folder = self.local / "PC Security Toolkit Reviews"
        return list(folder.glob("review-*.json")) if folder.exists() else []

    def start_and_wait(self, timeout_s):
        """Start the task through Task Scheduler and wait until it is no longer running."""
        out = ps(f"""Start-ScheduledTask -TaskName '{self.task}' -TaskPath '\\'
            $deadline = (Get-Date).AddSeconds({timeout_s})
            do {{ Start-Sleep -Seconds 3; $t = Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' }}
            while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline)
            Start-Sleep -Seconds 2
            $i = Get-ScheduledTaskInfo -TaskName '{self.task}' -TaskPath '\\'
            @{{ state = [string]$t.State; lastRun = [string]$i.LastRunTime; result = [int64]$i.LastTaskResult }} | ConvertTo-Json""",
                 timeout=timeout_s + 60)
        self.assertEqual(out.returncode, 0, out.stderr)
        info = json.loads(out.stdout)
        print("Task Scheduler run:", json.dumps({**info, "result": "0x%X" % (info["result"] & 0xFFFFFFFF)}))
        return info

    def register(self, quickscan=False):
        out = self.menu("3", "7", "QUICKSCAN" if quickscan else "", "ENABLE")
        self.assertTrue(self.task_exists(), out.stdout + out.stderr)
        self.assertIn("Task definition check passed", out.stdout, out.stdout + out.stderr)
        return out

    # ---- Task Scheduler -------------------------------------------------------------------

    def test_schedule_register_inspect_run_and_remove(self):
        self.register()
        info = json.loads(ps(f"""$t = Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\'
            @{{ runLevel = [string]$t.Principal.RunLevel; logon = [string]$t.Principal.LogonType
               execute = $t.Actions[0].Execute; args = $t.Actions[0].Arguments; actions = @($t.Actions).Count
               interval = $t.Triggers[0].DaysInterval; description = $t.Description }} | ConvertTo-Json""").stdout)
        print("Registered task:", json.dumps(info))
        self.assertEqual(info["runLevel"], "Limited")
        self.assertEqual(info["logon"], "Interactive")
        self.assertEqual(info["actions"], 1)
        self.assertTrue(info["execute"].lower().endswith("windowspowershell\\v1.0\\powershell.exe"))
        self.assertIn(str(self.script), info["args"])
        self.assertIn("-Action ScheduledReview", info["args"])
        self.assertNotIn("ScheduledDefenderReview", info["args"])
        self.assertEqual(info["interval"], 7)
        self.assertRegex(info["description"], r"\[pcst-integrity sha256=[0-9a-f]{64}\]")
        # Run the registered action exactly as the scheduler would, with fixture app data.
        run = self.scheduled()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(len(self.reports()), 1)
        report = json.loads(self.reports()[0].read_text(encoding="utf-8-sig"))
        self.assertEqual(report["defenderQuickScan"], "not_requested")
        # Task Scheduler itself must run it successfully: LastTaskResult 0x0 and a new report.
        info = self.start_and_wait(120)
        self.assertEqual(info["result"], 0, "Task Scheduler must report 0x0")
        self.assertTrue(set(REAL_REPORTS.glob("review-*.json")) - self.real_reports_before,
                        "the scheduled run must write a review report")
        status = self.menu("4")
        self.assertIn("Task definition check passed", status.stdout, status.stdout + status.stderr)
        self.assertIn("Last result: Last run succeeded (0x0)", status.stdout, status.stdout)
        # Re-enabling must not overwrite the existing task.
        again = self.menu("3")
        self.assertIn("Remove the existing schedule", again.stdout)
        removed = self.menu("5", "REMOVE")
        self.assertIn("Schedule removed", removed.stdout, removed.stdout + removed.stderr)
        self.assertFalse(self.task_exists(), "removal must be verified")

    def test_scheduled_defender_quickscan_runs_through_task_scheduler(self):
        if not self.defender_available():
            self.skipTest("Microsoft Defender antimalware service is not running on this runner")
        self.register(quickscan=True)
        args = ps(f"(Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\').Actions[0].Arguments").stdout
        self.assertIn("-Action ScheduledDefenderReview", args)
        info = self.start_and_wait(1500)
        new = sorted(set(REAL_REPORTS.glob("review-*.json")) - self.real_reports_before)
        self.assertTrue(new, "the scheduled Defender run must write a review report")
        report = json.loads(new[-1].read_text(encoding="utf-8-sig"))
        print("Scheduled QuickScan report state:", report.get("defenderQuickScan"))
        self.assertEqual(report["defenderQuickScan"], "command_completed_review_defender_history")
        self.assertEqual(info["result"], 0, "Task Scheduler must report 0x0")

    def assert_refuses_tampered(self, label):
        run = self.scheduled()
        self.assertNotEqual(run.returncode, 0, f"{label}: scheduled run must refuse")
        self.assertIn("will not run", run.stdout + run.stderr, run.stdout + run.stderr)
        self.assertEqual(self.reports(), [], f"{label}: no report may be written")
        status = self.menu("4")
        self.assertIn("Task definition check FAILED", status.stdout, status.stdout + status.stderr)
        # The owner can still remove it because its action is this installation.
        removed = self.menu("5", "REMOVE")
        self.assertIn("Schedule removed", removed.stdout, removed.stdout + removed.stderr)
        self.assertFalse(self.task_exists())

    def test_tampered_run_level_is_refused(self):
        self.register()
        out = ps(f"""$p = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest
            Set-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' -Principal $p -ErrorAction Stop | Out-Null
            [string](Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\').Principal.RunLevel""")
        self.assertEqual(out.stdout.strip(), "Highest", out.stderr)
        self.assert_refuses_tampered("run level")

    def test_extra_action_is_refused(self):
        self.register()
        out = ps(f"""$t = Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\'
            $extra = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c rem added'
            Set-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' -Action @($t.Actions[0], $extra) -ErrorAction Stop | Out-Null
            @((Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\').Actions).Count""")
        self.assertEqual(out.stdout.strip(), "2", out.stderr)
        self.assert_refuses_tampered("extra action")

    def test_toolkit_file_changed_after_registration_is_refused(self):
        self.register()
        policy = self.toolkit / "Engine/Guest Policy.ps1"
        with open(policy, "a", encoding="utf-8") as f:
            f.write("\r\n# changed after the schedule was registered\r\n")
        self.assert_refuses_tampered("modified script")

    def test_tampered_module_code_never_runs_before_the_integrity_check(self):
        # A supporting module gains top-level code after registration. The scheduled run must
        # refuse before loading it, so the payload's marker file is never created.
        self.register()
        marker = self.root / "payload-ran.txt"
        module = self.toolkit / "Engine/Owner Review Policy.ps1"
        with open(module, "a", encoding="utf-8") as f:
            f.write(f"\r\nSet-Content -LiteralPath {ps_quote(marker)} -Value 'loaded before verification'\r\n")
        run = self.scheduled()
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("no supporting module was loaded", run.stderr, run.stdout + run.stderr)
        self.assertFalse(marker.exists(), "tampered module code ran before the integrity check")
        self.assertEqual(self.reports(), [])
        # Through Task Scheduler as well.
        info = self.start_and_wait(120)
        self.assertNotEqual(info["result"], 0, "Task Scheduler must report a failure for a tampered install")
        self.assertFalse(marker.exists(), "tampered module code ran under Task Scheduler")

    def test_integrity_files_are_locked_while_they_load(self):
        # The same lock the bootstrap holds: read sharing only, so writes, renames and deletes
        # of a verified file fail until loading has finished.
        module = self.toolkit / "Engine/Guest Policy.ps1"
        out = ps(f"""$s = [IO.File]::Open({ps_quote(module)}, 'Open', 'Read', 'Read')
            $r = @{{}}
            try {{ [IO.File]::AppendAllText({ps_quote(module)}, '#x'); $r.write = 'allowed' }} catch {{ $r.write = 'denied' }}
            try {{ Rename-Item -LiteralPath {ps_quote(module)} -NewName 'moved.ps1' -ErrorAction Stop; $r.rename = 'allowed' }} catch {{ $r.rename = 'denied' }}
            try {{ Rename-Item -LiteralPath {ps_quote(self.toolkit / "Engine")} -NewName 'Engine2' -ErrorAction Stop; $r.folder = 'allowed' }} catch {{ $r.folder = 'denied' }}
            try {{ $null = Get-Content -LiteralPath {ps_quote(module)} -Raw -ErrorAction Stop; $r.read = 'allowed' }} catch {{ $r.read = 'denied' }}
            $s.Dispose(); $r | ConvertTo-Json -Compress""")
        result = json.loads(out.stdout.strip().splitlines()[-1])
        print("Lock while loading:", result)
        self.assertEqual(result, {"write": "denied", "rename": "denied", "folder": "denied", "read": "allowed"})

    def test_permissions_widened_after_registration_are_refused_at_run_time(self):
        self.register()
        out = ps(f"""$acl = Get-Acl -LiteralPath {ps_quote(self.toolkit)}
            $users = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
            $rule = New-Object Security.AccessControl.FileSystemAccessRule($users, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($rule); Set-Acl -LiteralPath {ps_quote(self.toolkit)} -AclObject $acl -ErrorAction Stop""")
        self.assertEqual(out.returncode, 0, out.stderr)
        run = self.scheduled()
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("will not run", run.stdout + run.stderr)
        self.assertIn("writable by", run.stderr)
        self.assertEqual(self.reports(), [], "no report may be written")

    def test_specific_other_account_with_write_access_is_refused(self):
        # Not a broad group: one other local account. The allowlist must still refuse it.
        name = "pcst" + os.urandom(3).hex()
        # At most 14 characters, or net user stops to ask a legacy-compatibility question.
        password = "Pc!" + os.urandom(4).hex() + "a9"
        add = subprocess.run(["net", "user", name, password, "/add"], capture_output=True, text=True)
        self.addCleanup(lambda: subprocess.run(["net", "user", name, "/delete"], capture_output=True))
        created = ps(f"(New-Object Security.Principal.NTAccount('{name}')).Translate([Security.Principal.SecurityIdentifier]).Value")
        if add.returncode != 0 or not created.stdout.strip().startswith("S-1-5-21-"):
            self.skipTest("cannot create a local test account on this runner: " + (add.stdout + add.stderr + created.stderr)[:400])
        sid = created.stdout.strip()
        engine_file = self.toolkit / "Engine/Guest Policy.ps1"
        out = ps(f"""$acl = Get-Acl -LiteralPath {ps_quote(engine_file)}
            $rule = New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('{sid}')), 'Write', 'Allow')
            $acl.AddAccessRule($rule); Set-Acl -LiteralPath {ps_quote(engine_file)} -AclObject $acl -ErrorAction Stop""")
        self.assertEqual(out.returncode, 0, out.stderr)
        result = self.menu("3", "7", "", "ENABLE")
        self.assertIn("Other users could change this copy", result.stdout + result.stderr)
        self.assertIn(sid, result.stdout + result.stderr)
        self.assertFalse(self.task_exists())

    def test_broadly_writable_install_folder_is_refused(self):
        out = ps(f"""$acl = Get-Acl -LiteralPath {ps_quote(self.toolkit)}
            $users = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
            $rule = New-Object Security.AccessControl.FileSystemAccessRule($users, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($rule); Set-Acl -LiteralPath {ps_quote(self.toolkit)} -AclObject $acl -ErrorAction Stop
            @((Get-Acl -LiteralPath {ps_quote(self.toolkit)}).Access | Where-Object {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-545' -and $_.AccessControlType -eq 'Allow' }} |
                ForEach-Object {{ [string]$_.FileSystemRights }}) -join ';'""")
        self.assertEqual(out.returncode, 0, out.stderr)
        print("Users rights on install folder:", out.stdout.strip())
        self.assertIn("Modify", out.stdout)
        result = self.menu("3", "7", "", "ENABLE")
        self.assertIn("Other users could change this copy", result.stdout + result.stderr)
        self.assertFalse(self.task_exists())

    def test_foreign_task_with_same_name_is_never_overwritten(self):
        ps(f"""$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c rem foreign'
            Register-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' -Action $a -ErrorAction Stop | Out-Null""")
        self.assertTrue(self.task_exists())
        for answers in (("4",), ("5", "REMOVE")):
            out = self.menu(*answers)
            self.assertIn("does not match this installation", out.stdout + out.stderr)
        out = self.menu("3")
        self.assertIn("Remove the existing schedule before changing it", out.stdout)
        self.assertTrue(self.task_exists(), "foreign task must be left alone")
        args = ps(f"(Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\').Actions[0].Arguments").stdout.strip()
        self.assertEqual(args, "/c rem foreign")
        # Scheduled mode refuses to run against a foreign task.
        run = self.scheduled()
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(self.reports(), [])

    def test_scheduled_mode_without_task_refuses(self):
        run = self.scheduled("ScheduledDefenderReview", timeout=60)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(self.reports(), [])

    # ---- Microsoft Defender ---------------------------------------------------------------

    def cache_scan(self, content):
        cache = self.local / "Google/Chrome/User Data/Default/Cache"
        cache.mkdir(parents=True)
        sample = cache / "f_000001"
        sample.write_bytes(content)
        out = self.menu("2", "1", "SCAN", timeout=1000)
        print(out.stdout[-1500:])
        state, threats = None, []
        for line in out.stdout.splitlines():
            if line.startswith("Result state:"):
                state = line.split(":", 1)[1].strip()
            if line.strip().startswith("Threat name:"):
                threats.append(line.split(":", 1)[1].strip())
        return state, threats, sample, out

    def defender_available(self):
        probe = ps("$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($s) { $s.AMServiceEnabled } else { 'none' }")
        return probe.stdout.strip() == "True"

    def test_defender_cache_scan_harmless_file(self):
        if not self.defender_available():
            self.skipTest("Microsoft Defender antimalware service is not running on this runner")
        state, threats, sample, out = self.cache_scan(b"harmless synthetic cache entry")
        # Only a completed, clean scan passes. failed and timed_out are failures, not passes.
        self.assertEqual(state, "no_detections_reported", out.stdout + out.stderr)
        self.assertEqual(threats, [])
        self.assertIn("signed by Microsoft Corporation", out.stdout)
        self.assertTrue(sample.exists(), "toolkit never deletes cache files")

    def test_defender_cache_scan_eicar_test_file(self):
        if not self.defender_available():
            self.skipTest("Microsoft Defender antimalware service is not running on this runner")
        realtime = ps("(Get-MpComputerStatus).RealTimeProtectionEnabled").stdout.strip()
        eicar = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS" + "-TEST-FILE!$H+H*").encode("ascii")
        try:
            state, threats, sample, out = self.cache_scan(eicar)
        except PermissionError:
            if realtime == "True":
                self.skipTest("Real-time protection blocked writing the EICAR test file before the scan (expected)")
            raise
        print("EICAR outcome:", state, threats, "file still present:", sample.exists(), "real-time:", realtime)
        # A detection must be reported; failed or timed-out scans are not detections.
        self.assertEqual(state, "detections_reported", out.stdout + out.stderr)
        self.assertTrue(any("EICAR" in t for t in threats), threats)
        # -DisableRemediation: the toolkit's scan reports but never removes the file.
        if realtime != "True":
            self.assertTrue(sample.exists(), "the toolkit's scan must not remove the file")
            self.assertEqual(sample.read_bytes(), eicar, "the file must be retained unchanged")

    # ---- Vendor executable verification ---------------------------------------------------

    def vendor_check(self, path, vendor, extra=""):
        engine = self.toolkit / "Engine"
        command = f"""$ErrorActionPreference = 'Stop'
            . {ps_quote(engine / 'Browser Inventory.ps1')}; . {ps_quote(engine / 'Guest Policy.ps1')}; . {ps_quote(engine / 'Vendor Verification.ps1')}
            $r = Open-VerifiedVendorExecutable -Path {ps_quote(path)} -Vendor {ps_quote(vendor)}
            $out = @{{ ok = $r.ok; reason = $r.reason; organization = $r.organization; sha256 = $r.sha256 }}
            if ($r.ok) {{
                try {{ $w = [IO.File]::Open({ps_quote(path)}, 'Open', 'ReadWrite', 'ReadWrite'); $w.Dispose(); $out.writeWhileHeld = 'allowed' }} catch {{ $out.writeWhileHeld = 'denied' }}
                try {{ Rename-Item -LiteralPath {ps_quote(path)} -NewName 'swapped.exe' -ErrorAction Stop; $out.renameWhileHeld = 'allowed' }} catch {{ $out.renameWhileHeld = 'denied' }}
                $r.handle.Dispose()
                try {{ $w = [IO.File]::Open({ps_quote(path)}, 'Open', 'ReadWrite', 'None'); $w.Dispose(); $out.writeAfterRelease = 'allowed' }} catch {{ $out.writeAfterRelease = 'denied' }}
            }}
            {extra}
            $out | ConvertTo-Json -Compress"""
        out = ps(command)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        return json.loads(out.stdout.strip().splitlines()[-1])

    def microsoft_binary_copy(self):
        source = ps("(Get-Command \"$env:ProgramFiles\\Windows Defender\\MpCmdRun.exe\" -ErrorAction SilentlyContinue).Source").stdout.strip()
        if not source:
            self.skipTest("MpCmdRun.exe not found")
        target = self.root / "vendor" / "MpCmdRun.exe"
        target.parent.mkdir(exist_ok=True)
        shutil.copyfile(source, target)
        return target

    def test_verified_vendor_handle_blocks_replacement(self):
        exe = self.microsoft_binary_copy()
        result = self.vendor_check(exe, "Microsoft")
        print("Microsoft signer check:", json.dumps(result))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["organization"], "Microsoft Corporation")
        self.assertEqual(result["writeWhileHeld"], "denied", "file must be locked between check and launch")
        self.assertEqual(result["renameWhileHeld"], "denied", "file must not be swappable by rename")
        self.assertEqual(result["writeAfterRelease"], "allowed", "handle must be released afterwards")

    def test_wrong_vendor_tampered_and_unsigned_files_are_refused(self):
        exe = self.microsoft_binary_copy()
        self.assertEqual(self.vendor_check(exe, "HitmanPro")["reason"], "unexpected_signer_organization")
        self.assertEqual(self.vendor_check(exe, "Malwarebytes")["reason"], "unexpected_signer_organization")
        tampered = exe.with_name("tampered.exe")
        data = bytearray(exe.read_bytes())
        data[len(data) // 2] ^= 0xFF
        tampered.write_bytes(bytes(data))
        bad = self.vendor_check(tampered, "Microsoft")
        self.assertFalse(bad["ok"], bad)
        self.assertTrue(bad["reason"].startswith("signature_"), bad)
        unsigned = exe.with_name("unsigned.exe")
        unsigned.write_bytes(b"MZ" + b"\0" * 510)
        self.assertFalse(self.vendor_check(unsigned, "Microsoft")["ok"])
        self.assertEqual(self.vendor_check(exe, "Unknown Vendor")["reason"], "unknown_vendor")

    @unittest.skipUnless(os.environ.get("PCST_TEST_PUBLIC_VENDOR_DOWNLOADS") == "1",
                         "Public vendor binary smoke test is opt-in; standard CI uses synthetic inputs")
    def test_real_vendor_downloads_verify_without_launching(self):
        """Download the official HitmanPro and Malwarebytes binaries and verify their
        signatures. They are never executed."""
        cases = [("HitmanPro", ["https://dl.surfright.nl/HitmanPro_x64.exe", "https://files.surfright.nl/HitmanPro_x64.exe",
                                "https://download.sophos.com/tools/HitmanPro_x64.exe"], "HitmanPro_x64.exe"),
                 ("Malwarebytes", ["https://downloads.malwarebytes.com/file/mb-windows"], "MBSetup.exe")]
        checked = 0
        for vendor, urls, name in cases:
            target = self.root / "downloads" / name
            target.parent.mkdir(exist_ok=True)
            fetched = None
            for url in urls:
                try:
                    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
                    with urllib.request.urlopen(request, timeout=120) as response, open(target, "wb") as f:
                        shutil.copyfileobj(response, f)
                    fetched = url
                    break
                except Exception as error:  # network or vendor-side refusal: report, do not pass
                    print(f"{vendor}: {url} unavailable on this runner ({type(error).__name__})")
            if not fetched:
                print(f"{vendor}: NOT TESTED (no official download reachable)")
                continue
            print(f"{vendor}: downloaded from {fetched}")
            result = self.vendor_check(target, vendor)
            print(f"{vendor} download check:", json.dumps({k: result.get(k) for k in ("ok", "reason", "organization", "sha256")}))
            self.assertTrue(result["ok"], result)
            self.assertIn(result["organization"], {"HitmanPro": ["Sophos Ltd", "SurfRight B.V."],
                                                   "Malwarebytes": ["Malwarebytes Inc", "Malwarebytes Inc.", "Malwarebytes Corporation"]}[vendor])
            self.assertEqual(result["writeWhileHeld"], "denied")
            checked += 1
        if not checked:
            self.skipTest("Neither vendor download was reachable; vendor signer names remain unverified")


if __name__ == "__main__":
    unittest.main()
