"""Real Windows integrations that change machine state: Task Scheduler and Defender.

These run ONLY when PCST_DISPOSABLE_WINDOWS=1, which the CI workflow sets on GitHub's
throw-away Windows runners. Never set it on a personal computer. Nothing here disables
Defender, the firewall or UAC; the EICAR test file is the industry-standard harmless
antivirus test string, assembled at runtime so it never exists in the repository.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "Engine/Owner Security Review.ps1"
DISPOSABLE = os.name == "nt" and os.environ.get("PCST_DISPOSABLE_WINDOWS") == "1"


def ps(command, env=None, timeout=120):
    return subprocess.run(["powershell.exe", "-NoProfile", "-Command", command], env=env, text=True,
                          capture_output=True, timeout=timeout)


@unittest.skipUnless(DISPOSABLE, "Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)")
class DisposableWindowsIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="PCST integration ")
        self.root = Path(self.temp.name).resolve()
        self.local = self.root / "LocalAppData"
        self.local.mkdir()
        (self.root / "Roaming").mkdir()
        self.env = dict(os.environ, USERPROFILE=str(self.root), LOCALAPPDATA=str(self.local),
                        APPDATA=str(self.root / "Roaming"))
        self.task = ps("'PCSecurityToolkit-Review-' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value").stdout.strip()

    def tearDown(self):
        ps(f"Unregister-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' -Confirm:$false -ErrorAction SilentlyContinue")
        self.temp.cleanup()

    def menu(self, *answers, timeout=120):
        return subprocess.run(["powershell.exe", "-NoProfile", "-File", str(SCRIPT)],
                              input="\n".join(("YES",) + answers + ("0",)) + "\n", env=self.env, text=True,
                              encoding="utf-8", errors="replace", capture_output=True, timeout=timeout)

    def task_exists(self):
        return ps(f"[bool](Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' -ErrorAction SilentlyContinue)").stdout.strip() == "True"

    def test_schedule_register_inspect_run_and_remove(self):
        out = self.menu("3", "7", "", "ENABLE")
        self.assertTrue(self.task_exists(), out.stdout + out.stderr)
        info = json.loads(ps(f"""$t = Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\'
            @{{ runLevel = [string]$t.Principal.RunLevel; logon = [string]$t.Principal.LogonType
               execute = $t.Actions[0].Execute; args = $t.Actions[0].Arguments
               interval = $t.Triggers[0].DaysInterval }} | ConvertTo-Json""").stdout)
        print("Registered task:", json.dumps(info))
        self.assertEqual(info["runLevel"], "Limited")
        self.assertEqual(info["logon"], "Interactive")
        self.assertTrue(info["execute"].lower().endswith("windowspowershell\\v1.0\\powershell.exe"))
        self.assertIn("-Action ScheduledReview", info["args"])
        self.assertNotIn("ScheduledDefenderReview", info["args"])
        self.assertEqual(info["interval"], 7)
        # Run the registered action exactly as the scheduler would, with fixture app data.
        run = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(SCRIPT),
                              "-Action", "ScheduledReview"], env=self.env, text=True, capture_output=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        reports = list((self.local / "PC Security Toolkit Reviews").glob("review-*.json"))
        self.assertEqual(len(reports), 1)
        report = json.loads(reports[0].read_text(encoding="utf-8-sig"))
        self.assertEqual(report["defenderQuickScan"], "not_requested")
        print("Scheduled review report keys:", sorted(report))
        # Ask Task Scheduler itself to start it; record what Windows reports.
        started = ps(f"""Start-ScheduledTask -TaskName '{self.task}' -TaskPath '\\'; Start-Sleep -Seconds 20
            $i = Get-ScheduledTaskInfo -TaskName '{self.task}' -TaskPath '\\'; '{{0}} 0x{{1:X}}' -f $i.LastRunTime, $i.LastTaskResult""", timeout=90)
        print("Task Scheduler manual start:", started.stdout.strip(), started.stderr.strip()[:300])
        status = self.menu("4")
        self.assertIn("LastTaskResult", status.stdout, status.stdout + status.stderr)
        # Re-enabling must not overwrite the existing task.
        again = self.menu("3")
        self.assertIn("Remove the existing schedule", again.stdout)
        removed = self.menu("5", "REMOVE")
        self.assertIn("Schedule removed", removed.stdout, removed.stdout + removed.stderr)
        self.assertFalse(self.task_exists())

    def test_foreign_task_with_same_name_is_never_overwritten(self):
        ps(f"""$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c rem foreign'
            Register-ScheduledTask -TaskName '{self.task}' -TaskPath '\\' -Action $a -ErrorAction Stop | Out-Null""")
        self.assertTrue(self.task_exists())
        for answers in (("4",), ("3",), ("5", "REMOVE")):
            out = self.menu(*answers)
            self.assertIn("does not match this installation", out.stdout + out.stderr)
        self.assertTrue(self.task_exists(), "foreign task must be left alone")
        args = ps(f"(Get-ScheduledTask -TaskName '{self.task}' -TaskPath '\\').Actions[0].Arguments").stdout.strip()
        self.assertEqual(args, "/c rem foreign")
        # Scheduled mode refuses to run against a foreign task.
        run = subprocess.run(["powershell.exe", "-NoProfile", "-File", str(SCRIPT), "-Action", "ScheduledReview"],
                             env=self.env, text=True, capture_output=True, timeout=60)
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse((self.local / "PC Security Toolkit Reviews").exists())

    def test_scheduled_mode_without_task_refuses(self):
        run = subprocess.run(["powershell.exe", "-NoProfile", "-File", str(SCRIPT), "-Action", "ScheduledDefenderReview"],
                             env=self.env, text=True, capture_output=True, timeout=60)
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse((self.local / "PC Security Toolkit Reviews").exists())

    def cache_scan(self, content):
        cache = self.local / "Google/Chrome/User Data/Default/Cache"
        cache.mkdir(parents=True)
        sample = cache / "f_000001"
        sample.write_bytes(content)
        out = self.menu("2", "1", "SCAN", timeout=1000)
        print(out.stdout[-1500:])
        state = None
        for line in out.stdout.splitlines():
            if line.startswith("Result state:"):
                state = line.split(":", 1)[1].strip()
        return state, sample, out

    def defender_available(self):
        probe = ps("$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($s) { $s.AMServiceEnabled } else { 'none' }")
        return probe.stdout.strip() == "True"

    def test_defender_cache_scan_harmless_file(self):
        if not self.defender_available():
            self.skipTest("Microsoft Defender antimalware service is not running on this runner")
        state, sample, out = self.cache_scan(b"harmless synthetic cache entry")
        self.assertIn(state, {"no_detections_reported", "failed", "timed_out"}, out.stdout + out.stderr)
        self.assertNotEqual(state, "detections_reported")
        self.assertTrue(sample.exists(), "toolkit never deletes cache files")

    def test_defender_cache_scan_eicar_test_file(self):
        if not self.defender_available():
            self.skipTest("Microsoft Defender antimalware service is not running on this runner")
        eicar = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS" + "-TEST-FILE!$H+H*").encode("ascii")
        try:
            state, sample, out = self.cache_scan(eicar)
        except PermissionError:
            self.skipTest("Defender real-time protection blocked writing the EICAR test file (expected behaviour)")
        print("EICAR outcome:", state, "file still present:", sample.exists())
        if sample.exists():
            self.assertIn(state, {"detections_reported", "failed", "timed_out"}, out.stdout + out.stderr)
            self.assertNotEqual(state, "no_detections_reported")


if __name__ == "__main__":
    unittest.main()
