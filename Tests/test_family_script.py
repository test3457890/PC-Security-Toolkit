"""The Family Plan page writes a script that runs as administrator. This builds it for several
families with the page's own code (in Node, no browser) and checks it. Nothing is run."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "Engine/Live Toolkit.html").read_text(encoding="utf-8")
SHELL = shutil.which("powershell.exe") or shutil.which("pwsh")


def part(start, end):
    first = PAGE.index(start)
    return PAGE[first:PAGE.index(end, first)]


CODE = "\n".join([
    part("const PS_HEADER = [", "];") + "];",
    part("const FAMILY_CATS = [", "let family = null;"),
    part("const hourLabel =", "\n"),
    "const readFamilyForm = () => {}; let family;",
    part("const psq =", "function previewFamily()"),
    "const out = JSON.parse(process.argv[2]).map(kids => { family = JSON.parse(JSON.stringify(DEFAULT_FAMILY)); family.kids = kids; family.custom = [\"it's.example\"]; family.words = [\"a'b\"]; return buildFamilyScript(); });",
    "console.log(JSON.stringify(out));",
])


def kid(name, limit=True, bedtime=True):
    return {"name": name, "limit": limit, "bedtime": bedtime, "standard": True, "wdFrom": 7, "wdTo": 21, "weFrom": 8, "weTo": 22}


@unittest.skipUnless(shutil.which("node") and SHELL, "needs Node and PowerShell")
class FamilyScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(prefix="PCST family ") as temp:
            file = Path(temp) / "family.js"
            file.write_text(CODE, encoding="utf-8")
            run = subprocess.run(["node", str(file), json.dumps([[], [kid("Sam", bedtime=False)], [kid("Sam"), kid("O'Neil $(1)")]])],
                                 capture_output=True, text=True, encoding="utf-8", timeout=30)
        if run.returncode:
            raise AssertionError(run.stderr[-800:])
        cls.none, cls.no_bedtime, cls.bedtime = json.loads(run.stdout)

    def test_every_version_is_valid_powershell(self):
        with tempfile.TemporaryDirectory(prefix="PCST family ") as temp:
            for number, text in enumerate((self.none, self.no_bedtime, self.bedtime)):
                file = Path(temp) / f"{number}.ps1"
                file.write_text(text, encoding="utf-8-sig")
                check = ("$e = $null; [void][Management.Automation.Language.Parser]::ParseFile('" + str(file).replace("'", "''") +
                         "', [ref]$null, [ref]$e); $e | ForEach-Object { \"$($_.Extent.StartLineNumber): $($_.Message)\" }")
                run = subprocess.run([SHELL, "-NoProfile", "-Command", check], capture_output=True, text=True, errors="replace", timeout=60)
                self.assertEqual(run.stdout.strip() + run.stderr.strip(), "", f"version {number}")

    def test_bedtime_runs_as_system_only_from_a_locked_folder(self):
        text = self.bedtime
        self.assertLess(text.index("Set-Acl -LiteralPath $dir"), text.index("Set-Content -LiteralPath $bedScript"))
        tasks = [line for line in text.splitlines() if re.search(r"(?<!Un)Register-ScheduledTask", line)]
        self.assertEqual(len(tasks), 2)
        for line in tasks:
            self.assertTrue(line.startswith("if ($bedReady) { "), line)

    def test_without_bedtime_nothing_is_put_in_the_folder(self):
        for text in (self.none, self.no_bedtime):
            self.assertNotIn("Bedtime.ps1", text)
            self.assertNotRegex(text, r"(?<!Un)Register-ScheduledTask")
            self.assertIn("$admins = @(net localgroup", text)


if __name__ == "__main__":
    unittest.main()
