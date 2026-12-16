"""Disposal lab: the candidate overwrite routine, exercised ONLY on synthetic temp files.

Runs only with PCST_DISPOSABLE_WINDOWS=1 (GitHub's throw-away Windows runners). Every file
it may destroy is created by the test inside a marked lab folder under the temp folder. The
static checks at the bottom run everywhere and prove the lab is unreachable from the toolkit.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "Engine"
DISPOSABLE = os.name == "nt" and os.environ.get("PCST_DISPOSABLE_WINDOWS") == "1"
ACK = "I-UNDERSTAND-THIS-DESTROYS-SYNTHETIC-TEST-FILES-ONLY"


# Windows PowerShell started from a PowerShell 7 parent inherits a module path that
# breaks Get-Acl and Get-AuthenticodeSignature; let powershell.exe build its own.
def clean_env(env=None):
    env = dict(os.environ if env is None else env)
    # Windows environment keys are case-insensitive (os.environ upper-cases them).
    return {k: v for k, v in env.items() if k.upper() != "PSMODULEPATH"}


def q(value):
    return "'" + str(value).replace("'", "''") + "'"


PRELUDE = "$ErrorActionPreference = 'Stop'\n" + "\n".join(
    f". {q(ENGINE / name)}" for name in ("Browser Inventory.ps1", "Owner Review Policy.ps1", "Owner Disposal Policy.ps1", "Disposal Lab.ps1"))


@unittest.skipUnless(DISPOSABLE, "Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)")
class DisposalLabTests(unittest.TestCase):
    def run_ps(self, body, ack=True, disposable=True):
        env = clean_env()
        env["PCST_DISPOSABLE_WINDOWS"] = "1" if disposable else "0"
        if ack:
            env["PCST_DISPOSAL_LAB_ACK"] = ACK
        else:
            env.pop("PCST_DISPOSAL_LAB_ACK", None)
        out = subprocess.run(["powershell.exe", "-NoProfile", "-Command", PRELUDE + "\n" + body], env=env,
                             text=True, capture_output=True, timeout=180)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        return json.loads(out.stdout.strip().splitlines()[-1])

    def lab(self):
        result = self.run_ps("@{ dir = (New-DisposalLabFolder) } | ConvertTo-Json -Compress")
        folder = Path(result["dir"])
        self.addCleanup(lambda: subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(folder)], capture_output=True))
        return folder

    def fixture(self, folder, size=65536):
        return Path(self.run_ps(f"@{{ p = (New-SyntheticDisposalFixture -LabFolder {q(folder)} -SizeBytes {size}) }} | ConvertTo-Json -Compress")["p"])

    def overwrite(self, path, **kw):
        return self.run_ps(f"Invoke-SyntheticFileOverwrite -Path {q(path)} | ConvertTo-Json -Compress -Depth 4", **kw)

    def refusals(self, path, **kw):
        return self.run_ps(f"@{{ r = @(Get-DisposalLabRefusals {q(path)}) }} | ConvertTo-Json -Compress", **kw)["r"]

    def test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain(self):
        folder = self.lab()
        path = self.fixture(folder, 3 * 65536 + 17)
        original = path.read_bytes()
        self.assertTrue(original.startswith(b"PCST-SYNTHETIC-FIXTURE v1|"))
        outside_copy = Path(tempfile.gettempdir()).resolve() / ("copy-of-" + path.name)
        outside_copy.write_bytes(original)
        self.addCleanup(lambda: outside_copy.unlink(missing_ok=True))
        result = self.overwrite(path)
        print("Lab overwrite result:", json.dumps(result))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["bytesOverwritten"], len(original))
        self.assertTrue(result["logicalOverwriteVerified"])
        self.assertTrue(result["removed"])
        self.assertIs(result["physicalRemovalVerified"], False, "never claims physical removal")
        self.assertFalse(path.exists())
        self.assertEqual(list(folder.glob("pcst-synthetic-*.bin")), [], "renamed copy must also be removed")
        # Honest limit: a copy elsewhere is untouched. The routine never claims every copy is gone.
        self.assertEqual(outside_copy.read_bytes(), original)
        if result["media"] in ("SSD", "SCM"):
            self.assertEqual(result["capability"], "not_effective")
            self.assertIn("wear", result["limits"])

    def test_gates_refuse_without_disposable_flag_or_acknowledgement(self):
        folder = self.lab()
        path = self.fixture(folder)
        self.assertIn("lab_not_acknowledged", self.overwrite(path, ack=False)["refused"])
        self.assertIn("not_a_disposable_machine", self.overwrite(path, disposable=False)["refused"])
        self.assertTrue(path.read_bytes().startswith(b"PCST-SYNTHETIC-FIXTURE"), "refusal leaves the file untouched")

    def test_refuses_anything_that_is_not_a_marked_synthetic_fixture(self):
        folder = self.lab()
        cases = {}
        personal = folder / "tax return.pdf"
        personal.write_bytes(b"PCST-SYNTHETIC-FIXTURE v1|but wrong name")
        cases["not_a_fixture_name"] = personal
        imposter = folder / "pcst-synthetic-0123456789ab.bin"
        imposter.write_bytes(b"real data that only looks like a fixture by name" * 10)
        cases["not_synthetic_content"] = imposter
        loose = Path(tempfile.gettempdir()).resolve() / "pcst-synthetic-abcdefabcdef.bin"
        loose.write_bytes(self.fixture(folder).read_bytes())
        self.addCleanup(lambda: loose.unlink(missing_ok=True))
        cases["not_in_a_lab_folder"] = loose
        # The same file named through an 8.3 short path is refused before anything else.
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        if ctypes.windll.kernel32.GetShortPathNameW(str(loose), buf, 1024) and buf.value.lower() != str(loose).lower():
            self.assertIn("path_syntax", self.refusals(buf.value))
        linked = self.fixture(folder)
        os.link(linked, folder / "second-name.bin")
        cases["multiple_links"] = linked
        streamed = self.fixture(folder)
        with open(str(streamed) + ":extra", "wb") as f:
            f.write(b"x")
        cases["alternate_streams"] = streamed
        readonly = self.fixture(folder)
        subprocess.run(["attrib", "+r", str(readonly)], check=True)
        self.addCleanup(lambda: subprocess.run(["attrib", "-r", str(readonly)], capture_output=True))
        cases["special_attributes"] = readonly
        for reason, path in cases.items():
            before = path.read_bytes()
            got = self.refusals(path)
            self.assertIn(reason, got, f"{path.name}: {got}")
            self.assertFalse(self.overwrite(path)["ok"])
            self.assertEqual(path.read_bytes(), before, f"{path.name} must be untouched")
        # Open handle.
        held = self.fixture(folder)
        with open(held, "rb"):
            self.assertIn("file_in_use", self.refusals(held))
        # Marker changed: every fixture in the folder is refused.
        target = self.fixture(folder)
        (folder / ".pcst-synthetic-disposal-lab").write_text("changed", encoding="utf-8")
        self.assertIn("lab_marker_mismatch", self.refusals(target))
        # Junction alias to the lab folder and short-name alias.
        junction = Path(tempfile.gettempdir()).resolve() / ("pcst-junction-" + folder.name[-12:])
        subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(folder)], check=True, capture_output=True)
        self.addCleanup(lambda: subprocess.run(["cmd", "/c", "rmdir", str(junction)], capture_output=True))
        self.assertIn("alias_or_missing", self.refusals(junction / target.name))
        # A toolkit file in the checkout is never eligible.
        self.assertFalse(self.overwrite(ENGINE / "Guest Policy.ps1")["ok"])
        self.assertTrue((ENGINE / "Guest Policy.ps1").exists())


    def test_file_identity_is_bound_to_the_fixture_the_lab_created(self):
        folder = self.lab()
        # Same name pattern, same exact synthetic bytes, same folder, but not created by the
        # lab: no identity record, so it is refused.
        source = self.fixture(folder)
        unregistered = folder / "pcst-synthetic-0000aaaa1111.bin"
        unregistered.write_bytes(source.read_bytes())
        self.assertIn("not_a_registered_fixture", self.refusals(unregistered))
        # A registered fixture replaced by a byte-identical copy under the same name gets a new
        # NTFS file ID, so it is refused as a different file.
        swapped = self.fixture(folder)
        data = swapped.read_bytes()
        swapped.unlink()
        swapped.write_bytes(data)
        self.assertIn("fixture_identity_mismatch", self.refusals(swapped))
        # Only the header is synthetic: the rest is "real" data.
        header_only = self.fixture(folder)
        with open(header_only, "r+b") as f:
            f.seek(100)
            f.write(b"real personal data after a copied header")
        self.assertIn("not_synthetic_content", self.refusals(header_only))
        # One byte changed at the very end.
        tail = self.fixture(folder, 65536 * 2 + 5)
        with open(tail, "r+b") as f:
            f.seek(-1, os.SEEK_END)
            f.write(b"\x00")
        self.assertIn("not_synthetic_content", self.refusals(tail))
        # Grown after creation: size no longer matches the record.
        grown = self.fixture(folder)
        with open(grown, "ab") as f:
            f.write(b"S")
        self.assertIn("fixture_identity_mismatch", self.refusals(grown))
        for path in (unregistered, swapped, header_only, tail, grown):
            before = path.read_bytes()
            result = self.overwrite(path)
            self.assertFalse(result["ok"], f"{path.name}: {result}")
            self.assertIs(result["physicalRemovalVerified"], False)
            self.assertEqual(path.read_bytes(), before, f"{path.name} must be untouched")
        # The untouched original still qualifies, proving the checks are not simply failing.
        self.assertEqual(self.refusals(source), [])

    def test_identity_record_cannot_be_reused_after_an_overwrite(self):
        folder = self.lab()
        path = self.fixture(folder)
        self.assertTrue(self.overwrite(path)["ok"])
        # Recreate a file with the old name and bytes: the record names a file ID that no
        # longer exists.
        fake = path
        fake.write_bytes(b"PCST-SYNTHETIC-FIXTURE v1|" + b"x" * 100)
        got = self.refusals(fake)
        self.assertTrue({"fixture_identity_mismatch", "not_synthetic_content"} <= set(got), got)


class DisposalLabUnreachableTests(unittest.TestCase):
    def test_lab_is_not_loaded_by_any_toolkit_entry_point(self):
        for path in list(ENGINE.glob("*.ps1")) + list(ROOT.glob("*.bat")) + list(ROOT.glob("*.command")) + list(ROOT.glob("*.sh")):
            if path.name == "Disposal Lab.ps1":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertNotIn("Disposal Lab", text, f"{path.name} must not load the disposal lab")
            self.assertNotIn("Invoke-SyntheticFileOverwrite", text, path.name)

    def test_lab_checks_identity_through_the_handle_that_writes(self):
        lab = (ENGINE / "Disposal Lab.ps1").read_text(encoding="utf-8")
        body = lab[lab.index("function Invoke-SyntheticFileOverwrite"):]
        # The write handle re-runs the identity checks before writing, and rename and delete go
        # through the same handle, not by path.
        self.assertLess(body.index("Test-DisposalLabHandle -Stream $stream"), body.index("$stream.Write("))
        self.assertIn("[PcstLabFile]::Rename($stream.SafeFileHandle", body)
        self.assertIn("[PcstLabFile]::MarkDelete($stream.SafeFileHandle", body)
        self.assertNotIn("[IO.File]::Delete(", body)
        self.assertNotIn("[IO.File]::Move(", body)

    def test_preflight_keeps_erase_disabled(self):
        policy = (ENGINE / "Owner Disposal Policy.ps1").read_text(encoding="utf-8")
        self.assertIn("eraseEnabled = $false", policy)
        self.assertIsNone(re.search(r"eraseEnabled\s*=\s*\$true", policy))
        lab = (ENGINE / "Disposal Lab.ps1").read_text(encoding="utf-8")
        self.assertIn("physicalRemovalVerified = $false", lab)
        self.assertNotRegex(lab, r"physicalRemovalVerified\s*=\s*\$true")


if __name__ == "__main__":
    unittest.main()
