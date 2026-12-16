"""Where reports are written, and how they are protected.

Sensitive reports are written only to storage that is verified to be encrypted:
  * Windows: the output volume reports BitLocker protection ON (read without admin rights
    through the Windows shell's System.Volume.BitLockerProtection property), or else every
    file is encrypted to the current Windows account with DPAPI (CryptProtectData) and the
    result is decrypted again to prove it. Folder permissions alone are never treated as
    encryption.
  * macOS: FileVault reports on (fdesetup isactive).
  * Anything else: refused, because encryption cannot be verified.
Before anything is created the output path is checked: no network or UNC paths, no
links/junctions/reparse points anywhere on the path, no cloud-synced folders (they would
upload the report), not inside a source (backup or bug report folder). On Windows the folder
ACL is then set to the current user and SYSTEM only, with inheritance removed, and read back
and verified (owner SIDs, no other entries, protected). Files are staged and renamed into
place only when every file has been written, so an interrupted run never leaves a partial
report under a final name.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
PROTECTED_SUFFIX = ".protected"
CLOUD_FOLDER_NAMES = {"onedrive", "dropbox", "google drive", "googledrive", "icloud drive", "iclouddrive", "box", "mega", "pcloud drive"}


class OutputRefused(RuntimeError):
    pass


# ----------------------------------------------------------------------------- path checks

def _components(path: str):
    """The path and each of its parents, longest first (absolute path expected)."""
    out, cur = [], path
    while True:
        out.append(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            return out
        cur = parent


def _is_reparse(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def _system_link(path: str) -> bool:
    """A root-owned symlink directly under / (macOS: /var, /tmp, /etc -> /private/...). Users cannot plant these."""
    if os.name == "nt" or os.path.dirname(path) != "/":
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) and st.st_uid == 0


def has_reparse_point(path: str) -> bool:
    """True if the path or any existing parent (below the drive root) is a link, junction or other reparse point.
    Root-owned system links directly under / are accepted; any other link is refused."""
    full = os.path.abspath(path)
    for comp in _components(full)[:-1]:   # the root itself is not checked
        if _is_reparse(comp) and not _system_link(comp):
            return True
    return False


def _drive_type_remote(path: str) -> bool:
    if os.name != "nt":
        return False
    import ctypes
    root = os.path.splitdrive(path)[0] + "\\"
    DRIVE_REMOTE = 4
    return ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) == DRIVE_REMOTE


def _cloud_roots():
    roots = []
    for var in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        v = os.environ.get(var)
        if v:
            roots.append(os.path.normcase(os.path.abspath(v)))
    return roots


def check_output_path(path: str, forbidden_parents=()) -> str:
    """Validate an output path WITHOUT creating anything. Returns the absolute path."""
    if not path or "\x00" in path:
        raise OutputRefused("No output folder was given.")
    if path.startswith(("\\\\", "//")) or path.startswith("\\\\?\\"):
        raise OutputRefused("Network and device paths are not allowed for reports; choose a folder on a local encrypted drive.")
    full = os.path.abspath(path)
    drive, rest = os.path.splitdrive(full)
    if os.name == "nt" and ":" in rest:
        raise OutputRefused("Alternate data streams are not allowed in the output path.")
    if _drive_type_remote(full):
        raise OutputRefused("The output folder is on a network drive; choose a folder on a local encrypted drive.")
    if has_reparse_point(full):
        raise OutputRefused("The output path contains a link, junction or other reparse point; choose a plain local folder.")
    norm = os.path.normcase(full)
    for root in _cloud_roots():
        if norm == root or norm.startswith(root.rstrip("\\/") + os.sep):
            raise OutputRefused("The output folder is inside a cloud-synced folder, which would upload the report. Choose another folder.")
    for comp in full.replace("\\", "/").split("/"):
        if comp.lower() in CLOUD_FOLDER_NAMES or comp.lower().startswith("onedrive - "):
            raise OutputRefused("The output folder looks like a cloud-synced folder, which would upload the report. Choose another folder.")
    for parent in forbidden_parents:
        if not parent:
            continue
        p = os.path.normcase(os.path.abspath(parent))
        if norm == p or norm.startswith(p.rstrip("\\/") + os.sep):
            raise OutputRefused("The output folder must not be inside the backup or source folder; nothing was created.")
    if os.path.lexists(full):
        if os.path.islink(full) or not os.path.isdir(full) or os.listdir(full):
            raise OutputRefused("Choose a new or empty output folder; existing files are never replaced.")
    return full


# ----------------------------------------------------------------------------- encryption

def _powershell():
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    # SystemRoot is checked against the Windows API value so a changed environment cannot redirect it.
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.kernel32.GetWindowsDirectoryW(buf, 260):
            system_root = buf.value
    except Exception:
        pass
    return os.path.join(system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), system_root


def _ps_env(**extra):
    """Environment for the read-only PowerShell checks: the caller's, minus PSModulePath (so modules such as
    Get-Acl's load from Windows' default locations), plus the check's own input variables."""
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env.update(extra)
    return env


_BITLOCKER_CACHE: dict = {}


def _bitlocker_on(path: str) -> bool:
    root = os.path.splitdrive(os.path.abspath(path))[0].upper() + "\\"
    if root not in _BITLOCKER_CACHE:
        ps, _ = _powershell()
        script = ("$v=(New-Object -ComObject Shell.Application).NameSpace($env:PCST_ROOT).Self."
                  "ExtendedProperty('System.Volume.BitLockerProtection'); [string]$v")
        try:
            res = subprocess.run([ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                                 text=True, timeout=20, env=_ps_env(PCST_ROOT=root), stdin=subprocess.DEVNULL)
            # 1 = BitLocker on. Every other value (off, encrypting, suspended, unknown) is not verified.
            _BITLOCKER_CACHE[root] = res.returncode == 0 and res.stdout.strip() == "1"
        except (OSError, subprocess.SubprocessError):
            _BITLOCKER_CACHE[root] = False
    return _BITLOCKER_CACHE[root]


def _filevault_on() -> bool:
    try:
        res = subprocess.run(["/usr/bin/fdesetup", "isactive"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return res.stdout.strip() == "true"


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = BLOB()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None if not protect else ctypes.c_wchar_p("PC Security Toolkit phone report"),
            None, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    if not ok:
        raise OutputRefused("Windows could not encrypt the report to your account (DPAPI).")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def protect(data: bytes) -> bytes:
    sealed = _dpapi(data, True)
    if _dpapi(sealed, False) != data:
        raise OutputRefused("The encrypted report could not be verified.")
    return sealed


def unprotect(data: bytes) -> bytes:
    return _dpapi(data, False)


def verify_encrypted(path: str) -> str:
    """How the output will be encrypted: 'bitlocker', 'filevault' or 'dpapi'. Raises if none is verified."""
    if os.name == "nt":
        return "bitlocker" if _bitlocker_on(path) else "dpapi"
    if sys.platform == "darwin" and _filevault_on():
        return "filevault"
    raise OutputRefused("Encrypted storage could not be verified on this computer, so no report was written. "
                        "Run the scan on Windows (BitLocker or your Windows account's encryption) or on a Mac with FileVault on.")


# ----------------------------------------------------------------------------- ACL

def _current_sid(system_root: str) -> str:
    whoami = os.path.join(system_root, "System32", "whoami.exe")
    out = subprocess.run([whoami, "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    sid = out.stdout.strip().split(",")[-1].strip('"') if out.returncode == 0 else ""
    if not sid.startswith("S-1-"):
        raise OutputRefused("Could not determine the current user to restrict the report folder.")
    return sid


def _restrict_windows(path: str):
    ps, system_root = _powershell()
    sid = _current_sid(system_root)
    icacls = os.path.join(system_root, "System32", "icacls.exe")

    def run(*args):
        return subprocess.run([icacls, path, *args], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    if run("/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F").returncode != 0:
        raise OutputRefused("Could not restrict the report folder permissions.")
    # Explicit entries that were already there (for example the SYSTEM / Administrators / OWNER RIGHTS entries that
    # Python 3.13+ adds for mode 0o700, or entries on an existing empty folder) are removed one by one.
    _, aces = _read_acl(path, ps)
    for other in sorted({a[0] for a in aces if a and a[0] not in (sid, "S-1-5-18")}):
        if not re.fullmatch(r"S-1-[0-9-]+", other) or run("/remove", f"*{other}").returncode != 0:
            raise OutputRefused("Could not restrict the report folder permissions.")
    verify_acl_windows(path, sid, ps)


def _read_acl(path: str, ps: str):
    """(protected, [[sid, Allow|Deny, inherited], ...]) as Windows reports them."""
    script = ("$a=Get-Acl -LiteralPath $env:PCST_PATH; 'PROTECTED=' + $a.AreAccessRulesProtected; "
              "foreach($r in $a.Access){ 'ACE=' + $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value + ';' + $r.AccessControlType + ';' + $r.IsInherited }")
    try:
        res = subprocess.run([ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True,
                             timeout=60, env=_ps_env(PCST_PATH=path), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        raise OutputRefused("The report folder permissions could not be verified.")
    lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
    if res.returncode != 0:
        raise OutputRefused("The report folder permissions could not be verified.")
    return "PROTECTED=True" in lines, [l[4:].split(";") for l in lines if l.startswith("ACE=")]


def verify_acl_windows(path: str, sid: str, ps: str):
    """Read the ACL back: protected, and every entry belongs to the user or SYSTEM and is not inherited."""
    protected, aces = _read_acl(path, ps)
    if not protected:
        raise OutputRefused("The report folder permissions could not be verified.")
    allowed = {sid, "S-1-5-18"}
    if not aces or any(len(a) != 3 or a[0] not in allowed or a[2] != "False" for a in aces):
        raise OutputRefused("The report folder permissions are not limited to your account; nothing was written.")
    if not any(a[0] == sid and a[1] == "Allow" for a in aces):
        raise OutputRefused("The report folder permissions could not be verified.")


# ----------------------------------------------------------------------------- output folder

class Output:
    """A prepared, verified output folder. Files are staged and committed together."""

    def __init__(self, path: str, encryption: str):
        self.path, self.encryption = path, encryption
        self._staged = []

    @property
    def protected(self) -> bool:
        return self.encryption == "dpapi"

    def final_name(self, name: str) -> str:
        return name + (PROTECTED_SUFFIX if self.protected else "")

    def stage(self, name: str, text: str):
        data = text.encode("utf-8")
        if self.protected:
            data = protect(data)
        target = os.path.join(self.path, "." + self.final_name(name) + ".partial")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                os.remove(target)
            except OSError:
                pass
            raise
        self._staged.append((target, os.path.join(self.path, self.final_name(name))))

    def commit(self):
        for _, final in self._staged:
            if os.path.lexists(final):
                raise OutputRefused("A report file already exists; nothing was replaced.")
        for tmp, final in self._staged:
            os.rename(tmp, final)
        self._staged = []

    def discard(self):
        for tmp, _ in self._staged:
            try:
                os.remove(tmp)
            except OSError:
                pass
        self._staged = []


def prepare_output(path: str, forbidden_parents=()) -> Output:
    full = check_output_path(path, forbidden_parents)
    encryption = verify_encrypted(os.path.dirname(full) if not os.path.exists(full) else full)
    if not os.path.exists(full):
        os.makedirs(full, mode=0o700)
        # Re-check after creation: a parent could have been swapped for a link in between.
        if has_reparse_point(full):
            raise OutputRefused("The output path changed while it was being created; nothing was written.")
    if os.name == "nt":
        _restrict_windows(full)
    else:
        os.chmod(full, 0o700)
    return Output(full, encryption)


def read_report_file(path: str) -> str:
    with open(path, "rb") as handle:
        data = handle.read(64 * 1024 * 1024)
    if path.endswith(PROTECTED_SUFFIX):
        data = unprotect(data)
    return data.decode("utf-8")
