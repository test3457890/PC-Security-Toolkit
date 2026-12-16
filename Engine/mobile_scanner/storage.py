"""Private, volume-verified storage and completion checks for mobile scans."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import errno
import hashlib
import json
import os
import plistlib
import re
import stat
import subprocess
import sys

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
PROTECTED_SUFFIX = ".protected"
COMPLETION_FILE = ".pcst-complete"
REPORT_FILES = ("report.json", "report.txt", "scan.log")
MAX_REPORT_BYTES = 64 * 1024 * 1024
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


def _within(path: str, parent: str) -> bool:
    """Check spelling and directory identity, including case aliases on APFS."""
    norm, root = map(os.path.normcase, (path, os.path.abspath(parent)))
    if norm == root or norm.startswith(root.rstrip("\\/") + os.sep):
        return True
    try:
        parent_id = os.stat(root)
    except FileNotFoundError:
        return False
    for component in _components(path):
        try:
            if os.path.samestat(os.stat(component), parent_id):
                return True
        except FileNotFoundError:
            continue
    return False


def _check_location(path: str, forbidden_parents=()) -> str:
    """Validate an output path WITHOUT creating anything. Returns the absolute path."""
    if not path or "\x00" in path:
        raise OutputRefused("No output folder was given.")
    if path.startswith(("\\\\", "//")) or path.startswith("\\\\?\\"):
        raise OutputRefused("Network and device paths are not allowed for reports; choose a folder on a local encrypted drive.")
    full = os.path.abspath(path)
    drive, rest = os.path.splitdrive(full)
    if os.name == "nt" and (":" in rest or any(c.endswith((" ", ".")) for c in rest.split(os.sep))):
        raise OutputRefused("Alternate streams and ambiguous Windows names are not allowed in the output path.")
    if _drive_type_remote(full):
        raise OutputRefused("The output folder is on a network drive; choose a folder on a local encrypted drive.")
    if has_reparse_point(full):
        raise OutputRefused("The output path contains a link, junction or other reparse point; choose a plain local folder.")
    for root in _cloud_roots():
        if _within(full, root):
            raise OutputRefused("The output folder is inside a cloud-synced folder, which would upload the report. Choose another folder.")
    for comp in full.replace("\\", "/").split("/"):
        if comp.lower() in CLOUD_FOLDER_NAMES or comp.lower().startswith("onedrive - "):
            raise OutputRefused("The output folder looks like a cloud-synced folder, which would upload the report. Choose another folder.")
    for parent in forbidden_parents:
        if parent and _within(full, parent):
            raise OutputRefused("The output folder must not be inside the backup or source folder; nothing was created.")
    return full


def check_output_path(path: str, forbidden_parents=()) -> str:
    full = _check_location(path, forbidden_parents)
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


def _windows_volume(path: str) -> str:
    """Resolve the destination through the mount manager, including drive-letter aliases."""
    import ctypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    mount = ctypes.create_unicode_buffer(32768)
    volume = ctypes.create_unicode_buffer(128)
    if (not kernel.GetVolumePathNameW(path, mount, len(mount))
            or kernel.GetDriveTypeW(mount) not in (2, 3)
            or not kernel.GetVolumeNameForVolumeMountPointW(mount, volume, len(volume))):
        raise OutputRefused("The output location could not be verified as a local Windows volume.")
    return volume.value.rstrip("\\").casefold()


def _bitlocker_on(volume: str) -> bool:
    ps, _ = _powershell()
    # Match the volume GUID from the OS, then query live status through the BitLocker provider.
    # Shell display properties, stale instance values and drive letters are insufficient.
    script = r"""
$ErrorActionPreference = 'Stop'
$v = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume |
       Where-Object { ([string]$_.DeviceID).TrimEnd('\') -eq $env:PCST_VOLUME })
if ($v.Count -ne 1) { exit 1 }
$p = Invoke-CimMethod -InputObject $v[0] -MethodName GetProtectionStatus
$c = Invoke-CimMethod -InputObject $v[0] -MethodName GetConversionStatus -Arguments @{PrecisionFactor=[uint32]0}
@{ volume = $v[0].DeviceID; protectionResult = $p.ReturnValue; protection = $p.ProtectionStatus;
   conversionResult = $c.ReturnValue; conversion = $c.ConversionStatus;
   percentage = $c.EncryptionPercentage } | ConvertTo-Json -Compress
"""
    try:
        res = subprocess.run([ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
                             capture_output=True, text=True, timeout=20, env=_ps_env(PCST_VOLUME=volume),
                             stdin=subprocess.DEVNULL)
        if res.returncode:
            return False
        status = json.loads(res.stdout)
        expected = {"protectionResult": 0, "protection": 1, "conversionResult": 0, "conversion": 1, "percentage": 100}
        return (status["volume"].rstrip("\\").casefold() == volume
                and all(type(status[k]) is int and status[k] == v for k, v in expected.items()))
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError):
        return False


def _mac_output(args: list[str]) -> bytes:
    res = subprocess.run(args, capture_output=True, check=True, timeout=15, stdin=subprocess.DEVNULL)
    return res.stdout


def _encrypted_apfs(path: str) -> bool:
    """Bind the APFS encryption state to the local device containing the actual destination."""
    diskutil = "/usr/sbin/diskutil"
    try:
        # df resolves ordinary directories and APFS firmlinks to their mounted filesystem.
        rows = _mac_output(["/bin/df", "-P", path]).splitlines()
        match = re.match(rb"^/dev/(disk[0-9]+(?:s[0-9]+)+)\s", rows[1])
        if not match:
            return False
        device = match[1].decode("ascii")
        info = plistlib.loads(_mac_output([diskutil, "info", "-plist", device]))
        if (info.get("DeviceIdentifier") != device
                or info.get("FilesystemType") != "apfs"
                or info.get("GlobalPermissionsEnabled") is not True
                or not info.get("APFSContainerReference") or not info.get("VolumeUUID")):
            return False
        container = info["APFSContainerReference"]
        if not isinstance(container, str) or not re.fullmatch(r"disk[0-9]+", container):
            return False
        listing = plistlib.loads(_mac_output([diskutil, "apfs", "list", "-plist", container]))
        volumes = [v for c in listing["Containers"] if c["ContainerReference"] == container
                   for v in c["Volumes"] if v["DeviceIdentifier"] == device]
        if len(volumes) != 1:
            return False
        volume = volumes[0]
        return (volume["APFSVolumeUUID"] == info["VolumeUUID"]
                and volume["Encryption"] is True and volume["FileVault"] is True
                and volume["Locked"] is False and volume["CryptoMigrationOn"] is False)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError, KeyError,
            IndexError, OverflowError, plistlib.InvalidFileException):
        return False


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
    if os.name == "nt":
        return "bitlocker" if _bitlocker_on(_windows_volume(path)) else "dpapi"
    if sys.platform == "darwin" and _encrypted_apfs(path):
        return "apfs"
    raise OutputRefused("Encryption and ownership permissions could not be verified on the destination volume. "
                        "Choose a protected APFS volume on Mac or use Windows with BitLocker or account encryption.")


# ----------------------------------------------------------------------------- ACL

def _current_sid(system_root: str) -> str:
    whoami = os.path.join(system_root, "System32", "whoami.exe")
    out = subprocess.run([whoami, "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    sid = out.stdout.strip().split(",")[-1].strip('"') if out.returncode == 0 else ""
    if not re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+)+", sid):
        raise OutputRefused("Could not determine the current user to restrict the report folder.")
    return sid


def _create_windows_case(path: str, sid: str):
    """Create the new directory with a protected DACL in the same system call."""
    import ctypes
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    security = ctypes.WinDLL("advapi32", use_last_error=True)
    descriptor = ctypes.c_void_p()
    sddl = f"O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
    if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor.value, False)
        if not kernel.CreateDirectoryW(path, ctypes.byref(attrs)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.LocalFree(descriptor)


def _windows_acl_snapshot(path: str) -> bytes:
    import ctypes
    from ctypes import wintypes

    security = ctypes.WinDLL("advapi32", use_last_error=True)
    owner_and_dacl = 0x5
    needed = wintypes.DWORD()
    security.GetFileSecurityW(path, owner_and_dacl, None, 0, ctypes.byref(needed))
    if not needed.value:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_string_buffer(needed.value)
    if not security.GetFileSecurityW(path, owner_and_dacl, buffer, len(buffer), ctypes.byref(needed)):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer.raw


def _read_acl(path: str, ps: str):
    """(protected, [[sid, Allow|Deny, inherited], ...]) as Windows reports them."""
    script = ("$ErrorActionPreference='Stop'; $a=Get-Acl -LiteralPath $env:PCST_PATH; 'PROTECTED=' + $a.AreAccessRulesProtected; 'OWNER=' + $a.GetOwner([Security.Principal.SecurityIdentifier]).Value; "
              "foreach($r in $a.Access){ 'ACE=' + $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value + ';' + $r.AccessControlType + ';' + $r.IsInherited }")
    try:
        res = subprocess.run([ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True,
                             timeout=60, env=_ps_env(PCST_PATH=path), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        raise OutputRefused("The report folder permissions could not be verified.")
    lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
    if res.returncode != 0:
        raise OutputRefused("The report folder permissions could not be verified.")
    owner = next((l[6:] for l in lines if l.startswith("OWNER=")), "")
    return "PROTECTED=True" in lines, owner, [l[4:].split(";") for l in lines if l.startswith("ACE=")]


def verify_acl_windows(path: str, sid: str, ps: str):
    """Read the ACL back: protected, and every entry belongs to the user or SYSTEM and is not inherited."""
    protected, owner, aces = _read_acl(path, ps)
    if not protected or owner != sid:
        raise OutputRefused("The report folder permissions could not be verified.")
    allowed = {sid, "S-1-5-18"}
    if not aces or any(len(a) != 3 or a[0] not in allowed or a[1:] != ["Allow", "False"] for a in aces):
        raise OutputRefused("The report folder permissions are not limited to your account; nothing was written.")
    if not any(a[0] == sid and a[1] == "Allow" for a in aces):
        raise OutputRefused("The report folder permissions could not be verified.")



# ----------------------------------------------------------------------------- anchored directories

@contextmanager
def _pin_windows_directory(path: str):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.restype = wintypes.HANDLE
    # Keep the directory in place during pathname-based operations. Open a reparse point itself.
    handle = create(path, 0x80, 0x3, None, 3, 0x02200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    handle = wintypes.HANDLE(handle)
    try:
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or st.st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise OutputRefused("A report directory changed or contains a reparse point.")
        actual = ctypes.create_unicode_buffer(32768)
        length = kernel.GetFinalPathNameByHandleW(handle, actual, len(actual), 0)
        if not 0 < length < len(actual) or not actual.value.startswith("\\\\?\\"):
            raise OutputRefused("The actual Windows directory name could not be verified.")
        # A volume root can be reported with or without the final separator.
        if os.path.normcase(actual.value[4:].rstrip("\\")) != os.path.normcase(path.rstrip("\\")):
            raise OutputRefused("The report path does not name the actual Windows directory.")
        yield
    finally:
        kernel.CloseHandle(handle)


@contextmanager
def _directory(path: str, *, create_parents=False):
    """Anchor each component without following links. POSIX operations use the last directory fd."""
    with ExitStack() as handles:
        fd = None
        for index, component in enumerate(reversed(_components(path))):
            name = os.path.basename(component) if index and os.name != "nt" else component
            if create_parents and index and not os.path.lexists(component):
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass  # Another process created it. The open below must still verify it.
            if os.name == "nt":
                handles.enter_context(_pin_windows_directory(component))
            else:
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                handles.callback(os.close, fd)
        yield fd


def _permission_state(path: str, fd: int | None):
    if fd is None:
        return _windows_acl_snapshot(path)
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise OutputRefused("The case folder permissions are no longer private.")
    if sys.platform == "darwin":
        import ctypes

        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        libc.acl_get_fd_np.restype = ctypes.c_void_p
        ctypes.set_errno(0)
        acl = libc.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED
        if acl is None and ctypes.get_errno() == errno.ENOENT:
            return None
        if acl is None:
            raise OutputRefused("The case folder ACL could not be checked.")
        try:
            entry = ctypes.c_void_p()
            if libc.acl_get_entry(ctypes.c_void_p(acl), 0, ctypes.byref(entry)) == 0:  # ACL_FIRST_ENTRY
                raise OutputRefused("The case folder inherited an extended ACL.")
            # Darwin returns -1/EINVAL when the ACL has no entries.
            if ctypes.get_errno() != errno.EINVAL:
                raise OutputRefused("The case folder ACL could not be checked.")
        finally:
            libc.acl_free(ctypes.c_void_p(acl))
    return None


def _identity(info):
    return info.st_dev, info.st_ino


def _entry(folder: str, fd: int | None, name: str) -> str:
    return os.path.join(folder, name) if fd is None else name


def _publish(folder: str, fd: int | None, staged: str, final: str):
    """Publish without replacing any existing file, including on POSIX."""
    if fd is None:
        os.rename(os.path.join(folder, staged), os.path.join(folder, final))
    else:
        os.link(staged, final, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.unlink(staged, dir_fd=fd)


# ----------------------------------------------------------------------------- report transaction

class Output:
    """A freshly created case folder. Only a validated completion marker makes it readable."""

    def __init__(self, path, encryption, identity, permissions, volume, forbidden_parents):
        self.path, self.encryption = path, encryption
        self._identity, self._permissions, self._volume = identity, permissions, volume
        self._forbidden = forbidden_parents
        self._staged = {}
        self._created = {}
        self._complete = False

    def final_name(self, name: str) -> str:
        return name + PROTECTED_SUFFIX if self.encryption == "dpapi" else name

    def _check(self, fd: int | None, *, verify_encryption=False):
        _check_location(self.path, self._forbidden)
        current = os.lstat(self.path)
        if (_identity(current) != self._identity or (fd is not None and _identity(os.fstat(fd)) != self._identity)
                or _permission_state(self.path, fd) != self._permissions
                or (fd is None and _windows_volume(self.path) != self._volume)):
            raise OutputRefused("The report location or permissions changed during the write.")
        if (verify_encryption and self.encryption != "dpapi"
                and verify_encrypted(self.path) != self.encryption):
            raise OutputRefused("The destination volume's encryption changed during the write.")
        if verify_encryption and _identity(os.lstat(self.path)) != self._identity:
            raise OutputRefused("The report location changed during the encryption check.")

    def _write_new(self, fd: int | None, name: str, data: bytes):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(_entry(self.path, fd, name), flags, 0o600, dir_fd=fd), "wb") as handle:
            self._created[name] = _identity(os.fstat(handle.fileno()))
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

    def stage(self, name: str, text: str):
        if name not in REPORT_FILES or name in self._staged or self._complete:
            raise OutputRefused("The report has an unexpected or repeated file.")
        final = self.final_name(name)
        data = text.encode("utf-8")
        if self.encryption == "dpapi":
            data = protect(data)
        if len(data) > MAX_REPORT_BYTES:
            raise OutputRefused("A report file exceeded the storage limit.")
        with _directory(self.path) as fd:
            self._check(fd, verify_encryption=True)
            self._write_new(fd, "." + final + ".partial", data)
            self._check(fd)
        self._staged[name] = hashlib.sha256(data).hexdigest()

    def _publish(self, fd, staged, final):
        path = _entry(self.path, fd, staged)
        info = os.lstat(path, dir_fd=fd)
        if not stat.S_ISREG(info.st_mode) or _identity(info) != self._created[staged]:
            raise OutputRefused("A staged report file changed before completion.")
        _publish(self.path, fd, staged, final)
        self._created[final] = self._created.pop(staged)

    def commit(self):
        if self._complete or set(self._staged) != set(REPORT_FILES):
            raise OutputRefused("The report set is incomplete.")
        marker = json.dumps({"version": 1, "files": {self.final_name(k): v for k, v in self._staged.items()}}).encode("ascii")
        pending = COMPLETION_FILE + ".partial"
        with _directory(self.path) as fd:
            for name in REPORT_FILES:
                self._check(fd, verify_encryption=True)
                final = self.final_name(name)
                self._publish(fd, "." + final + ".partial", final)
            self._write_new(fd, pending, marker)
            self._check(fd, verify_encryption=True)
            self._publish(fd, pending, COMPLETION_FILE)
            self._complete = True

    def discard(self):
        if self._complete or not self._created:
            return
        try:
            with _directory(self.path) as fd:
                self._check(fd)
                for name, identity in self._created.items():
                    path = _entry(self.path, fd, name)
                    try:
                        if _identity(os.lstat(path, dir_fd=fd)) == identity:
                            os.unlink(path, dir_fd=fd)
                    except OSError:
                        pass
        except (OutputRefused, OSError):
            pass
        finally:
            self._staged.clear()
            self._created.clear()


def _storage_path(path: str) -> str:
    if os.name == "nt":
        resolved = os.path.realpath(path)
        if os.path.normcase(os.path.splitdrive(resolved)[0]) != os.path.normcase(os.path.splitdrive(path)[0]):
            raise OutputRefused("Redirected Windows drives are not allowed for reports.")
        return resolved
    if path != "/":
        first = _components(path)[-2]
        if _system_link(first):
            return os.path.normpath(os.path.join(os.path.realpath(first), os.path.relpath(path, first)))
    return path


def prepare_output(path: str, forbidden_parents=()) -> Output:
    parents = tuple(forbidden_parents)
    forbidden = tuple(os.path.realpath(p) for p in parents if p)
    full = _check_location(_storage_path(check_output_path(path, parents)), forbidden)
    if os.path.isdir(full):
        from uuid import uuid4
        full = os.path.join(full, "case-" + uuid4().hex)
    parent, name = os.path.split(full)
    ancestor = next(p for p in _components(parent) if os.path.lexists(p))
    with _directory(ancestor):
        encryption = verify_encrypted(ancestor)
    with _directory(parent, create_parents=True) as parent_fd:
        _check_location(full, forbidden)
        if os.name == "nt":
            volume = _windows_volume(parent)
            ps, system_root = _powershell()
            sid = _current_sid(system_root)
            _create_windows_case(full, sid)
        else:
            volume = None
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        created = os.lstat(_entry(parent, parent_fd, name), dir_fd=parent_fd)
        with _directory(full) as fd:
            if os.name == "nt":
                permissions = _windows_acl_snapshot(full)
                verify_acl_windows(full, sid, ps)
            else:
                permissions = _permission_state(full, fd)
            output = Output(full, encryption, _identity(created), permissions, volume, forbidden)
            output._check(fd, verify_encryption=True)
            return output


def _read_entry(folder: str, fd: int | None, name: str, size_limit: int) -> bytes:
    path = _entry(folder, fd, name)
    info = os.lstat(path, dir_fd=fd)
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        raise OutputRefused("A report file is not a regular local file.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, dir_fd=fd), "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode) or _identity(opened) != _identity(info):
            raise OutputRefused("A report file changed while it was being opened.")
        data = handle.read(size_limit + 1)
        if len(data) > size_limit:
            raise OutputRefused("A report file exceeded the storage limit.")
        return data


def read_report_file(path: str) -> str:
    folder, name = os.path.split(os.path.abspath(path))
    folder = _check_location(_storage_path(_check_location(folder)))
    suffix = PROTECTED_SUFFIX if name.endswith(PROTECTED_SUFFIX) else ""
    expected = {item + suffix for item in REPORT_FILES}
    if name not in expected:
        raise OutputRefused("Unknown report file.")
    with _directory(folder) as fd:
        try:
            marker = json.loads(_read_entry(folder, fd, COMPLETION_FILE, 4096))
            if marker.get("version") != 1 or set(marker["files"]) != expected:
                raise ValueError
            for item in sorted(expected):
                data = _read_entry(folder, fd, item, MAX_REPORT_BYTES)
                if hashlib.sha256(data).hexdigest() != marker["files"][item]:
                    raise ValueError
                if item == name:
                    requested = data
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            raise OutputRefused("The report is incomplete or one of its files changed.") from exc
    return (unprotect(requested) if suffix else requested).decode("utf-8")
