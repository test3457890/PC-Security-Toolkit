"""Read-only, bounded access to a user-provided bug report. Nothing is extracted to disk.

The source file is opened read-only, hashed before and after analysis, and never
modified. Zip archives are inspected in memory with hard limits on entry count, actual
decompressed bytes (not the sizes the archive claims) and compression ratio. Links,
nested archives and unsafe names are ignored and reported, never followed.
"""
from __future__ import annotations

import hashlib
import io
import os
import stat
import zipfile
from dataclasses import dataclass, field

MAX_SOURCE_BYTES = 2 * 1024 ** 3        # 2 GiB source file
MAX_ENTRIES = 20000
MAX_TEXT_BYTES = 512 * 1024 ** 2        # decompressed main report text
MAX_TOTAL_BYTES = 1024 ** 3             # everything read from the archive
MAX_RATIO = 200                         # decompressed : compressed, per entry
MAX_LINE = 1024 ** 2                    # longer lines are read in pieces, never whole


class InputRejected(ValueError):
    """The file cannot be analysed safely. Reported as 'Scan incomplete'."""


@dataclass
class SourceInfo:
    path: str
    size: int
    sha256: str
    mtime_ns: int
    kind: str = "unknown"
    notes: list = field(default_factory=list)      # problems that affect the report text itself
    skipped: list = field(default_factory=list)    # other archive entries ignored for safety


def _hash_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def describe_source(path: str) -> SourceInfo:
    from .storage import has_reparse_point
    if not os.path.isfile(path) or os.path.islink(path) or has_reparse_point(path):
        raise InputRejected("The bug report must be a regular file (not a folder, link, or inside a junction or other reparse point).")
    st = os.stat(path)
    if st.st_size == 0:
        raise InputRejected("The file is empty.")
    if st.st_size > MAX_SOURCE_BYTES:
        raise InputRejected("The file is larger than the 2 GiB limit.")
    return SourceInfo(path=os.path.abspath(path), size=st.st_size, sha256=_hash_file(path), mtime_ns=st.st_mtime_ns)


def verify_unchanged(info: SourceInfo) -> bool:
    st = os.stat(info.path)
    return st.st_size == info.size and st.st_mtime_ns == info.mtime_ns and _hash_file(info.path) == info.sha256


class _Budget:
    def __init__(self, limit: int):
        self.limit, self.used = limit, 0

    def take(self, n: int):
        self.used += n
        if self.used > self.limit:
            raise InputRejected("The archive expands beyond the safety limit (possible zip bomb).")


def _bounded_lines(raw, budget: _Budget, per_entry_limit: int, compressed: int | None):
    """Yield decoded lines while counting the bytes actually produced."""
    produced = 0
    while True:
        line = raw.readline(MAX_LINE)
        if not line:
            break
        produced += len(line)
        budget.take(len(line))
        if produced > per_entry_limit:
            raise InputRejected("The report text is larger than the safety limit.")
        if compressed is not None and produced > 1024 * 1024 and produced > MAX_RATIO * max(compressed, 1):
            raise InputRejected("The archive compression ratio is unsafe (possible zip bomb).")
        yield line.decode("utf-8", errors="replace").rstrip("\r\n")


def _safe_name(name: str) -> bool:
    return not (name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/") or ":" in name or "\x00" in name)


def open_report_lines(info: SourceInfo):
    """Return (iterator over the main report text lines, notes). The caller must consume it
    inside a `with` block of the returned context manager."""
    return _ReportReader(info)


class _ReportReader:
    def __init__(self, info: SourceInfo):
        self.info = info
        self._zip = None
        self._file = None

    def __enter__(self):
        try:
            return self._open()
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def _open(self):
        handle = open(self.info.path, "rb")
        self._file = handle
        head = handle.read(4)
        handle.seek(0)
        budget = _Budget(MAX_TOTAL_BYTES)
        if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
            self.info.kind = "zip"
            try:
                self._zip = zipfile.ZipFile(handle)
                infos = self._zip.infolist()
            except (zipfile.BadZipFile, OSError, ValueError) as exc:
                raise InputRejected(f"The archive is damaged or not a valid zip file ({type(exc).__name__}).")
            if len(infos) > MAX_ENTRIES:
                raise InputRejected("The archive has too many entries.")
            main = self._choose_main(infos, budget)
            raw = self._zip.open(main, "r")
            return _bounded_lines(raw, budget, MAX_TEXT_BYTES, main.compress_size)
        self.info.kind = "text"
        return _bounded_lines(handle, budget, MAX_TEXT_BYTES, None)

    def _choose_main(self, infos, budget):
        usable = {}
        for item in infos:
            mode = (item.external_attr >> 16) & 0o170000
            base = item.filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
            # Only entries that could be the report text matter to the result; anything else
            # was never going to be read, so skipping it is noted but does not make the scan incomplete.
            target = self.info.notes if (base == "main_entry.txt" or base.startswith("bugreport")) else self.info.skipped
            if not _safe_name(item.filename):
                target.append("An entry with an unsafe name was ignored.")
                continue
            if mode == stat.S_IFLNK:
                target.append("A link inside the archive was ignored.")
                continue
            if item.flag_bits & 0x1:
                target.append("An encrypted entry was ignored.")
                continue
            if base.endswith((".zip", ".gz", ".tar", ".7z")):
                target.append("A nested archive was not opened.")
                continue
            usable[item.filename] = item
        # Android names the main text in main_entry.txt.
        pointer = usable.get("main_entry.txt")
        if pointer is not None:
            if pointer.file_size > 4096:
                raise InputRejected("main_entry.txt is unexpectedly large.")
            data = self._zip.read(pointer)[:4096]
            budget.take(len(data))
            target = data.decode("utf-8", errors="replace").strip()
            if target in usable:
                return usable[target]
            self.info.notes.append("main_entry.txt names a file that is missing or unsafe.")
        candidates = [i for n, i in usable.items() if "/" not in n and n.lower().startswith("bugreport") and n.lower().endswith(".txt")]
        if len(candidates) == 1:
            return candidates[0]
        raise InputRejected("No single main bug report text was found in the archive.")

    def __exit__(self, *exc):
        if self._zip is not None:
            self._zip.close()
            self._zip = None
        if self._file is not None:
            self._file.close()
            self._file = None
        return False
