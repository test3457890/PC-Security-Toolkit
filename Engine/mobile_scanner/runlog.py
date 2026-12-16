"""Run log for each scan: structured, allowlisted diagnostic events only.

Written as scan.log next to the report (same encrypted, restricted folder), so a live test
can show what happened. Rules, enforced here rather than trusted to callers:
  * Only event names in EVENTS are written, each with only its allowlisted field names.
  * Field values are booleans, numbers, or short tokens matching TOKEN_RE (letters, digits
    and . _ , : + -; no spaces). A string that does not match is written as "[withheld]".
    Free text (messages, paths, names, file contents) therefore cannot reach the log.
  * Errors record only the exception's type, if it is a standard Python exception (other
    types are written as "Other"), and code locations inside the toolkit's own package
    (file name, line number, function). Exception messages and tracebacks are never written,
    because they can contain input data.
  * --verbose prints the same lines to the console as they happen.
"""
from __future__ import annotations

import builtins
import os
import platform
import re
import time
from datetime import datetime, timezone

from . import __version__

MAX_LINES = 2000
TOKEN_RE = re.compile(r"[A-Za-z0-9_.,:+-]{0,80}")
WITHHELD = "[withheld]"
_PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
_STANDARD_EXCEPTIONS = {n for n, v in vars(builtins).items() if isinstance(v, type) and issubclass(v, BaseException)}
_STANDARD_EXCEPTIONS |= {"BadZipFile", "LargeZipFile", "InvalidFileException", "JSONDecodeError", "SubprocessError",
                         "TimeoutExpired", "CalledProcessError", "OutputRefused", "InputRejected", "BackupRejected",
                         "IndicatorError", "ConsentRefused", "MethodDisabled"}

_CLASS = ("known", "suspicious", "config", "none_known", "unsupported", "incomplete")
EVENTS = {
    "start": {"version", "command", "python", "os", "os_release", "machine", "utc"},
    "consent": {"given", "other_data_owners"},
    "indicators": {"source", "usable", "apps", "domains", "not_applicable", "newest", "sha256_prefix"},
    "source": {"size", "sha256_prefix"},
    "output_ready": {"restricted", "encryption"},
    "input_rejected": {"reason"},
    "parsed": {"kind", "lines", "sections", "known_sections", "domains_truncated", "properties", "packages",
               "system_packages", "accessibility", "admins", "domains", "device_class", "skipped_entries", "notes"},
    "source_unchanged": {"value"},
    "backup_read": {"files", "product_type", "ios_version", "encrypted", "finished", "app_list", "apps", "notes"},
    "backup_unchanged": {"value"},
    "guidance": {"device"},
    "report_written": {"overall", "findings", "encryption", *_CLASS},
    "interrupted": set(),
    "error": {"where", "type"},
    "frame": {"file", "line", "function"},
}


class RunLog:
    def __init__(self, command: str, verbose: bool = False, out=None):
        self._t0 = time.monotonic()
        self.lines: list = []
        self.errors = 0
        self.verbose, self._out = verbose, out
        self.redact = None   # kept for callers; values are allowlisted instead of redacted
        self.step("start", version=__version__, command=command, python=platform.python_version(),
                  os=platform.system(), os_release=platform.release()[:40], machine=platform.machine()[:20],
                  utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def scrub_path(self, path):
        """Kept for callers. Paths can never reach the log: they fail the token check."""

    def _emit(self, line: str):
        if len(self.lines) < MAX_LINES:
            self.lines.append(line)
        elif len(self.lines) == MAX_LINES:
            self.lines.append("... log truncated")
        if self.verbose and self._out:
            self._out("[log] " + line)

    @staticmethod
    def _value(value) -> str:
        if isinstance(value, bool) or value is None:
            return str(value)
        if isinstance(value, int):
            return str(value)
        if isinstance(value, float):
            return str(round(value, 3))
        if isinstance(value, str) and TOKEN_RE.fullmatch(value):
            return value
        return WITHHELD

    def step(self, name: str, **fields):
        allowed = EVENTS.get(name)
        if allowed is None:
            name, fields, allowed = "unlisted_event", {}, set()
        parts = [f"{k}={self._value(v)}" for k, v in fields.items() if k in allowed]
        dropped = [k for k in fields if k not in allowed]
        if dropped:
            parts.append(f"dropped_fields={len(dropped)}")
        self._emit(f"{time.monotonic() - self._t0:8.3f}s {name}" + (" " + " ".join(parts) if parts else ""))

    def error(self, where: str, exc: BaseException):
        self.errors += 1
        kind = type(exc).__name__
        self.step("error", where=where, type=kind if kind in _STANDARD_EXCEPTIONS else "Other")
        tb = exc.__traceback__
        frames = []
        while tb is not None:
            code = tb.tb_frame.f_code
            if os.path.dirname(os.path.abspath(code.co_filename)) == _PACKAGE_DIR:
                frames.append((os.path.basename(code.co_filename), tb.tb_lineno, code.co_name))
            tb = tb.tb_next
        for file, line, func in frames[-15:]:
            self.step("frame", file=file, line=line, function=func)

    def text(self) -> str:
        return ("PC Security Toolkit - phone and watch scan log (structured events only; designed to hold no personal data)\n"
                + "\n".join(self.lines) + "\n")
