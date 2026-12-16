"""Run log for each scan: steps, timings, counts and errors, without personal data.

Written as scan.log next to the report (same restricted folder), so a live test can show
exactly what happened. Rules:
  * Fields are numbers, booleans or short strings chosen by the code (method keys, device
    types, section names), never paths, file contents, names or identifiers from the input.
  * Error tracebacks are kept (they show where the toolkit failed), but the home folder,
    the input and output paths and anything the report redactor masks are scrubbed first.
  * --verbose prints the same lines to the console as they happen.
"""
from __future__ import annotations

import os
import platform
import re
import time
import traceback
from datetime import datetime, timezone

from . import __version__

MAX_LINES = 2000
MAX_STR = 120
# Absolute paths (POSIX, Windows drive or UNC) inside error messages.
PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\|/)[^\s'\"<>|]*")


class RunLog:
    def __init__(self, command: str, verbose: bool = False, out=None):
        self._t0 = time.monotonic()
        self.lines: list = []
        self.errors = 0
        self.verbose, self._out = verbose, out
        self._scrub_paths: set = set()
        self.redact = None
        self.step("start", version=__version__, command=command, python=platform.python_version(),
                  os=platform.system(), os_release=platform.release()[:40], machine=platform.machine()[:20],
                  utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def scrub_path(self, path):
        """Never let this path (an input or output location) appear in the log."""
        if path:
            self._scrub_paths.add(os.path.abspath(str(path)))
            self._scrub_paths.add(str(path))

    def _scrub(self, text: str) -> str:
        for p in sorted(self._scrub_paths, key=len, reverse=True):
            if len(p) >= 3:
                text = text.replace(p, "[path]")
        home = os.path.expanduser("~")
        if home and home not in ("/", "~") and len(home) >= 3:
            text = text.replace(home, "~")
        user = os.environ.get("USERNAME") or os.environ.get("USER")
        if user and len(user) >= 3:
            text = text.replace(user, "[user]")
        if self.redact is not None:
            text = self.redact(text)
        return text

    def _emit(self, line: str):
        if len(self.lines) < MAX_LINES:
            self.lines.append(line)
        elif len(self.lines) == MAX_LINES:
            self.lines.append("... log truncated")
        if self.verbose and self._out:
            self._out("[log] " + line)

    def step(self, name: str, **fields):
        parts = []
        for key, value in fields.items():
            if isinstance(value, bool) or value is None:
                parts.append(f"{key}={value}")
            elif isinstance(value, (int, float)):
                parts.append(f"{key}={round(value, 3) if isinstance(value, float) else value}")
            elif isinstance(value, str):
                parts.append(f"{key}={self._scrub(value[:MAX_STR])!r}")
            else:
                parts.append(f"{key}=<{type(value).__name__}>")
        self._emit(f"{time.monotonic() - self._t0:8.3f}s {name}" + (" " + " ".join(parts) if parts else ""))

    def error(self, where: str, exc: BaseException):
        self.errors += 1
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        self.step("error", where=where, type=type(exc).__name__)
        for line in self._scrub(tb).rstrip().splitlines()[-40:]:
            # Code locations ("File ...", already scrubbed of the home folder) are kept; any other
            # absolute path, which can only come from data or the environment, is masked.
            if not line.lstrip().startswith('File "'):
                line = PATH_RE.sub("[path]", line)
            self._emit("          | " + line)

    def text(self) -> str:
        return "PC Security Toolkit - phone and watch scan log (no personal data)\n" + "\n".join(self.lines) + "\n"
