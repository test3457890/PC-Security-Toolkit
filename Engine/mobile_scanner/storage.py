"""Output folder readable only by the current user; files are created, never overwritten."""
from __future__ import annotations

import os
import subprocess


class OutputRefused(RuntimeError):
    pass


def _restrict_windows(path: str):
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    whoami = os.path.join(system_root, "System32", "whoami.exe")
    icacls = os.path.join(system_root, "System32", "icacls.exe")
    out = subprocess.run([whoami, "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30)
    sid = out.stdout.strip().split(",")[-1].strip('"') if out.returncode == 0 else ""
    if not sid.startswith("S-1-"):
        raise OutputRefused("Could not determine the current user to restrict the report folder.")
    res = subprocess.run([icacls, path, "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
                         capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        raise OutputRefused("Could not restrict the report folder permissions.")


def prepare_output(path: str) -> str:
    path = os.path.abspath(path)
    if os.path.lexists(path):
        if os.path.islink(path) or not os.path.isdir(path) or os.listdir(path):
            raise OutputRefused("Choose a new or empty output folder; existing files are never replaced.")
    else:
        os.makedirs(path, mode=0o700)
    if os.name == "nt":
        _restrict_windows(path)
    else:
        os.chmod(path, 0o700)
    return path


def write_new(folder: str, name: str, text: str) -> str:
    target = os.path.join(folder, name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(text.encode("utf-8"))
    return target
