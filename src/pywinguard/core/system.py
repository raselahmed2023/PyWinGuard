"""Hardened helpers for launching external tools and recognising filesystem links."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

# Reparse tags that redirect to another location: symbolic links and directory junctions.
_REDIRECTING_REPARSE_TAGS: frozenset[int] = frozenset({0xA000000C, 0xA0000003})


def is_link_like(path: Path | str) -> bool:
    """Return True for symbolic links and Windows directory junctions.

    ``Path.is_symlink`` ignores junctions, and ``os.walk`` follows them before Python 3.12.
    """
    try:
        return is_link_stat(os.lstat(path))
    except (OSError, ValueError):
        return False


def is_link_stat(info: os.stat_result) -> bool:
    """Return True if ``info``, taken without following links, describes a link or junction."""
    return (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_reparse_tag", 0) in _REDIRECTING_REPARSE_TAGS
    )


def remove_file(path: Path) -> None:
    """Delete a file, including one marked read-only, which Windows refuses to delete."""
    try:
        path.unlink(missing_ok=True)
    except PermissionError:
        info = os.lstat(path)
        # Hard links share the attribute, so clearing it would change a file elsewhere.
        if info.st_mode & stat.S_IWRITE or info.st_nlink > 1 or is_link_stat(info):
            raise
        os.chmod(path, stat.S_IWRITE)
        try:
            path.unlink(missing_ok=True)
        except OSError:
            os.chmod(path, stat.S_IREAD)
            raise


def system_tool(relative_path: str) -> str:
    """Return the absolute ``System32`` path of a Windows tool such as ``schtasks.exe``."""
    system_root = os.environ.get("SYSTEMROOT", "").strip() or r"C:\Windows"
    return str(Path(system_root) / "System32" / relative_path)


def powershell_command(script: str) -> list[str]:
    """Build a non-interactive Windows PowerShell command line running ``script``."""
    executable = system_tool(r"WindowsPowerShell\v1.0\powershell.exe")
    return [executable, "-NoProfile", "-NonInteractive", "-Command", script]


def find_git() -> str | None:
    """Locate git on ``PATH`` without ever considering the current directory.

    Windows searches the current directory before ``PATH``, so a scanned repository that
    ships its own ``git.exe`` could otherwise be executed by the scanner.
    """
    if sys.platform != "win32":
        return shutil.which("git")
    for raw_entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = raw_entry.strip().strip('"')
        if not entry or not os.path.isabs(entry):
            continue
        candidate = os.path.join(entry, "git.exe")
        if os.path.isfile(candidate):
            return candidate
    return None


def run_tool(
    command: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run ``command`` without a shell and without flashing a console window."""
    return subprocess.run(
        list(command),
        capture_output=True,
        stdin=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        shell=False,
        check=False,
        env=dict(env) if env is not None else None,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
