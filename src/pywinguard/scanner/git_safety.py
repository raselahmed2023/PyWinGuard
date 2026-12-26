"""Detect git metadata that would make git open a network location.

A repository controls its own ``.git`` folder. Its settings can name files on a network share,
and on Windows merely opening such a path sends the user's login hash to that server. No git
option turns this off, so the metadata is checked before git is allowed to read it.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from pywinguard.core.system import is_link_like, run_tool

_NETWORK_PATH_RE = re.compile(r"[\\/]{2}|[\\/]\?\?[\\/]")
# Addresses in these sections are only used by commands that talk to a remote.
_REMOTE_ONLY_SECTIONS = ("branch.", "lfs.", "remote.", "submodule.", "url.")
_MAX_DEPTH = 5
_MAX_POINTER_BYTES = 64 * 1024


def _is_network_path(value: str) -> bool:
    cleaned = value.strip().strip('"').removeprefix(":(optional)")
    return _NETWORK_PATH_RE.match(cleaned) is not None


def _read_pointer(path: Path) -> str:
    with path.open("rb") as handle:
        return handle.read(_MAX_POINTER_BYTES).decode("utf-8", errors="replace")


def _check_config(git: str, config: Path, env: dict[str, str], depth: int = 0) -> str | None:
    if not config.is_file():
        return None
    if depth > _MAX_DEPTH:
        return "its git configuration includes too many other files"
    # Git parses the file itself, so unusual quoting cannot hide a value. "--no-includes" keeps
    # it from opening anything else, and "-C" keeps it out of the scanned folder.
    listing = run_tool(
        [
            git,
            "-C",
            str(Path(git).parent),
            "config",
            "--file",
            str(config),
            "--no-includes",
            "--null",
            "--list",
        ],
        timeout=30,
        env=env,
    )
    if listing.returncode != 0:
        return "its git configuration could not be read"

    for item in listing.stdout.split("\0"):
        key, _, value = item.partition("\n")
        if key.startswith(_REMOTE_ONLY_SECTIONS):
            continue
        is_extension = key.startswith("extensions.")
        if _is_network_path(value) or (is_extension and _NETWORK_PATH_RE.search(value)):
            return f"its git setting '{key}' points to a network location"
        is_include = key == "include.path" or (
            key.startswith("includeif.") and key.endswith(".path")
        )
        if is_include and not value.startswith(("~", "%(prefix)")):
            included = Path(os.path.normpath(config.parent / value))
            problem = _check_config(git, included, env, depth + 1)
            if problem is not None:
                return problem
    return None


def _check_alternates(objects_dir: Path, depth: int = 0) -> str | None:
    alternates = objects_dir / "info" / "alternates"
    if not alternates.is_file():
        return None
    if depth > _MAX_DEPTH:
        return "it borrows objects from too many other repositories"
    for line in _read_pointer(alternates).splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.startswith('"') or _is_network_path(entry):
            return "it borrows objects from a network location"
        problem = _check_alternates(Path(os.path.normpath(objects_dir / entry)), depth + 1)
        if problem is not None:
            return problem
    return None


def find_unsafe_git_metadata(git: str, repo_dir: Path, env: dict[str, str]) -> str | None:
    """Return why git must not open ``repo_dir``, or None when it is safe to read.

    Raises ``OSError`` or ``subprocess.TimeoutExpired`` when the metadata cannot be checked.
    """
    git_dir = repo_dir / ".git"
    if is_link_like(git_dir):
        return "its .git folder is a link"
    if git_dir.is_file():
        target = _read_pointer(git_dir).strip().removeprefix("gitdir:").strip()
        if _is_network_path(target):
            return "its .git file points to a network location"
        git_dir = Path(os.path.normpath(repo_dir / target))

    common_dir = git_dir
    if (git_dir / "commondir").is_file():
        target = _read_pointer(git_dir / "commondir").strip()
        if _is_network_path(target):
            return "its shared git folder is on a network location"
        common_dir = Path(os.path.normpath(git_dir / target))

    configs = dict.fromkeys(
        (common_dir / "config", git_dir / "config", git_dir / "config.worktree")
    )
    for config in configs:
        problem = _check_config(git, config, env)
        if problem is not None:
            return problem
    return _check_alternates(common_dir / "objects")
