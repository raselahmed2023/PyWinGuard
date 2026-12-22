"""Application paths and resource resolution for PyWinGuard."""

from __future__ import annotations

import os
import sys
import sysconfig
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "PyWinGuard"
DEFAULT_MAX_TEXT_BYTES = 2 * 1024 * 1024  # 2 MiB text scan cap
DEFAULT_MAX_FONT_BYTES = 10 * 1024 * 1024  # 10 MiB font inspection cap


@dataclass(frozen=True, slots=True)
class AppPaths:
    """Resolved filesystem paths for runtime data and bundled external assets."""

    data_dir: Path
    quarantine_dir: Path
    backups_dir: Path
    resource_root: Path
    rules_dir: Path
    presets_dir: Path
    schemas_dir: Path


def get_resource_root() -> Path:
    """Resolve the base directory containing bundled rules/, presets/, and schemas/.

    Supports PyInstaller frozen bundles (``sys._MEIPASS``), source checkouts, and regular
    ``pip install`` layouts. The current directory is deliberately never used: a scanned
    repository could otherwise supply its own rules and registry presets.
    """
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()

    # src/pywinguard/core/config.py -> repository root is 3 levels above core/
    source_root = Path(__file__).resolve().parents[3]
    if (source_root / "rules").is_dir():
        return source_root

    for scheme in (sysconfig.get_default_scheme(), sysconfig.get_preferred_scheme("user")):
        installed = Path(sysconfig.get_path("data", scheme)) / "share" / "pywinguard"
        if (installed / "rules").is_dir():
            return installed.resolve()

    return source_root


def get_app_data_dir(app_name: str = APP_NAME) -> Path:
    """Resolve the per-user writable data directory.

    Uses ``%LOCALAPPDATA%\\PyWinGuard`` on Windows when available and falls back
    to XDG / user home directories on non-Windows environments for testing.
    """
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        return Path(local_app_data) / app_name

    if sys.platform == "win32":
        return Path.home() / "AppData" / "Local" / app_name

    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data_home:
        return Path(xdg_data_home) / app_name

    return Path.home() / ".local" / "share" / app_name


def get_app_paths(
    data_dir: Path | str | None = None,
    resource_root: Path | str | None = None,
) -> AppPaths:
    """Build an :class:`AppPaths` bundle without modifying the filesystem."""
    resolved_data = Path(data_dir).resolve() if data_dir is not None else get_app_data_dir()
    resolved_resources = (
        Path(resource_root).resolve() if resource_root is not None else get_resource_root()
    )

    return AppPaths(
        data_dir=resolved_data,
        quarantine_dir=resolved_data / "quarantine",
        backups_dir=resolved_data / "backups",
        resource_root=resolved_resources,
        rules_dir=resolved_resources / "rules",
        presets_dir=resolved_resources / "presets",
        schemas_dir=resolved_resources / "schemas",
    )


def ensure_data_dirs(paths: AppPaths) -> None:
    """Create writable runtime directories (`data_dir`, `quarantine_dir`, `backups_dir`)."""
    paths.data_dir.mkdir(parents=True, exist_ok=True)
    paths.quarantine_dir.mkdir(parents=True, exist_ok=True)
    paths.backups_dir.mkdir(parents=True, exist_ok=True)
