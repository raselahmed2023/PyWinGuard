"""Lightweight JSON registry backup manager and optional System Restore Point helper."""

from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from pywinguard.core.config import get_app_paths

MAX_BACKUP_BYTES = 100 * 1024  # < 100 KB lightweight JSON guarantee
_RESTORE_DESC_SAFE_RE = re.compile(r"[^A-Za-z0-9 _.-]+")


class BackupError(Exception):
    """Raised when reading, writing, or validating a registry backup fails."""


@dataclass(frozen=True, slots=True)
class RegistryBackupEntry:
    """Captured original Windows Registry value prior to applying a telemetry tweak."""

    hive: str
    path: str
    name: str
    type: str
    value: int | str | None
    existed: bool
    tweak_id: str = ""
    revert_value: int | str | None = None


@dataclass(frozen=True, slots=True)
class RegistryBackupInfo:
    """Summary metadata for a saved registry backup file."""

    backup_path: Path
    filename: str
    created_at: str
    entry_count: int
    size_bytes: int
    preset_label: str = ""


@dataclass(frozen=True, slots=True)
class RestorePointResult:
    """Outcome of an optional Windows System Restore Point creation attempt."""

    created: bool
    message: str


def is_admin() -> bool:
    """Return True when running with Administrator/root privileges."""
    if sys.platform == "win32":
        try:
            shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
            return bool(shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid() == 0) if geteuid is not None else False


def create_restore_point(
    description: str = "PyWinGuard Pre-Debloat Restore Point",
    *,
    timeout: float = 60.0,
) -> RestorePointResult:
    """Optionally create a Windows System Restore Point via PowerShell.

    Handles non-Windows platforms, missing Administrator elevation, and
    disabled System Protection gracefully without raising.
    """
    if sys.platform != "win32":
        return RestorePointResult(
            created=False,
            message="Windows System Restore Points are only supported on Windows.",
        )

    if not is_admin():
        return RestorePointResult(
            created=False,
            message="Administrator privileges are required to create a System Restore Point.",
        )

    sanitized = _RESTORE_DESC_SAFE_RE.sub(" ", description).strip()[:64]
    if not sanitized:
        sanitized = "PyWinGuard Pre-Debloat Restore Point"

    ps_command = (
        f"Checkpoint-Computer -Description '{sanitized}' "
        "-RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return RestorePointResult(
            created=False,
            message=f"Could not create System Restore Point: {exc}",
        )

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return RestorePointResult(
            created=False,
            message=f"System Restore Point skipped/failed: {detail}",
        )

    return RestorePointResult(
        created=True,
        message=f"Created System Restore Point: {sanitized}",
    )


class RegistryBackupManager:
    """Saves and lists lightweight JSON registry backups under ``backups/``."""

    def __init__(self, backups_dir: Path | str | None = None) -> None:
        base = Path(backups_dir) if backups_dir is not None else get_app_paths().backups_dir
        self.backups_dir = base.resolve()

    def save_backup(
        self,
        entries: Sequence[RegistryBackupEntry],
        *,
        preset_label: str = "custom",
    ) -> Path:
        """Persist original registry entries to ``reg_backup_<timestamp>.json`` (<100 KB)."""
        now = datetime.now(UTC)
        stamp = now.strftime("%Y%m%d_%H%M%S_%f")
        filename = f"reg_backup_{stamp}.json"
        dest = self.backups_dir / filename

        payload_dict = {
            "version": 1,
            "created_at": now.isoformat(),
            "preset_label": preset_label,
            "entries": [asdict(entry) for entry in entries],
        }
        serialized = json.dumps(payload_dict, indent=2)
        encoded = serialized.encode("utf-8")
        if len(encoded) >= MAX_BACKUP_BYTES:
            raise BackupError(
                f"Registry backup payload ({len(encoded)} bytes) exceeds {MAX_BACKUP_BYTES} bytes."
            )

        self.backups_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = self.backups_dir / f".{filename}.{uuid.uuid4().hex[:8]}.tmp"
        try:
            tmp_path.write_bytes(encoded)
            os.replace(tmp_path, dest)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            raise BackupError(f"Failed to save registry backup {dest}: {exc}") from exc

        return dest

    def load_backup(self, backup_path: Path | str) -> list[RegistryBackupEntry]:
        """Load and validate a saved registry backup JSON file."""
        path = Path(backup_path).resolve()
        if not path.is_file():
            raise BackupError(f"Backup file does not exist: {path}")

        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BackupError(f"Unable to read registry backup {path.name}: {exc}") from exc

        if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
            raise BackupError(f"Invalid registry backup structure in {path.name}")

        parsed: list[RegistryBackupEntry] = []
        for item in raw["entries"]:
            if not isinstance(item, dict):
                raise BackupError(f"Malformed backup entry in {path.name}")
            try:
                parsed.append(
                    RegistryBackupEntry(
                        hive=str(item["hive"]),
                        path=str(item["path"]),
                        name=str(item["name"]),
                        type=str(item["type"]),
                        value=item.get("value"),
                        existed=bool(item["existed"]),
                        tweak_id=str(item.get("tweak_id", "")),
                        revert_value=item.get("revert_value"),
                    )
                )
            except (KeyError, TypeError) as exc:
                raise BackupError(f"Incomplete backup entry in {path.name}: {exc}") from exc

        return parsed

    def list_backups(self) -> list[RegistryBackupInfo]:
        """Return available ``reg_backup_*.json`` snapshots sorted newest-first."""
        if not self.backups_dir.is_dir():
            return []

        summaries: list[RegistryBackupInfo] = []
        for candidate in sorted(self.backups_dir.glob("reg_backup_*.json"), reverse=True):
            if not candidate.is_file():
                continue
            try:
                size_bytes = candidate.stat().st_size
                raw = json.loads(candidate.read_text(encoding="utf-8"))
                entries = raw.get("entries", [])
                if not isinstance(raw, dict) or not isinstance(entries, list):
                    continue
                summaries.append(
                    RegistryBackupInfo(
                        backup_path=candidate.resolve(),
                        filename=candidate.name,
                        created_at=str(raw.get("created_at", "")),
                        entry_count=len(entries),
                        size_bytes=size_bytes,
                        preset_label=str(raw.get("preset_label", "")),
                    )
                )
            except (OSError, json.JSONDecodeError):
                continue

        return summaries
