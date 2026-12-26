"""Reversible Windows telemetry registry tweak loader, applier, and reverter."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pywinguard.core.backup import (
    RegistryBackupEntry,
    RegistryBackupManager,
    RestorePointResult,
    create_restore_point,
)
from pywinguard.core.config import get_app_paths


class TelemetryLoadError(Exception):
    """Raised when presets/telemetry.json cannot be parsed or loaded."""


@dataclass(frozen=True, slots=True)
class TelemetryTweak:
    """Single reversible Windows Registry telemetry/ad tweak from telemetry.json."""

    id: str
    name: str
    preset: str
    risk: str
    description: str
    requires_admin: bool
    hive: str
    path: str
    value_name: str
    value_type: str
    apply_value: int | str
    revert_value: int | str | None


@dataclass(slots=True)
class DebloatApplyResult:
    """Outcome summary after applying telemetry tweaks."""

    applied_ids: list[str] = field(default_factory=list)
    already_applied_ids: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)
    backup_path: Path | None = None
    restore_point: RestorePointResult | None = None


@dataclass(slots=True)
class DebloatRevertResult:
    """Outcome summary after reverting registry tweaks from backup or defaults."""

    reverted_ids: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)


def _resolve_winreg(winreg_module: Any | None) -> Any | None:
    if winreg_module is not None:
        return winreg_module
    if sys.platform != "win32":
        return None
    try:
        import winreg

        return winreg
    except ImportError:
        return None


def _winreg_type_code(winreg: Any, type_name: str) -> int:
    mapping = {
        "REG_DWORD": winreg.REG_DWORD,
        "REG_QWORD": getattr(winreg, "REG_QWORD", 11),
        "REG_SZ": winreg.REG_SZ,
        "REG_EXPAND_SZ": winreg.REG_EXPAND_SZ,
    }
    if type_name not in mapping:
        raise ValueError(f"Unsupported registry value type: {type_name!r}")
    return int(mapping[type_name])


def _winreg_type_name(winreg: Any, code: int) -> str:
    reverse = {
        winreg.REG_DWORD: "REG_DWORD",
        getattr(winreg, "REG_QWORD", 11): "REG_QWORD",
        winreg.REG_SZ: "REG_SZ",
        winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
    }
    if code not in reverse:
        raise ValueError(f"Unsupported existing registry value type: {code}")
    return reverse[code]


def _permission_message(action: str, hive: str, path: str) -> str:
    """Explain a denied registry write, naming elevation only when it would help."""
    if hive == "HKLM" or "\\policies\\" in f"\\{path.lower()}\\":
        hint = "Administrator elevation is required for HKLM and policy tweaks."
    else:
        hint = "Windows protects this value from being changed by apps."
    return f"Permission denied {action} {hive}\\{path}. {hint}"


class TelemetryManager:
    """Applies and reverts data-driven registry tweaks with automatic JSON backups."""

    def __init__(
        self,
        *,
        presets_dir: Path | str | None = None,
        backup_manager: RegistryBackupManager | None = None,
        winreg_module: Any | None = None,
    ) -> None:
        paths = get_app_paths()
        self.presets_dir = (
            Path(presets_dir).resolve() if presets_dir is not None else paths.presets_dir
        )
        self.backup_manager = (
            backup_manager if backup_manager is not None else RegistryBackupManager()
        )
        self._winreg = _resolve_winreg(winreg_module)

    def _hive_handle(self, hive: str) -> Any:
        if self._winreg is None:
            raise OSError("Windows Registry API is unavailable on this platform.")
        handles = {
            "HKCU": self._winreg.HKEY_CURRENT_USER,
            "HKLM": self._winreg.HKEY_LOCAL_MACHINE,
        }
        if hive not in handles:
            raise ValueError(f"Unsupported registry hive: {hive!r}")
        return handles[hive]

    def load_tweaks(self) -> list[TelemetryTweak]:
        """Load all telemetry tweak definitions from ``presets/telemetry.json``."""
        preset_file = self.presets_dir / "telemetry.json"
        if not preset_file.is_file():
            raise TelemetryLoadError(f"Telemetry preset file not found: {preset_file}")

        try:
            raw = json.loads(preset_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise TelemetryLoadError(f"Failed to parse {preset_file.name}: {exc}") from exc

        tweaks: list[TelemetryTweak] = []
        for item in raw.get("items", ()):
            reg = item["registry"]
            hive = str(reg["hive"])
            tweaks.append(
                TelemetryTweak(
                    id=str(item["id"]),
                    name=str(item["name"]),
                    preset=str(item["preset"]),
                    risk=str(item["risk"]),
                    description=str(item.get("description", "")),
                    requires_admin=bool(item.get("requires_admin", hive == "HKLM")),
                    hive=hive,
                    path=str(reg["path"]),
                    value_name=str(reg["name"]),
                    value_type=str(reg["type"]),
                    apply_value=reg["apply_value"],
                    revert_value=reg["revert_value"],
                )
            )
        return tweaks

    def filter_tweaks(
        self,
        *,
        preset: str | None = None,
        tweak_ids: Sequence[str] | None = None,
    ) -> list[TelemetryTweak]:
        """Filter loaded tweaks by preset tier (``minimal``/``standard``) or explicit IDs."""
        all_tweaks = self.load_tweaks()
        if tweak_ids is not None:
            wanted = set(tweak_ids)
            return [tweak for tweak in all_tweaks if tweak.id in wanted]

        if preset is None or preset == "all":
            return all_tweaks
        if preset == "minimal":
            return [tweak for tweak in all_tweaks if tweak.preset == "minimal"]
        if preset == "standard":
            return [tweak for tweak in all_tweaks if tweak.preset in {"minimal", "standard"}]
        if preset == "custom":
            return all_tweaks

        raise ValueError(f"Unknown telemetry preset tier: {preset!r}")

    def _read_registry_entry(self, tweak: TelemetryTweak) -> RegistryBackupEntry:
        """Capture the current value of ``tweak``.

        Raises ``OSError`` or ``ValueError`` when the value exists but cannot be captured
        faithfully. Treating that as "absent" would make a later revert delete user data.
        """
        value: int | str | None = None
        type_name = tweak.value_type
        existed = False
        root_handle = self._hive_handle(tweak.hive)
        try:
            with self._winreg.OpenKey(root_handle, tweak.path, 0, self._winreg.KEY_READ) as key:
                value, reg_code = self._winreg.QueryValueEx(key, tweak.value_name)
            type_name = _winreg_type_name(self._winreg, reg_code)
            existed = True
        except FileNotFoundError:
            pass
        return RegistryBackupEntry(
            hive=tweak.hive,
            path=tweak.path,
            name=tweak.value_name,
            type=type_name,
            value=value,
            existed=existed,
            tweak_id=tweak.id,
            revert_value=tweak.revert_value,
        )

    def _already_matches_backup(self, entry: RegistryBackupEntry) -> bool:
        """Return True if the registry already holds the backed-up state."""
        root_handle = self._hive_handle(entry.hive)
        try:
            with self._winreg.OpenKey(root_handle, entry.path, 0, self._winreg.KEY_READ) as key:
                value, reg_code = self._winreg.QueryValueEx(key, entry.name)
        except FileNotFoundError:
            return not entry.existed
        except OSError:
            return False
        return (
            entry.existed
            and value == entry.value
            and reg_code == _winreg_type_code(self._winreg, entry.type)
        )

    def get_tweak_status(self, tweak: TelemetryTweak) -> bool | None:
        """Return True if ``apply_value`` is set, False if not, or None if unreadable."""
        if self._winreg is None:
            return None
        root_handle = self._hive_handle(tweak.hive)
        try:
            with self._winreg.OpenKey(root_handle, tweak.path, 0, self._winreg.KEY_READ) as key:
                value, _ = self._winreg.QueryValueEx(key, tweak.value_name)
                return value == tweak.apply_value
        except FileNotFoundError:
            return False
        except OSError:
            return None

    def apply_tweaks(
        self,
        tweaks: Sequence[TelemetryTweak],
        *,
        create_restore_point_flag: bool = False,
        restore_point_description: str = "PyWinGuard Pre-Debloat Restore Point",
        preset_label: str = "custom",
    ) -> DebloatApplyResult:
        """Back up current values to JSON, optionally create a Restore Point, and apply tweaks."""
        result = DebloatApplyResult()
        if not tweaks:
            return result

        if self._winreg is None:
            for tweak in tweaks:
                result.failed[tweak.id] = "Windows Registry API is unavailable on this platform."
            return result

        pending: list[TelemetryTweak] = []
        backup_entries: list[RegistryBackupEntry] = []
        for tweak in tweaks:
            # Backing up an already applied value would make the newest backup a no-op undo.
            if self.get_tweak_status(tweak) is True:
                result.already_applied_ids.append(tweak.id)
                continue
            try:
                backup_entries.append(self._read_registry_entry(tweak))
            except (OSError, ValueError) as exc:
                result.failed[tweak.id] = f"Skipped: the current value cannot be backed up ({exc})."
                continue
            pending.append(tweak)

        if not pending:
            return result

        result.backup_path = self.backup_manager.save_backup(
            backup_entries,
            preset_label=preset_label,
        )

        if create_restore_point_flag:
            result.restore_point = create_restore_point(restore_point_description)

        for tweak in pending:
            try:
                root_handle = self._hive_handle(tweak.hive)
                reg_type = _winreg_type_code(self._winreg, tweak.value_type)
                with self._winreg.CreateKeyEx(
                    root_handle, tweak.path, 0, self._winreg.KEY_SET_VALUE
                ) as key:
                    self._winreg.SetValueEx(key, tweak.value_name, 0, reg_type, tweak.apply_value)
                result.applied_ids.append(tweak.id)
            except PermissionError:
                result.failed[tweak.id] = _permission_message("writing", tweak.hive, tweak.path)
            except (OSError, ValueError, TypeError, OverflowError) as exc:
                result.failed[tweak.id] = str(exc)

        return result

    def revert_from_backup(self, backup_path: Path | str) -> DebloatRevertResult:
        """Restore original registry values (or delete newly added keys) from a JSON backup.

        Backups live in a folder any program can write to, while a revert may run with
        Administrator rights, so only values belonging to a known tweak are ever written.
        """
        entries = self.backup_manager.load_backup(backup_path)
        known_values = {
            (tweak.hive, tweak.path.lower(), tweak.value_name.lower())
            for tweak in self.load_tweaks()
        }
        result = DebloatRevertResult()

        if self._winreg is None:
            for entry in entries:
                key_id = entry.tweak_id or f"{entry.hive}\\{entry.path}\\{entry.name}"
                result.failed[key_id] = "Windows Registry API is unavailable on this platform."
            return result

        for entry in entries:
            key_id = entry.tweak_id or f"{entry.hive}\\{entry.path}\\{entry.name}"
            if (entry.hive, entry.path.lower(), entry.name.lower()) not in known_values:
                result.failed[key_id] = "Skipped: this value does not belong to a PyWinGuard tweak."
                continue
            try:
                if self._already_matches_backup(entry):
                    result.reverted_ids.append(key_id)
                    continue
                root_handle = self._hive_handle(entry.hive)
                if entry.existed and entry.value is not None:
                    reg_type = _winreg_type_code(self._winreg, entry.type)
                    with self._winreg.CreateKeyEx(
                        root_handle, entry.path, 0, self._winreg.KEY_SET_VALUE
                    ) as key:
                        self._winreg.SetValueEx(key, entry.name, 0, reg_type, entry.value)
                else:
                    try:
                        with self._winreg.OpenKey(
                            root_handle, entry.path, 0, self._winreg.KEY_SET_VALUE
                        ) as key:
                            self._winreg.DeleteValue(key, entry.name)
                    except FileNotFoundError:
                        pass
                result.reverted_ids.append(key_id)
            except PermissionError:
                result.failed[key_id] = _permission_message("reverting", entry.hive, entry.path)
            except (OSError, ValueError, TypeError, OverflowError) as exc:
                result.failed[key_id] = str(exc)

        return result

    def revert_tweaks(self, tweaks: Sequence[TelemetryTweak]) -> DebloatRevertResult:
        """Revert ``tweaks`` using their preset ``revert_value`` defaults."""
        result = DebloatRevertResult()
        if self._winreg is None:
            for tweak in tweaks:
                result.failed[tweak.id] = "Windows Registry API is unavailable on this platform."
            return result

        for tweak in tweaks:
            try:
                root_handle = self._hive_handle(tweak.hive)
                if tweak.revert_value is None:
                    try:
                        with self._winreg.OpenKey(
                            root_handle, tweak.path, 0, self._winreg.KEY_SET_VALUE
                        ) as key:
                            self._winreg.DeleteValue(key, tweak.value_name)
                    except FileNotFoundError:
                        pass
                else:
                    reg_type = _winreg_type_code(self._winreg, tweak.value_type)
                    with self._winreg.CreateKeyEx(
                        root_handle, tweak.path, 0, self._winreg.KEY_SET_VALUE
                    ) as key:
                        self._winreg.SetValueEx(
                            key, tweak.value_name, 0, reg_type, tweak.revert_value
                        )
                result.reverted_ids.append(tweak.id)
            except PermissionError:
                result.failed[tweak.id] = _permission_message("reverting", tweak.hive, tweak.path)
            except (OSError, ValueError, TypeError, OverflowError) as exc:
                result.failed[tweak.id] = str(exc)

        return result
