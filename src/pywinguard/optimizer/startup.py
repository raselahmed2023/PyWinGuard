"""Windows Startup manager for Run registry keys and Startup folders."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_STARTUP_APPROVED_ENABLED = b"\x02" + b"\x00" * 11
_STARTUP_APPROVED_DISABLED = b"\x03" + b"\x00" * 11
_DISABLED_SUFFIX = ".disabled"

_REGISTRY_LOCATIONS: tuple[tuple[str, str, str, bool], ...] = (
    (
        "HKCU",
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        False,
    ),
    (
        "HKLM",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        True,
    ),
    (
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        True,
    ),
)


@dataclass(frozen=True, slots=True)
class StartupEntry:
    """Represents a single Windows Startup application entry."""

    entry_id: str
    name: str
    command: str
    source: str
    location: str
    enabled: bool
    requires_admin: bool
    hive: str | None = None
    registry_path: str | None = None
    approved_path: str | None = None
    file_path: Path | None = None


@dataclass(frozen=True, slots=True)
class StartupToggleResult:
    """Outcome of enabling or disabling a Windows Startup entry."""

    success: bool
    entry_id: str
    enabled: bool
    message: str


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


def _is_approved_enabled(winreg: Any, root_handle: Any, approved_path: str, name: str) -> bool:
    try:
        with winreg.OpenKey(root_handle, approved_path, 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, name)
    except OSError:
        return True

    if isinstance(value, (bytes, bytearray)) and len(value) >= 1:
        return (value[0] % 2) == 0
    return True


class StartupManager:
    """Lists and toggles Windows Startup entries safely and reversibly."""

    def __init__(
        self,
        *,
        winreg_module: Any | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._winreg = _resolve_winreg(winreg_module)
        self._env = dict(os.environ if env is None else env)

    def _hive_handles(self) -> dict[str, Any]:
        if self._winreg is None:
            return {}
        return {
            "HKCU": self._winreg.HKEY_CURRENT_USER,
            "HKLM": self._winreg.HKEY_LOCAL_MACHINE,
        }

    def list_entries(self) -> list[StartupEntry]:
        """List all discovered Windows Startup entries from Registry and Startup folders."""
        entries: list[StartupEntry] = []
        entries.extend(self._list_registry_entries())
        entries.extend(self._list_startup_folder_entries())
        return entries

    def _list_registry_entries(self) -> list[StartupEntry]:
        if self._winreg is None:
            return []

        hives = self._hive_handles()
        results: list[StartupEntry] = []

        for hive_name, run_path, approved_path, requires_admin in _REGISTRY_LOCATIONS:
            root_handle = hives[hive_name]
            try:
                with self._winreg.OpenKey(root_handle, run_path, 0, self._winreg.KEY_READ) as key:
                    index = 0
                    while True:
                        try:
                            val_name, val_data, _ = self._winreg.EnumValue(key, index)
                        except OSError:
                            break
                        index += 1
                        enabled = _is_approved_enabled(
                            self._winreg, root_handle, approved_path, val_name
                        )
                        results.append(
                            StartupEntry(
                                entry_id=f"reg:{hive_name}:{run_path}:{val_name}",
                                name=str(val_name),
                                command=str(val_data),
                                source="registry",
                                location=f"{hive_name}\\{run_path}",
                                enabled=enabled,
                                requires_admin=requires_admin,
                                hive=hive_name,
                                registry_path=run_path,
                                approved_path=approved_path,
                            )
                        )
            except OSError:
                continue

        return results

    def _startup_folders(self) -> list[tuple[str, Path, bool]]:
        folders: list[tuple[str, Path, bool]] = []
        appdata = self._env.get("APPDATA", "").strip()
        programdata = self._env.get("PROGRAMDATA", "").strip()
        if appdata:
            folders.append(
                (
                    "user",
                    Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
                    False,
                )
            )
        if programdata:
            folders.append(
                (
                    "common",
                    Path(programdata)
                    / "Microsoft"
                    / "Windows"
                    / "Start Menu"
                    / "Programs"
                    / "Startup",
                    True,
                )
            )
        return folders

    def _list_startup_folder_entries(self) -> list[StartupEntry]:
        results: list[StartupEntry] = []
        for scope, folder, requires_admin in self._startup_folders():
            if not folder.is_dir():
                continue
            try:
                children = sorted(folder.iterdir())
            except OSError:
                continue

            for item in children:
                if not item.is_file() or item.name.lower() == "desktop.ini":
                    continue
                is_disabled = item.name.endswith(_DISABLED_SUFFIX)
                display_name = item.name[: -len(_DISABLED_SUFFIX)] if is_disabled else item.name
                results.append(
                    StartupEntry(
                        entry_id=f"folder:{scope}:{display_name}",
                        name=display_name,
                        command=str(item),
                        source="startup_folder",
                        location=str(folder),
                        enabled=not is_disabled,
                        requires_admin=requires_admin,
                        file_path=item,
                    )
                )
        return results

    def set_enabled(self, entry: StartupEntry, enabled: bool) -> StartupToggleResult:
        """Enable or disable ``entry`` reversibly."""
        if entry.source == "registry":
            return self._set_registry_enabled(entry, enabled)
        if entry.source == "startup_folder":
            return self._set_folder_enabled(entry, enabled)
        return StartupToggleResult(
            success=False,
            entry_id=entry.entry_id,
            enabled=entry.enabled,
            message=f"Unsupported startup entry source: {entry.source!r}",
        )

    def toggle_entry(self, entry: StartupEntry) -> StartupToggleResult:
        """Invert the enabled state of ``entry``."""
        return self.set_enabled(entry, not entry.enabled)

    def _set_registry_enabled(self, entry: StartupEntry, enabled: bool) -> StartupToggleResult:
        if self._winreg is None or not entry.hive or not entry.approved_path:
            return StartupToggleResult(
                success=False,
                entry_id=entry.entry_id,
                enabled=entry.enabled,
                message="Windows Registry API is unavailable on this platform.",
            )

        hives = self._hive_handles()
        root_handle = hives.get(entry.hive)
        if root_handle is None:
            return StartupToggleResult(
                success=False,
                entry_id=entry.entry_id,
                enabled=entry.enabled,
                message=f"Unknown registry hive: {entry.hive}",
            )

        binary_value = _STARTUP_APPROVED_ENABLED if enabled else _STARTUP_APPROVED_DISABLED
        try:
            with self._winreg.CreateKeyEx(
                root_handle, entry.approved_path, 0, self._winreg.KEY_SET_VALUE
            ) as key:
                self._winreg.SetValueEx(key, entry.name, 0, self._winreg.REG_BINARY, binary_value)
        except PermissionError:
            return StartupToggleResult(
                success=False,
                entry_id=entry.entry_id,
                enabled=entry.enabled,
                message=(
                    f"Permission denied modifying {entry.hive} startup entry '{entry.name}'. "
                    "Administrator elevation is required for system-wide (HKLM) entries."
                ),
            )
        except OSError as exc:
            return StartupToggleResult(
                success=False,
                entry_id=entry.entry_id,
                enabled=entry.enabled,
                message=f"Failed to update startup entry '{entry.name}': {exc}",
            )

        state_word = "Enabled" if enabled else "Disabled"
        return StartupToggleResult(
            success=True,
            entry_id=entry.entry_id,
            enabled=enabled,
            message=f"{state_word} startup entry '{entry.name}'.",
        )

    def _set_folder_enabled(self, entry: StartupEntry, enabled: bool) -> StartupToggleResult:
        if entry.file_path is None:
            return StartupToggleResult(
                success=False,
                entry_id=entry.entry_id,
                enabled=entry.enabled,
                message="Startup folder entry has no associated file path.",
            )

        current = entry.file_path
        folder = current.parent
        active_path = folder / entry.name
        disabled_path = folder / f"{entry.name}{_DISABLED_SUFFIX}"
        target_path = active_path if enabled else disabled_path

        if current == target_path and current.exists():
            return StartupToggleResult(
                success=True,
                entry_id=entry.entry_id,
                enabled=enabled,
                message=f"Startup item '{entry.name}' is already in the requested state.",
            )

        source_path = disabled_path if enabled and disabled_path.exists() else current
        if not source_path.exists():
            return StartupToggleResult(
                success=False,
                entry_id=entry.entry_id,
                enabled=entry.enabled,
                message=f"Startup file not found: {source_path}",
            )

        try:
            source_path.rename(target_path)
        except PermissionError:
            return StartupToggleResult(
                success=False,
                entry_id=entry.entry_id,
                enabled=entry.enabled,
                message=(
                    f"Permission denied modifying startup item '{entry.name}'. "
                    "Administrator elevation may be required for common Startup folder items."
                ),
            )
        except OSError as exc:
            return StartupToggleResult(
                success=False,
                entry_id=entry.entry_id,
                enabled=entry.enabled,
                message=f"Unable to update startup item '{entry.name}': {exc}",
            )

        state_word = "Enabled" if enabled else "Disabled"
        return StartupToggleResult(
            success=True,
            entry_id=entry.entry_id,
            enabled=enabled,
            message=f"{state_word} startup item '{entry.name}'.",
        )
