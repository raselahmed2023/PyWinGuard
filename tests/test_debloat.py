"""Unit tests for backup, TelemetryManager, and BloatwareManager."""

from __future__ import annotations

import ctypes
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pywinguard.core.backup import (
    BackupError,
    RegistryBackupEntry,
    RegistryBackupManager,
    create_restore_point,
    is_admin,
)
from pywinguard.debloat.apps import (
    PROTECTED_CORE_APPS,
    BloatwareManager,
    is_protected_app,
    validate_package_name,
)
from pywinguard.debloat.telemetry import TelemetryManager


class _FakeRegKey:
    def __init__(self, store: dict[str, tuple[Any, int]]) -> None:
        self._store = store

    def __enter__(self) -> _FakeRegKey:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


class _FakeWinreg:
    HKEY_CURRENT_USER = "HKCU"
    HKEY_LOCAL_MACHINE = "HKLM"
    KEY_READ = 1
    KEY_SET_VALUE = 2
    REG_SZ = 1
    REG_EXPAND_SZ = 2
    REG_DWORD = 4
    REG_QWORD = 11

    def __init__(self, *, allow_hklm_write: bool = True) -> None:
        self.allow_hklm_write = allow_hklm_write
        self.data: dict[tuple[str, str], dict[str, tuple[Any, int]]] = {}

    def _norm(self, path: str) -> str:
        return path.lower()

    def OpenKey(self, root: str, subkey: str, _res: int = 0, access: int = 1) -> _FakeRegKey:
        if (
            root == self.HKEY_LOCAL_MACHINE
            and access == self.KEY_SET_VALUE
            and not self.allow_hklm_write
        ):
            raise PermissionError("HKLM access denied")
        key = (root, self._norm(subkey))
        if key not in self.data:
            raise FileNotFoundError(subkey)
        return _FakeRegKey(self.data[key])

    def CreateKeyEx(
        self,
        root: str,
        subkey: str,
        _res: int = 0,
        access: int = 2,
    ) -> _FakeRegKey:
        if (
            root == self.HKEY_LOCAL_MACHINE
            and access == self.KEY_SET_VALUE
            and not self.allow_hklm_write
        ):
            raise PermissionError("HKLM access denied")
        key = (root, self._norm(subkey))
        store = self.data.setdefault(key, {})
        return _FakeRegKey(store)

    def QueryValueEx(self, key: _FakeRegKey, name: str) -> tuple[Any, int]:
        if name not in key._store:
            raise FileNotFoundError(name)
        return key._store[name]

    def SetValueEx(self, key: _FakeRegKey, name: str, _res: int, reg_type: int, value: Any) -> None:
        key._store[name] = (value, reg_type)

    def DeleteValue(self, key: _FakeRegKey, name: str) -> None:
        if name not in key._store:
            raise FileNotFoundError(name)
        del key._store[name]


def test_backup_manager_save_list_load_and_size_limit(tmp_path: Path) -> None:
    """RegistryBackupManager creates <100KB JSON backups and lists them newest-first."""
    bm = RegistryBackupManager(tmp_path / "backups")
    assert bm.list_backups() == []

    entries = [
        RegistryBackupEntry(
            hive="HKCU",
            path=r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            name="Enabled",
            type="REG_DWORD",
            value=1,
            existed=True,
            tweak_id="disable-advertising-id",
            revert_value=1,
        )
    ]
    backup_path = bm.save_backup(entries, preset_label="minimal")
    assert backup_path.exists()
    assert backup_path.stat().st_size < 100 * 1024

    listed = bm.list_backups()
    assert len(listed) == 1
    assert listed[0].backup_path == backup_path.resolve()
    assert listed[0].entry_count == 1
    assert listed[0].preset_label == "minimal"

    loaded = bm.load_backup(backup_path)
    assert loaded == entries

    oversized = [
        RegistryBackupEntry(
            hive="HKCU",
            path=r"Software\Test",
            name=f"Val{i}",
            type="REG_SZ",
            value="x" * 1000,
            existed=True,
        )
        for i in range(120)
    ]
    with pytest.raises(BackupError, match="exceeds"):
        bm.save_backup(oversized)


def test_is_admin_and_create_restore_point_graceful_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """is_admin and create_restore_point handle non-admin, disabled protection, and non-Windows."""
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        ctypes,
        "windll",
        SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: 0)),
        raising=False,
    )
    assert is_admin() is False
    non_admin_res = create_restore_point()
    assert non_admin_res.created is False
    assert "Administrator" in non_admin_res.message

    monkeypatch.setattr(
        ctypes,
        "windll",
        SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: 1)),
        raising=False,
    )
    assert is_admin() is True

    calls: list[dict[str, Any]] = []

    def _fake_ps_fail(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append({"cmd": cmd, "kwargs": kwargs})
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="",
            stderr="System Restore is disabled on drive C:",
        )

    monkeypatch.setattr(subprocess, "run", _fake_ps_fail)
    disabled_res = create_restore_point("Pre Debloat; rm -rf")
    assert disabled_res.created is False
    assert "disabled" in disabled_res.message
    assert calls[0]["kwargs"].get("shell") is False

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kwargs: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )
    ok_res = create_restore_point("Before Standard Preset")
    assert ok_res.created is True

    monkeypatch.setattr(sys, "platform", "linux")
    linux_res = create_restore_point()
    assert linux_res.created is False


def test_telemetry_apply_backup_and_revert_roundtrip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TelemetryManager saves JSON backup, applies tweaks, and reverts from backup cleanly."""
    fake_reg = _FakeWinreg(allow_hklm_write=False)
    # Pre-populate one existing HKCU key; other HKCU keys do not exist yet.
    fake_reg.data[("HKCU", r"software\microsoft\windows\currentversion\advertisinginfo")] = {
        "Enabled": (1, _FakeWinreg.REG_DWORD),
    }

    rp_calls: list[str] = []
    monkeypatch.setattr(
        "pywinguard.debloat.telemetry.create_restore_point",
        lambda desc: rp_calls.append(desc) or SimpleNamespace(created=True, message="ok"),
    )

    bm = RegistryBackupManager(tmp_path / "backups")
    tm = TelemetryManager(backup_manager=bm, winreg_module=fake_reg)

    minimal_tweaks = tm.filter_tweaks(preset="minimal")
    standard_tweaks = tm.filter_tweaks(preset="standard")
    assert len(minimal_tweaks) < len(standard_tweaks)
    assert all(t.preset == "minimal" for t in minimal_tweaks)

    # Apply standard preset without Restore Point; HKCU succeeds, HKLM reports permission error.
    apply_res = tm.apply_tweaks(
        standard_tweaks,
        create_restore_point_flag=False,
        preset_label="standard",
    )
    assert rp_calls == []
    assert apply_res.restore_point is None
    assert apply_res.backup_path is not None and apply_res.backup_path.exists()
    assert "disable-advertising-id" in apply_res.applied_ids
    assert "limit-diagnostic-telemetry" in apply_res.failed

    ad_tweak = next(t for t in minimal_tweaks if t.id == "disable-advertising-id")
    tailored_tweak = next(t for t in minimal_tweaks if t.id == "disable-tailored-experiences")
    assert tm.get_tweak_status(ad_tweak) is True
    assert tm.get_tweak_status(tailored_tweak) is True

    # Revert using JSON backup: existing value returns to 1, non-existing value is deleted.
    revert_res = tm.revert_from_backup(apply_res.backup_path)
    assert "disable-advertising-id" in revert_res.reverted_ids
    assert "disable-tailored-experiences" in revert_res.reverted_ids
    assert tm.get_tweak_status(ad_tweak) is False
    assert (
        fake_reg.data[("HKCU", r"software\microsoft\windows\currentversion\advertisinginfo")][
            "Enabled"
        ][0]
        == 1
    )
    assert (
        "TailoredExperiencesWithDiagnosticDataEnabled"
        not in fake_reg.data[("HKCU", r"software\microsoft\windows\currentversion\privacy")]
    )

    # Opt-in Restore Point flag triggers restore point creation.
    optin_res = tm.apply_tweaks(minimal_tweaks, create_restore_point_flag=True)
    assert len(rp_calls) == 1
    assert optin_res.restore_point is not None


def test_bloatware_manager_safety_blocklist_and_removal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BloatwareManager validates package names, blocks core apps, and uses shell=False."""
    bm = BloatwareManager()
    assert bm.filter_apps(preset="minimal") == []

    standard_apps = bm.filter_apps(preset="standard")
    assert standard_apps
    assert all(app.preset == "standard" and app.risk == "low" for app in standard_apps)

    for protected in PROTECTED_CORE_APPS:
        assert is_protected_app(protected)
    assert is_protected_app("Microsoft.WindowsStore")

    with pytest.raises(ValueError):
        validate_package_name("Microsoft.BingNews; Remove-Item C:\\*")

    monkeypatch.setattr(sys, "platform", "win32")
    ps_calls: list[dict[str, Any]] = []

    def _fake_subprocess(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        ps_calls.append({"cmd": cmd, "kwargs": kwargs})
        script = cmd[-1]
        if "Select-Object -ExpandProperty Name" in script:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Microsoft.BingNews\nMicrosoft.WindowsStore\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_subprocess)

    detected = bm.detect_installed_apps(standard_apps)
    bing_news = next(app for app in detected if app.package_name == "Microsoft.BingNews")
    bing_weather = next(app for app in detected if app.package_name == "Microsoft.BingWeather")
    assert bing_news.installed is True
    assert bing_weather.installed is False

    ps_calls.clear()
    removal_res = bm.remove_apps(
        [
            bing_news,
            "Microsoft.WindowsStore",
            "Microsoft.WindowsTerminal",
            "Microsoft.BingNews; calc.exe",
        ]
    )
    assert removal_res.removed_ids == ["bing-news"]
    assert set(removal_res.skipped_protected) == {
        "Microsoft.WindowsStore",
        "Microsoft.WindowsTerminal",
    }
    assert "Microsoft.BingNews; calc.exe" in removal_res.failed
    # Only the validated safe package triggered PowerShell (remove + deprovision).
    assert len(ps_calls) == 2
    assert all(call["kwargs"].get("shell") is False for call in ps_calls)
    assert all("WindowsStore" not in call["cmd"][-1] for call in ps_calls)
    assert all("calc.exe" not in call["cmd"][-1] for call in ps_calls)
