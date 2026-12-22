"""Unit tests for BackgroundTaskRunner, CleanupManager, memory optimizer, and StartupManager."""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import psutil
import pytest

from pywinguard.core.task_runner import (
    BackgroundTaskRunner,
    TaskCompletedEvent,
    TaskFailedEvent,
    TaskProgressEvent,
)
from pywinguard.optimizer.cleaner import CleanupManager
from pywinguard.optimizer.memory import (
    PROTECTED_PROCESS_NAMES,
    ProtectedProcessError,
    get_system_snapshot,
    terminate_process,
    trim_working_sets,
)
from pywinguard.optimizer.startup import StartupManager
from pywinguard.scanner.local_scanner import ScanProgress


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
    REG_BINARY = 3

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
            raise PermissionError("HKLM write denied")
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
            raise PermissionError("HKLM write denied")
        key = (root, self._norm(subkey))
        store = self.data.setdefault(key, {})
        return _FakeRegKey(store)

    def EnumValue(self, key: _FakeRegKey, index: int) -> tuple[str, Any, int]:
        items = list(key._store.items())
        if index >= len(items):
            raise OSError("No more data")
        name, (val, reg_type) = items[index]
        return name, val, reg_type

    def QueryValueEx(self, key: _FakeRegKey, name: str) -> tuple[Any, int]:
        if name not in key._store:
            raise FileNotFoundError(name)
        return key._store[name]

    def SetValueEx(self, key: _FakeRegKey, name: str, _res: int, reg_type: int, value: Any) -> None:
        key._store[name] = (value, reg_type)


def test_task_runner_progress_completion_cancel_and_error() -> None:
    """BackgroundTaskRunner emits progress, completion, cancellation, and failure events."""
    with BackgroundTaskRunner(max_workers=2) as runner:

        def _work(
            *,
            progress_callback: Any,
            cancel_event: threading.Event,
        ) -> dict[str, Any]:
            progress_callback(ScanProgress("phase1", "Working", 1, 2))
            if cancel_event.is_set():
                return {"cancelled": True}
            progress_callback("phase1", "Done", 2, 2)
            return {"ok": True}

        handle = runner.submit(_work, task_id="job-1")
        result = handle.future.result(timeout=5)
        assert result == {"ok": True}

        events = runner.poll_events()
        assert any(isinstance(e, TaskProgressEvent) and e.task_id == "job-1" for e in events)
        completed = [e for e in events if isinstance(e, TaskCompletedEvent)]
        assert len(completed) == 1
        assert completed[0].cancelled is False

        started = threading.Event()

        def _cancellable(*, cancel_event: threading.Event) -> SimpleNamespace:
            started.set()
            for _ in range(100):
                if cancel_event.is_set():
                    return SimpleNamespace(cancelled=True)
                time.sleep(0.01)
            return SimpleNamespace(cancelled=False)

        c_handle = runner.submit(_cancellable, task_id="job-cancel")
        assert started.wait(timeout=2)
        c_handle.cancel()
        c_res = c_handle.future.result(timeout=5)
        assert c_res.cancelled is True

        c_events = runner.poll_events()
        assert any(
            isinstance(e, TaskCompletedEvent) and e.task_id == "job-cancel" and e.cancelled
            for e in c_events
        )

        def _boom() -> None:
            raise ValueError("simulated error")

        f_handle = runner.submit(_boom, task_id="job-fail")
        with pytest.raises(ValueError, match="simulated error"):
            f_handle.future.result(timeout=5)

        f_events = runner.poll_events()
        assert any(
            isinstance(e, TaskFailedEvent)
            and e.task_id == "job-fail"
            and isinstance(e.error, ValueError)
            for e in f_events
        )


def test_cleanup_manager_preview_direct_delete_and_locked_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CleanupManager previews accurately, deletes directly, and skips locked files."""
    temp_dir = tmp_path / "temp"
    nested = temp_dir / "sub"
    nested.mkdir(parents=True)
    f1 = temp_dir / "cache1.tmp"
    f2 = nested / "locked.tmp"
    f1.write_bytes(b"a" * 128)
    f2.write_bytes(b"b" * 256)

    npm_dir = tmp_path / "npm-cache"
    npm_dir.mkdir()
    f3 = npm_dir / "pkg.tgz"
    f3.write_bytes(b"c" * 64)

    cleaner = CleanupManager(
        target_paths_override={
            "windows_temp": [temp_dir],
            "npm_cache": [npm_dir],
        },
        temp_min_age_seconds=0,
    )

    preview = cleaner.preview_cleanup(["windows_temp", "npm_cache"])
    assert preview.total_files == 3
    assert preview.total_bytes == 128 + 256 + 64
    assert f1.exists() and f2.exists() and f3.exists()

    original_unlink = Path.unlink

    def _mock_unlink(self: Path, missing_ok: bool = False) -> None:
        if self.name == "locked.tmp":
            raise PermissionError("Locked by another process")
        original_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", _mock_unlink)

    result = cleaner.run_cleanup(["windows_temp", "npm_cache"])
    assert result.deleted_files == 2
    assert result.skipped_locked == 1
    assert result.freed_bytes == 128 + 64
    assert not f1.exists()
    assert f2.exists()
    assert not f3.exists()
    # Top-level root directory must always remain intact.
    assert temp_dir.is_dir()
    assert npm_dir.is_dir()


def test_memory_snapshot_and_protected_process_denylist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_system_snapshot sorts top processes and terminate_process blocks critical PIDs."""
    fake_procs = [
        SimpleNamespace(
            info={
                "pid": 100,
                "name": "svchost.exe",
                "memory_info": SimpleNamespace(rss=500 * 1024 * 1024),
                "cpu_percent": 1.2,
            }
        ),
        SimpleNamespace(
            info={
                "pid": 200,
                "name": "chrome.exe",
                "memory_info": SimpleNamespace(rss=1200 * 1024 * 1024),
                "cpu_percent": 8.5,
            }
        ),
        SimpleNamespace(
            info={
                "pid": 300,
                "name": "python.exe",
                "memory_info": SimpleNamespace(rss=150 * 1024 * 1024),
                "cpu_percent": 0.4,
            }
        ),
    ]
    monkeypatch.setattr("pywinguard.optimizer.memory.read_process_table", lambda: None)
    monkeypatch.setattr(psutil, "cpu_percent", lambda interval=None: 23.4)
    monkeypatch.setattr(
        psutil,
        "virtual_memory",
        lambda: SimpleNamespace(
            used=8 * (1024**3),
            total=16 * (1024**3),
            percent=50.0,
        ),
    )
    monkeypatch.setattr(psutil, "process_iter", lambda *_a, **_k: fake_procs)

    snap = get_system_snapshot(top_n=2)
    assert snap.cpu_percent == 23.4
    assert snap.ram_used_gb == 8.0
    assert snap.ram_total_gb == 16.0
    assert snap.ram_free_gb == 8.0
    assert snap.disk_free_gb >= 0.0
    assert snap.ram_percent == 50.0
    assert {"memcompression", "msmpeng.exe"}.issubset(PROTECTED_PROCESS_NAMES)
    assert [p.name for p in snap.top_processes] == ["chrome.exe", "svchost.exe"]
    assert snap.top_processes[0].protected is False
    assert snap.top_processes[1].protected is True

    # Self PID and System PID 4 must always be blocked.
    with pytest.raises(ProtectedProcessError):
        terminate_process(os.getpid())
    with pytest.raises(ProtectedProcessError):
        terminate_process(4)

    class _FakeProcess:
        def __init__(self, proc_name: str) -> None:
            self._name = proc_name
            self.terminated = False

        def name(self) -> str:
            return self._name

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: float = 3.0) -> int:
            return 0

    # Every protected Windows process name must be refused without calling terminate().
    for protected_name in sorted(PROTECTED_PROCESS_NAMES):
        fake_proc = _FakeProcess(protected_name)
        monkeypatch.setattr(psutil, "Process", lambda _pid, p=fake_proc: p)
        with pytest.raises(ProtectedProcessError):
            terminate_process(9999)
        assert fake_proc.terminated is False

    # Non-critical process terminates cleanly.
    user_proc = _FakeProcess("notepad.exe")
    monkeypatch.setattr(psutil, "Process", lambda _pid: user_proc)
    term_res = terminate_process(5555)
    assert term_res.success is True
    assert user_proc.terminated is True


def test_trim_working_sets_with_mocked_ctypes(monkeypatch: pytest.MonkeyPatch) -> None:
    """trim_working_sets trims non-protected handles, closes handles, and reports reclaimed MB."""
    monkeypatch.setattr(
        psutil,
        "virtual_memory",
        lambda: SimpleNamespace(used=8 * (1024**3)),
    )

    class _FakeProc:
        def __init__(self, pid: int, name: str, rss_before: int, rss_after: int) -> None:
            self.info = {
                "pid": pid,
                "name": name,
                "memory_info": SimpleNamespace(rss=rss_before),
            }
            self._rss_after = rss_after

        def memory_info(self) -> SimpleNamespace:
            return SimpleNamespace(rss=self._rss_after)

    procs = [
        _FakeProc(4, "System", 50 * 1024 * 1024, 50 * 1024 * 1024),
        _FakeProc(1000, "svchost.exe", 80 * 1024 * 1024, 80 * 1024 * 1024),
        _FakeProc(2000, "code.exe", 200 * 1024 * 1024, 150 * 1024 * 1024),
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda *_a, **_k: procs)

    kernel32 = MagicMock()
    kernel32.OpenProcess.return_value = 777
    psapi = MagicMock()
    psapi.EmptyWorkingSet.return_value = 1
    fake_windll = SimpleNamespace(kernel32=kernel32, psapi=psapi)

    result = trim_working_sets(windll=fake_windll)
    assert result.supported is True
    assert result.trimmed_processes == 1
    assert result.skipped_processes == 2
    assert result.reclaimed_mb == 50.0
    kernel32.OpenProcess.assert_called_once()
    psapi.EmptyWorkingSet.assert_called_once_with(777)
    kernel32.CloseHandle.assert_called_once_with(777)

    monkeypatch.setattr(sys, "platform", "linux")
    non_win = trim_working_sets()
    assert non_win.supported is False


def test_startup_manager_lists_and_toggles_registry_and_folder(tmp_path: Path) -> None:
    """StartupManager lists HKCU/HKLM/folder items and handles HKLM permission errors."""
    fake_reg = _FakeWinreg(allow_hklm_write=False)
    fake_reg.data[("HKCU", r"software\microsoft\windows\currentversion\run")] = {
        "DevTool": (r"C:\Tools\dev.exe", _FakeWinreg.REG_SZ),
    }
    fake_reg.data[("HKLM", r"software\microsoft\windows\currentversion\run")] = {
        "SecurityAgent": (r"C:\Program Files\Sec\agent.exe", _FakeWinreg.REG_SZ),
    }

    appdata = tmp_path / "AppData"
    startup_dir = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    startup_dir.mkdir(parents=True)
    shortcut = startup_dir / "helper.lnk"
    shortcut.write_text("shortcut", encoding="utf-8")
    (startup_dir / "desktop.ini").write_text("ignore", encoding="utf-8")

    manager = StartupManager(winreg_module=fake_reg, env={"APPDATA": str(appdata)})
    entries = manager.list_entries()
    assert {e.name for e in entries} == {"DevTool", "SecurityAgent", "helper.lnk"}
    assert all(e.enabled for e in entries)

    hkcu_entry = next(e for e in entries if e.name == "DevTool")
    disable_res = manager.toggle_entry(hkcu_entry)
    assert disable_res.success is True
    assert disable_res.enabled is False

    entries_after = manager.list_entries()
    hkcu_after = next(e for e in entries_after if e.name == "DevTool")
    assert hkcu_after.enabled is False

    enable_res = manager.toggle_entry(hkcu_after)
    assert enable_res.success is True
    assert enable_res.enabled is True

    hklm_entry = next(e for e in entries if e.name == "SecurityAgent")
    hklm_res = manager.set_enabled(hklm_entry, False)
    assert hklm_res.success is False
    assert "Administrator" in hklm_res.message

    folder_entry = next(e for e in entries if e.name == "helper.lnk")
    folder_disable = manager.set_enabled(folder_entry, False)
    assert folder_disable.success is True
    # The file stays in place: Windows would try to open a renamed item at sign-in.
    assert shortcut.exists()

    folder_entry_disabled = next(e for e in manager.list_entries() if e.name == "helper.lnk")
    assert folder_entry_disabled.enabled is False
    folder_enable = manager.set_enabled(folder_entry_disabled, True)
    assert folder_enable.success is True
    assert next(e for e in manager.list_entries() if e.name == "helper.lnk").enabled is True

    # Items renamed by older versions are recognised and can be re-enabled.
    shortcut.rename(startup_dir / "helper.lnk.disabled")
    legacy = next(e for e in manager.list_entries() if e.name == "helper.lnk")
    assert legacy.enabled is False
    assert manager.set_enabled(legacy, True).success is True
    assert shortcut.exists()
