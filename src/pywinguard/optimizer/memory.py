"""System CPU/RAM monitor, protected process killer, and RAM working-set trimmer."""

from __future__ import annotations

import ctypes
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any

import psutil

from pywinguard.optimizer.process_table import ProcessSample, read_process_table

PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "audiodg.exe",
        "conhost.exe",
        "csrss.exe",
        "dwm.exe",
        "explorer.exe",
        "fontdrvhost.exe",
        "idle",
        "lsaiso.exe",
        "lsass.exe",
        "memcompression",
        "mpdefendercoreservice.exe",
        "memory compression",
        "msmpeng.exe",
        "nissrv.exe",
        "registry",
        "secure system",
        "securityhealthservice.exe",
        "services.exe",
        "sihost.exe",
        "smss.exe",
        "svchost.exe",
        "system",
        "system idle process",
        "wininit.exe",
        "winlogon.exe",
    }
)

_PROCESS_SET_QUOTA = 0x0100
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_BYTES_PER_MB = 1024.0 * 1024.0
_BYTES_PER_GB = 1024.0 * 1024.0 * 1024.0


class ProtectedProcessError(PermissionError):
    """Raised when attempting to terminate a protected Windows or PyWinGuard process."""


@dataclass(frozen=True, slots=True)
class ProcessMemoryInfo:
    """Memory and CPU usage summary for a running process."""

    pid: int
    name: str
    memory_mb: float
    cpu_percent: float
    protected: bool


@dataclass(frozen=True, slots=True)
class SystemSnapshot:
    """Point-in-time CPU, RAM, disk, and top memory-consuming processes snapshot."""

    cpu_percent: float
    ram_used_gb: float
    ram_total_gb: float
    ram_percent: float
    top_processes: list[ProcessMemoryInfo]
    ram_free_gb: float = 0.0
    disk_free_gb: float = 0.0


@dataclass(frozen=True, slots=True)
class TerminateResult:
    """Outcome of a process termination request."""

    success: bool
    pid: int
    name: str
    message: str


@dataclass(slots=True)
class MemoryTrimResult:
    """Summary returned by :func:`trim_working_sets`."""

    trimmed_processes: int = 0
    skipped_processes: int = 0
    reclaimed_mb: float = 0.0
    before_used_gb: float = 0.0
    after_used_gb: float = 0.0
    supported: bool = True
    errors: list[str] = field(default_factory=list)


def is_protected_process(pid: int, name: str) -> bool:
    """Return True if ``pid`` or ``name`` belongs to a protected critical process."""
    if pid <= 4 or pid == os.getpid():
        return True
    normalized = name.strip().lower()
    if not normalized:
        return True
    return normalized in PROTECTED_PROCESS_NAMES or f"{normalized}.exe" in PROTECTED_PROCESS_NAMES


class _CpuUsageTracker:
    """Turns cumulative CPU times into usage percentages between two samples."""

    def __init__(self) -> None:
        self._taken_at = 0.0
        self._cpu_seconds: dict[tuple[int, int], float] = {}

    def update(self, samples: list[ProcessSample]) -> dict[int, float]:
        """Return CPU usage per PID since the previous call, as a share of all cores."""
        now = time.monotonic()
        capacity = (now - self._taken_at) * (psutil.cpu_count() or 1)
        current = {(item.pid, item.create_time): item.cpu_seconds for item in samples}
        usage = {
            key[0]: max(seconds - self._cpu_seconds[key], 0.0) / capacity * 100.0
            for key, seconds in current.items()
            if key in self._cpu_seconds and capacity > 0
        }
        self._taken_at, self._cpu_seconds = now, current
        return usage


_cpu_usage = _CpuUsageTracker()


def _process_info(pid: int, name: str, rss_bytes: int, cpu_percent: float) -> ProcessMemoryInfo:
    return ProcessMemoryInfo(
        pid=pid,
        name=name or f"pid-{pid}",
        memory_mb=round(rss_bytes / _BYTES_PER_MB, 2),
        cpu_percent=round(cpu_percent, 1),
        protected=is_protected_process(pid, name),
    )


def _list_processes() -> list[ProcessMemoryInfo]:
    samples = read_process_table()
    if samples is None:
        return _list_processes_with_psutil()
    usage = _cpu_usage.update(samples)
    return [
        _process_info(item.pid, item.name, item.working_set_bytes, usage.get(item.pid, 0.0))
        for item in samples
    ]


def _list_processes_with_psutil() -> list[ProcessMemoryInfo]:
    processes: list[ProcessMemoryInfo] = []
    cpu_count = psutil.cpu_count() or 1
    for proc in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent"]):
        try:
            info = proc.info
            mem_info = info.get("memory_info")
            processes.append(
                _process_info(
                    int(info["pid"]),
                    str(info.get("name") or ""),
                    int(mem_info.rss) if mem_info is not None else 0,
                    # psutil reports 100% per core; divide so values match Task Manager.
                    float(info.get("cpu_percent") or 0.0) / cpu_count,
                )
            )
        except (psutil.Error, TypeError, ValueError):
            continue
    return processes


def get_system_snapshot(top_n: int = 10) -> SystemSnapshot:
    """Return current CPU usage, RAM stats, and top ``top_n`` memory consumers."""
    cpu_percent = float(psutil.cpu_percent(interval=None))
    vm = psutil.virtual_memory()
    processes = _list_processes()
    processes.sort(key=lambda item: item.memory_mb, reverse=True)
    available_bytes = getattr(vm, "available", None)
    if available_bytes is None:
        available_bytes = max(int(vm.total) - int(vm.used), 0)

    disk_free_gb = 0.0
    try:
        drive_root = f"{os.environ.get('SYSTEMDRIVE', 'C:')}\\" if sys.platform == "win32" else "/"
        disk_free_gb = round(psutil.disk_usage(drive_root).free / _BYTES_PER_GB, 1)
    except OSError:
        disk_free_gb = 0.0

    return SystemSnapshot(
        cpu_percent=round(cpu_percent, 1),
        ram_used_gb=round(vm.used / _BYTES_PER_GB, 2),
        ram_total_gb=round(vm.total / _BYTES_PER_GB, 2),
        ram_percent=round(float(vm.percent), 1),
        top_processes=processes[: max(top_n, 0)],
        ram_free_gb=round(float(available_bytes) / _BYTES_PER_GB, 2),
        disk_free_gb=disk_free_gb,
    )


def terminate_process(
    pid: int,
    *,
    expected_name: str | None = None,
    timeout: float = 3.0,
) -> TerminateResult:
    """Safely terminate a non-critical process by ``pid``.

    Windows reuses process IDs, so pass ``expected_name`` to refuse a PID that has since been
    taken over by a different program.

    Raises :class:`ProtectedProcessError` for critical Windows system processes
    and PyWinGuard's own process ID.
    """
    if pid <= 4 or pid == os.getpid():
        raise ProtectedProcessError(f"Refusing to terminate protected PID {pid}.")

    try:
        proc = psutil.Process(pid)
        proc_name = proc.name()
    except psutil.NoSuchProcess:
        return TerminateResult(
            success=False,
            pid=pid,
            name="",
            message=f"Process {pid} is no longer running.",
        )
    except psutil.AccessDenied:
        return TerminateResult(
            success=False,
            pid=pid,
            name="",
            message=f"Access denied inspecting process {pid}.",
        )

    if expected_name is not None and proc_name.lower() != expected_name.lower():
        return TerminateResult(
            success=False,
            pid=pid,
            name=proc_name,
            message=f"'{expected_name}' (PID {pid}) has already exited.",
        )

    if is_protected_process(pid, proc_name):
        raise ProtectedProcessError(
            f"Refusing to terminate protected Windows process '{proc_name}' (PID {pid})."
        )

    try:
        proc.terminate()
        proc.wait(timeout=timeout)
    except psutil.TimeoutExpired:
        return TerminateResult(
            success=False,
            pid=pid,
            name=proc_name,
            message=f"Process '{proc_name}' (PID {pid}) did not exit within {timeout}s.",
        )
    except psutil.AccessDenied:
        return TerminateResult(
            success=False,
            pid=pid,
            name=proc_name,
            message=f"Access denied terminating '{proc_name}' (PID {pid}).",
        )
    except psutil.NoSuchProcess:
        return TerminateResult(
            success=True,
            pid=pid,
            name=proc_name,
            message=f"Process '{proc_name}' (PID {pid}) exited.",
        )

    return TerminateResult(
        success=True,
        pid=pid,
        name=proc_name,
        message=f"Terminated '{proc_name}' (PID {pid}).",
    )


def _trim_handle(kernel32: Any, psapi: Any | None, handle: int) -> bool:
    if psapi is not None:
        empty_ws = getattr(psapi, "EmptyWorkingSet", None)
        if empty_ws is not None and bool(empty_ws(handle)):
            return True

    k32_empty = getattr(kernel32, "K32EmptyWorkingSet", None)
    if k32_empty is not None and bool(k32_empty(handle)):
        return True

    set_ws = getattr(kernel32, "SetProcessWorkingSetSize", None)
    if set_ws is not None:
        return bool(set_ws(handle, ctypes.c_size_t(-1), ctypes.c_size_t(-1)))

    return False


def trim_working_sets(*, windll: Any | None = None) -> MemoryTrimResult:
    """Release unused RAM working sets across accessible non-critical processes."""
    vm_before = psutil.virtual_memory()
    before_gb = round(vm_before.used / _BYTES_PER_GB, 2)

    if windll is None and sys.platform != "win32":
        return MemoryTrimResult(
            before_used_gb=before_gb,
            after_used_gb=before_gb,
            supported=False,
        )

    dll_root = windll if windll is not None else getattr(ctypes, "windll", None)
    if dll_root is None:
        return MemoryTrimResult(
            before_used_gb=before_gb,
            after_used_gb=before_gb,
            supported=False,
        )

    kernel32 = getattr(dll_root, "kernel32", None)
    psapi = getattr(dll_root, "psapi", None)
    if kernel32 is None:
        return MemoryTrimResult(
            before_used_gb=before_gb,
            after_used_gb=before_gb,
            supported=False,
        )

    result = MemoryTrimResult(before_used_gb=before_gb, supported=True)
    reclaimed_bytes = 0
    access_flags = _PROCESS_QUERY_LIMITED_INFORMATION | _PROCESS_SET_QUOTA

    for proc in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            info = proc.info
            pid = int(info["pid"])
            name = str(info.get("name") or "")
            mem_info = info.get("memory_info")
            rss_before = int(mem_info.rss) if mem_info is not None else 0
        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            TypeError,
            ValueError,
        ):
            result.skipped_processes += 1
            continue

        if is_protected_process(pid, name):
            result.skipped_processes += 1
            continue

        handle = int(kernel32.OpenProcess(access_flags, False, pid) or 0)
        if not handle:
            result.skipped_processes += 1
            continue

        try:
            trimmed = _trim_handle(kernel32, psapi, handle)
        except OSError as exc:
            result.errors.append(f"Trim failed for {name} (PID {pid}): {exc}")
            trimmed = False
        finally:
            kernel32.CloseHandle(handle)

        if not trimmed:
            result.skipped_processes += 1
            continue

        result.trimmed_processes += 1
        try:
            rss_after = int(proc.memory_info().rss)
            if rss_before > rss_after:
                reclaimed_bytes += rss_before - rss_after
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass

    vm_after = psutil.virtual_memory()
    result.after_used_gb = round(vm_after.used / _BYTES_PER_GB, 2)
    result.reclaimed_mb = round(reclaimed_bytes / _BYTES_PER_MB, 2)
    return result
