"""Read the whole Windows process table with one system call.

psutil queries processes one at a time and needs several milliseconds for each protected one
while holding the interpreter lock. On a typical PC that adds up to half a second per refresh
and freezes the window, even when it runs on a worker thread.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from dataclasses import dataclass

_SYSTEM_PROCESS_INFORMATION = 5
_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
_INITIAL_BUFFER_BYTES = 1024 * 1024
_MAX_BUFFER_BYTES = 64 * 1024 * 1024
_TICKS_PER_SECOND = 10_000_000


class _UnicodeString(ctypes.Structure):
    _fields_ = (
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    )


class _SystemProcessInformation(ctypes.Structure):
    _fields_ = (
        ("NextEntryOffset", wintypes.ULONG),
        ("NumberOfThreads", wintypes.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_longlong),
        ("HardFaultCount", wintypes.ULONG),
        ("NumberOfThreadsHighWatermark", wintypes.ULONG),
        ("CycleTime", ctypes.c_ulonglong),
        ("CreateTime", ctypes.c_longlong),
        ("UserTime", ctypes.c_longlong),
        ("KernelTime", ctypes.c_longlong),
        ("ImageName", _UnicodeString),
        ("BasePriority", wintypes.LONG),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
        ("HandleCount", wintypes.ULONG),
        ("SessionId", wintypes.ULONG),
        ("UniqueProcessKey", ctypes.c_void_p),
        ("PeakVirtualSize", ctypes.c_size_t),
        ("VirtualSize", ctypes.c_size_t),
        ("PageFaultCount", wintypes.ULONG),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
    )


@dataclass(frozen=True, slots=True)
class ProcessSample:
    """Raw counters of one process at one moment."""

    pid: int
    name: str
    working_set_bytes: int
    cpu_seconds: float
    create_time: int


def read_process_table() -> list[ProcessSample] | None:
    """Return every running process, or None when the fast path is unavailable."""
    if sys.platform != "win32":
        return None
    try:
        query = ctypes.WinDLL("ntdll").NtQuerySystemInformation
    except (AttributeError, OSError):
        return None
    query.argtypes = (
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG),
    )
    query.restype = ctypes.c_ulong

    size = _INITIAL_BUFFER_BYTES
    while size <= _MAX_BUFFER_BYTES:
        buffer = ctypes.create_string_buffer(size)
        needed = wintypes.ULONG()
        status = query(_SYSTEM_PROCESS_INFORMATION, buffer, size, ctypes.byref(needed))
        if status == 0:
            return _parse(buffer)
        if status != _STATUS_INFO_LENGTH_MISMATCH:
            return None
        size *= 2
    return None


def _parse(buffer: ctypes.Array[ctypes.c_char]) -> list[ProcessSample]:
    samples: list[ProcessSample] = []
    offset = 0
    while True:
        entry = _SystemProcessInformation.from_buffer(buffer, offset)
        name = ""
        if entry.ImageName.Buffer:
            name = ctypes.wstring_at(entry.ImageName.Buffer, entry.ImageName.Length // 2)
        samples.append(
            ProcessSample(
                pid=int(entry.UniqueProcessId or 0),
                name=name,
                working_set_bytes=int(entry.WorkingSetSize),
                cpu_seconds=(entry.UserTime + entry.KernelTime) / _TICKS_PER_SECOND,
                create_time=int(entry.CreateTime),
            )
        )
        if entry.NextEntryOffset == 0:
            return samples
        offset += entry.NextEntryOffset
