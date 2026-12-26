"""Direct-delete safe cleanup for Windows Temp, browser caches, and developer caches."""

from __future__ import annotations

import contextlib
import os
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from pywinguard.core.config import get_app_data_dir
from pywinguard.core.system import is_link_like, remove_file
from pywinguard.scanner.local_scanner import ProgressCallback, ScanProgress

# Installers and other running programs keep files in Temp that are not always locked.
TEMP_MIN_AGE_SECONDS = 24 * 60 * 60

_BROWSER_CACHE_SUBDIRS: tuple[str, ...] = ("Cache", "Code Cache", "GPUCache")


@dataclass(frozen=True, slots=True)
class CleanupTargetInfo:
    """Resolved cleanup category metadata and filesystem locations."""

    target_id: str
    label: str
    category: str
    paths: tuple[Path, ...]
    default_enabled: bool
    min_age_seconds: float = 0.0


@dataclass(slots=True)
class CleanupPreview:
    """Dry-run estimate of reclaimable bytes and file counts per target."""

    bytes_by_target: dict[str, int] = field(default_factory=dict)
    files_by_target: dict[str, int] = field(default_factory=dict)
    total_bytes: int = 0
    total_files: int = 0
    skipped_recent: int = 0
    cancelled: bool = False
    errors: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CleanupResult:
    """Outcome summary returned after executing direct-delete cleanup."""

    freed_bytes: int = 0
    deleted_files: int = 0
    skipped_locked: int = 0
    skipped_recent: int = 0
    bytes_by_target: dict[str, int] = field(default_factory=dict)
    cancelled: bool = False
    errors: list[str] = field(default_factory=list)


def _is_newer_than(info: os.stat_result, cutoff: float) -> bool:
    """Return True if a file or folder was created or modified after ``cutoff``.

    Unpacked files often keep an old modification date, so the creation date counts too.
    ``st_ctime`` is the creation time on Windows before ``st_birthtime`` was introduced.
    """
    created = getattr(info, "st_birthtime", info.st_ctime)
    return max(info.st_mtime, created) > cutoff


def _is_cancelled(cancel_event: threading.Event | None) -> bool:
    return cancel_event is not None and cancel_event.is_set()


def _emit_progress(
    callback: ProgressCallback | None,
    phase: str,
    message: str,
    current: int,
    total: int,
) -> None:
    if callback is not None:
        callback(ScanProgress(phase=phase, message=message, current=current, total=total))


def _dedupe_paths(paths: Sequence[Path]) -> tuple[Path, ...]:
    unique: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        resolved = raw.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(resolved)
    return tuple(unique)


def _chromium_cache_paths(user_data_dir: Path) -> list[Path]:
    if not user_data_dir.is_dir():
        return []
    found: list[Path] = []
    try:
        profiles = sorted(user_data_dir.iterdir())
    except OSError:
        return []

    for profile in profiles:
        if is_link_like(profile) or not profile.is_dir():
            continue
        if profile.name != "Default" and not profile.name.startswith("Profile "):
            continue
        for cache_name in _BROWSER_CACHE_SUBDIRS:
            cache_dir = profile / cache_name
            if cache_dir.is_dir() and not is_link_like(cache_dir):
                found.append(cache_dir)
    return found


def _firefox_cache_paths(profiles_dir: Path) -> list[Path]:
    if not profiles_dir.is_dir():
        return []
    found: list[Path] = []
    try:
        profiles = sorted(profiles_dir.iterdir())
    except OSError:
        return []

    for profile in profiles:
        if is_link_like(profile) or not profile.is_dir():
            continue
        cache_dir = profile / "cache2"
        if cache_dir.is_dir() and not is_link_like(cache_dir):
            found.append(cache_dir)
    return found


def _path_key(path: Path | str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _protected_paths() -> frozenset[str]:
    """Return folders PyWinGuard itself needs, which can live inside a cleanup target.

    The standalone executable unpacks its rules, presets, and UI assets under ``%TEMP%``.
    """
    protected = [get_app_data_dir()]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        protected.append(Path(meipass))
    return frozenset(_path_key(path.resolve()) for path in protected)


def _walk_cleanable(root: Path) -> Iterator[tuple[Path, list[str], list[str]]]:
    """Walk ``root`` top-down without entering links, junctions, or PyWinGuard's own folders."""
    protected = _protected_paths()
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            name
            for name in dirnames
            if not is_link_like(current / name) and _path_key(current / name) not in protected
        ]
        yield current, dirnames, filenames


class CleanupManager:
    """Performs direct-delete cleanup on safe Temp, browser, and dev cache folders."""

    def __init__(
        self,
        *,
        env: Mapping[str, str] | None = None,
        target_paths_override: Mapping[str, Sequence[Path | str]] | None = None,
        temp_min_age_seconds: float = TEMP_MIN_AGE_SECONDS,
    ) -> None:
        self._temp_min_age_seconds = temp_min_age_seconds
        self._env = dict(os.environ if env is None else env)
        self._overrides = (
            {
                key: _dedupe_paths([Path(p) for p in paths])
                for key, paths in target_paths_override.items()
            }
            if target_paths_override is not None
            else None
        )

    def _resolve_default_targets(self) -> list[CleanupTargetInfo]:
        localappdata = self._env.get("LOCALAPPDATA", "").strip()
        appdata = self._env.get("APPDATA", "").strip()
        windir = self._env.get("WINDIR", r"C:\Windows").strip() or r"C:\Windows"

        user_temp_candidates = [
            Path(p)
            for p in (self._env.get("TEMP", "").strip(), self._env.get("TMP", "").strip())
            if p
        ]

        local_base = Path(localappdata) if localappdata else None
        roaming_base = Path(appdata) if appdata else None

        chrome_paths = (
            _chromium_cache_paths(local_base / "Google" / "Chrome" / "User Data")
            if local_base
            else []
        )
        edge_paths = (
            _chromium_cache_paths(local_base / "Microsoft" / "Edge" / "User Data")
            if local_base
            else []
        )
        firefox_paths = (
            _firefox_cache_paths(local_base / "Mozilla" / "Firefox" / "Profiles")
            if local_base
            else []
        )

        npm_candidates = [
            path
            for path in (
                local_base / "npm-cache" if local_base else None,
                roaming_base / "npm-cache" if roaming_base else None,
            )
            if path is not None
        ]
        pnpm_candidates = [
            path
            for path in (
                local_base / "pnpm-cache" if local_base else None,
                local_base / "pnpm" / "store" if local_base else None,
            )
            if path is not None
        ]
        yarn_candidates = [local_base / "Yarn" / "Cache"] if local_base else []
        pip_candidates = [local_base / "pip" / "cache"] if local_base else []

        specs: list[tuple[str, str, str, Sequence[Path], bool]] = [
            ("windows_temp", "Windows User Temp (%TEMP%)", "system", user_temp_candidates, True),
            ("system_temp", "Windows System Temp", "system", [Path(windir) / "Temp"], False),
            ("chrome_cache", "Google Chrome Cache", "browser", chrome_paths, False),
            ("edge_cache", "Microsoft Edge Cache", "browser", edge_paths, False),
            ("firefox_cache", "Mozilla Firefox Cache", "browser", firefox_paths, False),
            ("npm_cache", "npm Package Cache", "dev", npm_candidates, True),
            ("pnpm_cache", "pnpm Cache & Store", "dev", pnpm_candidates, False),
            ("yarn_cache", "Yarn Package Cache", "dev", yarn_candidates, True),
            ("pip_cache", "pip Wheel & HTTP Cache", "dev", pip_candidates, True),
        ]

        targets: list[CleanupTargetInfo] = []
        for target_id, label, category, default_paths, default_enabled in specs:
            resolved = (
                self._overrides[target_id]
                if self._overrides is not None and target_id in self._overrides
                else _dedupe_paths(default_paths)
            )
            targets.append(
                CleanupTargetInfo(
                    target_id=target_id,
                    label=label,
                    category=category,
                    paths=resolved,
                    default_enabled=default_enabled,
                    min_age_seconds=self._temp_min_age_seconds if category == "system" else 0.0,
                )
            )
        return targets

    def _is_unsafe_root(self, root: Path) -> bool:
        """Return True if cleaning ``root`` would reach personal or system folders.

        A misconfigured ``TEMP`` (for example ``C:\\``) must never empty a whole drive.
        """
        anchors = [str(Path.home())]
        for name in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES"):
            anchors.append(self._env.get(name, "").strip())
        windir = self._env.get("WINDIR", "").strip() or r"C:\Windows"
        anchors.extend((windir, os.path.join(windir, "System32")))
        return root.parent == root or any(
            Path(anchor).resolve().is_relative_to(root) for anchor in anchors if anchor
        )

    def available_targets(self) -> list[CleanupTargetInfo]:
        """Return all supported cleanup targets and their resolved local paths."""
        return self._resolve_default_targets()

    def _select_targets(self, target_ids: Sequence[str] | None) -> list[CleanupTargetInfo]:
        all_targets = {item.target_id: item for item in self._resolve_default_targets()}
        if target_ids is None:
            return [item for item in all_targets.values() if item.default_enabled]

        selected: list[CleanupTargetInfo] = []
        for target_id in target_ids:
            if target_id not in all_targets:
                raise ValueError(f"Unknown cleanup target: {target_id!r}")
            selected.append(all_targets[target_id])
        return selected

    def preview_cleanup(
        self,
        targets: Sequence[str] | None = None,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> CleanupPreview:
        """Compute a dry-run byte and file estimate for ``targets`` without deleting files."""
        selected = self._select_targets(targets)
        preview = CleanupPreview()
        total_targets = max(len(selected), 1)

        for idx, target in enumerate(selected, start=1):
            if _is_cancelled(cancel_event):
                preview.cancelled = True
                break

            _emit_progress(
                progress_callback,
                "cleanup_preview",
                f"Estimating {target.label}...",
                idx - 1,
                total_targets,
            )
            target_bytes = 0
            target_files = 0
            cutoff = time.time() - target.min_age_seconds if target.min_age_seconds else None

            for root in target.paths:
                if _is_cancelled(cancel_event):
                    preview.cancelled = True
                    break
                if not root.is_dir():
                    continue
                if self._is_unsafe_root(root):
                    preview.errors.append(f"Refused to touch {root}: it is not a cache folder.")
                    continue

                for current_dir, _, filenames in _walk_cleanable(root):
                    if _is_cancelled(cancel_event):
                        preview.cancelled = True
                        break
                    for filename in filenames:
                        file_path = current_dir / filename
                        if file_path.is_symlink():
                            continue
                        try:
                            info = file_path.stat()
                        except OSError as exc:
                            preview.errors.append(f"Unable to stat {file_path}: {exc}")
                            continue
                        if cutoff is not None and _is_newer_than(info, cutoff):
                            preview.skipped_recent += 1
                            continue
                        target_bytes += info.st_size
                        target_files += 1

            preview.bytes_by_target[target.target_id] = target_bytes
            preview.files_by_target[target.target_id] = target_files
            preview.total_bytes += target_bytes
            preview.total_files += target_files

        _emit_progress(
            progress_callback,
            "complete",
            "Cleanup preview cancelled." if preview.cancelled else "Cleanup preview complete.",
            len(selected),
            total_targets,
        )
        return preview

    def run_cleanup(
        self,
        targets: Sequence[str] | None = None,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> CleanupResult:
        """Delete files inside ``targets`` directly, skipping locked files gracefully."""
        selected = self._select_targets(targets)
        result = CleanupResult()
        total_targets = max(len(selected), 1)

        for idx, target in enumerate(selected, start=1):
            if _is_cancelled(cancel_event):
                result.cancelled = True
                break

            _emit_progress(
                progress_callback,
                "cleanup_run",
                f"Cleaning {target.label}...",
                idx - 1,
                total_targets,
            )
            freed_for_target = 0
            cutoff = time.time() - target.min_age_seconds if target.min_age_seconds else None

            for root in target.paths:
                if _is_cancelled(cancel_event):
                    result.cancelled = True
                    break
                if not root.is_dir():
                    continue
                if self._is_unsafe_root(root):
                    result.errors.append(f"Refused to touch {root}: it is not a cache folder.")
                    continue

                freed_for_target += self._clean_directory(
                    root,
                    cutoff=cutoff,
                    result=result,
                    cancel_event=cancel_event,
                )

            result.bytes_by_target[target.target_id] = freed_for_target
            result.freed_bytes += freed_for_target

        _emit_progress(
            progress_callback,
            "complete",
            "Cleanup cancelled." if result.cancelled else "Cleanup complete.",
            len(selected),
            total_targets,
        )
        return result

    def _clean_directory(
        self,
        root: Path,
        *,
        cutoff: float | None,
        result: CleanupResult,
        cancel_event: threading.Event | None,
    ) -> int:
        """Delete files under ``root``, keeping anything newer than ``cutoff``."""
        freed = 0
        subdirectories: list[Path] = []

        for current_dir, dirnames, filenames in _walk_cleanable(root):
            if _is_cancelled(cancel_event):
                result.cancelled = True
                break
            for name in dirnames:
                directory = current_dir / name
                # Check now: deleting the contents below updates the folder's own date.
                with contextlib.suppress(OSError):
                    if cutoff is None or not _is_newer_than(directory.stat(), cutoff):
                        subdirectories.append(directory)

            for filename in filenames:
                if _is_cancelled(cancel_event):
                    result.cancelled = True
                    break
                file_path = current_dir / filename
                if file_path.is_symlink():
                    continue
                try:
                    info = file_path.stat()
                    if cutoff is not None and _is_newer_than(info, cutoff):
                        result.skipped_recent += 1
                        continue
                    remove_file(file_path)
                    freed += info.st_size
                    result.deleted_files += 1
                except PermissionError:
                    result.skipped_locked += 1
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    result.skipped_locked += 1
                    result.errors.append(f"Skipped {file_path}: {exc}")

        # Remove emptied folders, deepest first. The cache folder itself always stays.
        if not _is_cancelled(cancel_event):
            for directory in reversed(subdirectories):
                with contextlib.suppress(OSError):
                    directory.rmdir()

        return freed
