"""Direct-delete safe cleanup for Windows Temp, browser caches, and developer caches."""

from __future__ import annotations

import contextlib
import os
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from pywinguard.scanner.local_scanner import ProgressCallback, ScanProgress

_BROWSER_CACHE_SUBDIRS: tuple[str, ...] = ("Cache", "Code Cache", "GPUCache")


@dataclass(frozen=True, slots=True)
class CleanupTargetInfo:
    """Resolved cleanup category metadata and filesystem locations."""

    target_id: str
    label: str
    category: str
    paths: tuple[Path, ...]
    default_enabled: bool


@dataclass(slots=True)
class CleanupPreview:
    """Dry-run estimate of reclaimable bytes and file counts per target."""

    bytes_by_target: dict[str, int] = field(default_factory=dict)
    files_by_target: dict[str, int] = field(default_factory=dict)
    total_bytes: int = 0
    total_files: int = 0
    cancelled: bool = False
    errors: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CleanupResult:
    """Outcome summary returned after executing direct-delete cleanup."""

    freed_bytes: int = 0
    deleted_files: int = 0
    skipped_locked: int = 0
    bytes_by_target: dict[str, int] = field(default_factory=dict)
    cancelled: bool = False
    errors: list[str] = field(default_factory=list)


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
        if profile.is_symlink() or not profile.is_dir():
            continue
        if profile.name != "Default" and not profile.name.startswith("Profile "):
            continue
        for cache_name in _BROWSER_CACHE_SUBDIRS:
            cache_dir = profile / cache_name
            if cache_dir.is_dir() and not cache_dir.is_symlink():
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
        if profile.is_symlink() or not profile.is_dir():
            continue
        cache_dir = profile / "cache2"
        if cache_dir.is_dir() and not cache_dir.is_symlink():
            found.append(cache_dir)
    return found


class CleanupManager:
    """Performs direct-delete cleanup on safe Temp, browser, and dev cache folders."""

    def __init__(
        self,
        *,
        env: Mapping[str, str] | None = None,
        target_paths_override: Mapping[str, Sequence[Path | str]] | None = None,
    ) -> None:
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
                )
            )
        return targets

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

            for root in target.paths:
                if _is_cancelled(cancel_event):
                    preview.cancelled = True
                    break
                if not root.is_dir() or root.is_symlink():
                    continue

                for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
                    if _is_cancelled(cancel_event):
                        preview.cancelled = True
                        break
                    current_dir = Path(dirpath)
                    dirnames[:] = [
                        name for name in dirnames if not (current_dir / name).is_symlink()
                    ]
                    for filename in filenames:
                        file_path = current_dir / filename
                        if file_path.is_symlink():
                            continue
                        try:
                            target_bytes += file_path.stat().st_size
                            target_files += 1
                        except OSError as exc:
                            preview.errors.append(f"Unable to stat {file_path}: {exc}")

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

            for root in target.paths:
                if _is_cancelled(cancel_event):
                    result.cancelled = True
                    break
                if not root.is_dir() or root.is_symlink():
                    continue

                freed_for_target += self._clean_directory(
                    root,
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
        result: CleanupResult,
        cancel_event: threading.Event | None,
    ) -> int:
        freed = 0
        resolved_root = root.resolve()

        # Walk bottom-up so empty inner subdirectories can be removed after files,
        # while always preserving the top-level temp/cache directory itself.
        for dirpath, dirnames, filenames in os.walk(
            resolved_root, topdown=False, followlinks=False
        ):
            if _is_cancelled(cancel_event):
                result.cancelled = True
                break

            current_dir = Path(dirpath)
            if current_dir.is_symlink():
                continue

            for filename in filenames:
                if _is_cancelled(cancel_event):
                    result.cancelled = True
                    break
                file_path = current_dir / filename
                if file_path.is_symlink():
                    continue
                try:
                    file_size = file_path.stat().st_size
                    file_path.unlink()
                    freed += file_size
                    result.deleted_files += 1
                except PermissionError:
                    result.skipped_locked += 1
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    result.skipped_locked += 1
                    result.errors.append(f"Skipped {file_path}: {exc}")

            if current_dir != resolved_root and not _is_cancelled(cancel_event):
                for dirname in dirnames:
                    sub = current_dir / dirname
                    if sub.is_symlink():
                        continue
                    with contextlib.suppress(OSError):
                        sub.rmdir()

        return freed
