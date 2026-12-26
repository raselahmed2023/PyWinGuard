"""Two-step local file quarantine manager with JSON manifest and safe restore."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from pywinguard.core.config import get_app_paths
from pywinguard.core.system import is_link_like, remove_file

MANIFEST_FILENAME = "manifest.json"
_QUARANTINE_EXT = ".qbin"


class QuarantineError(Exception):
    """Base error raised for unsafe, invalid, or failed quarantine operations."""


class QuarantineNotFoundError(QuarantineError):
    """Raised when a requested quarantine ID is not present in the manifest."""


class QuarantineSecurityError(QuarantineError):
    """Raised when path validation detects potential traversal or unsafe paths."""


@dataclass(frozen=True, slots=True)
class QuarantineEntry:
    """Metadata record describing a single quarantined file."""

    quarantine_id: str
    original_path: str
    quarantined_filename: str
    sha256: str
    size_bytes: int
    rule_id: str
    campaign: str
    quarantined_at: str


@dataclass(frozen=True, slots=True)
class QuarantineCleanupResult:
    """Summary returned by :meth:`QuarantineManager.empty_quarantine`."""

    deleted_count: int
    failed: dict[str, str] = field(default_factory=dict)


def _compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _move_file(src: Path, dest: Path) -> None:
    """Move ``src`` to ``dest``, leaving only the original behind when that fails.

    Between drives, ``shutil.move`` copies the file and then deletes the original, which
    Windows refuses for a read-only file.
    """
    try:
        shutil.move(str(src), str(dest))
    except OSError:
        try:
            if not (dest.exists() and _compute_sha256(dest) == _compute_sha256(src)):
                raise
            remove_file(src)
        except OSError:
            with contextlib.suppress(OSError):
                remove_file(dest)
            raise


def _validate_quarantine_id(quarantine_id: str) -> None:
    if (
        not quarantine_id
        or "/" in quarantine_id
        or "\\" in quarantine_id
        or ".." in quarantine_id
        or Path(quarantine_id).name != quarantine_id
    ):
        raise QuarantineSecurityError(f"Invalid quarantine identifier: {quarantine_id!r}")


def _validate_restore_destination(original_path: str, allowed_root: Path | None = None) -> Path:
    raw = Path(original_path)
    if not raw.is_absolute():
        raise QuarantineSecurityError(
            f"Restore path must be absolute; got relative path {original_path!r}"
        )
    if ".." in raw.parts:
        raise QuarantineSecurityError(
            f"Restore path contains disallowed '..' segment: {original_path!r}"
        )
    resolved = raw.resolve()
    if allowed_root is not None:
        resolved_root = allowed_root.resolve()
        if not resolved.is_relative_to(resolved_root):
            raise QuarantineSecurityError(
                f"Restore destination {resolved} escapes allowed root {resolved_root}"
            )
    return resolved


class QuarantineManager:
    """Manages moving flagged local files into quarantine, restoring, and purging them."""

    def __init__(self, quarantine_dir: Path | str | None = None) -> None:
        base = (
            Path(quarantine_dir) if quarantine_dir is not None else get_app_paths().quarantine_dir
        )
        self.quarantine_dir = base.resolve()
        self.manifest_path = self.quarantine_dir / MANIFEST_FILENAME
        self._lock = threading.Lock()

    def _resolve_stored_payload(self, filename: str) -> Path:
        if (
            not filename
            or "/" in filename
            or "\\" in filename
            or ".." in filename
            or Path(filename).name != filename
        ):
            raise QuarantineSecurityError(f"Quarantined payload filename is unsafe: {filename!r}")
        candidate = (self.quarantine_dir / filename).resolve()
        if candidate.parent != self.quarantine_dir:
            raise QuarantineSecurityError(
                f"Quarantined payload escapes quarantine directory: {candidate}"
            )
        return candidate

    def _load_manifest_unlocked(self) -> list[QuarantineEntry]:
        if not self.manifest_path.exists():
            return []
        try:
            raw = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise QuarantineError(f"Failed to read quarantine manifest: {exc}") from exc

        if not isinstance(raw, list):
            raise QuarantineError("Quarantine manifest must be a JSON array.")

        entries: list[QuarantineEntry] = []
        for item in raw:
            if not isinstance(item, dict):
                raise QuarantineError("Invalid entry in quarantine manifest.")
            try:
                entries.append(
                    QuarantineEntry(
                        quarantine_id=str(item["quarantine_id"]),
                        original_path=str(item["original_path"]),
                        quarantined_filename=str(item["quarantined_filename"]),
                        sha256=str(item["sha256"]),
                        size_bytes=int(item["size_bytes"]),
                        rule_id=str(item["rule_id"]),
                        campaign=str(item.get("campaign", "")),
                        quarantined_at=str(item["quarantined_at"]),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise QuarantineError(f"Malformed manifest entry: {exc}") from exc
        return entries

    def _save_manifest_unlocked(self, entries: list[QuarantineEntry]) -> None:
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = self.quarantine_dir / f".{MANIFEST_FILENAME}.{uuid.uuid4().hex}.tmp"
        payload = json.dumps([asdict(entry) for entry in entries], indent=2)
        try:
            tmp_path.write_text(payload, encoding="utf-8")
            os.replace(tmp_path, self.manifest_path)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            raise QuarantineError(f"Failed to persist quarantine manifest: {exc}") from exc

    def list_quarantined(self) -> list[QuarantineEntry]:
        """Return all entries recorded in the quarantine manifest."""
        with self._lock:
            return self._load_manifest_unlocked()

    def quarantine_file(
        self,
        file_path: Path | str,
        rule_id: str,
        campaign: str = "",
    ) -> QuarantineEntry:
        """Move ``file_path`` into quarantine and record its metadata in ``manifest.json``."""
        raw_path = Path(file_path)
        if is_link_like(raw_path):
            # Resolving the link would move its target, which may be an unrelated user file.
            raise QuarantineSecurityError(f"Refusing to quarantine through a link: {raw_path}")
        if not raw_path.exists():
            raise FileNotFoundError(f"Target file does not exist: {raw_path}")
        if raw_path.is_dir():
            raise QuarantineError(f"Cannot quarantine a directory: {raw_path}")

        src = raw_path.resolve()
        if src.is_relative_to(self.quarantine_dir):
            raise QuarantineSecurityError(
                f"Refusing to quarantine file already inside quarantine directory: {src}"
            )

        with self._lock:
            # Read the manifest first: if it is unreadable the file must stay where it is.
            entries = self._load_manifest_unlocked()
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
            try:
                sha256 = _compute_sha256(src)
                size_bytes = src.stat().st_size
            except OSError as exc:
                raise QuarantineError(f"Unable to read file before quarantine: {exc}") from exc

            timestamp = datetime.now(UTC)
            quarantine_id = f"{timestamp.strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
            stored_filename = f"{quarantine_id}{_QUARANTINE_EXT}"
            dest = self._resolve_stored_payload(stored_filename)

            try:
                _move_file(src, dest)
            except OSError as exc:
                raise QuarantineError(
                    f"Failed to move file to quarantine (it may be locked): {exc}"
                ) from exc

            entry = QuarantineEntry(
                quarantine_id=quarantine_id,
                original_path=str(src),
                quarantined_filename=stored_filename,
                sha256=sha256,
                size_bytes=size_bytes,
                rule_id=rule_id,
                campaign=campaign,
                quarantined_at=timestamp.isoformat(),
            )
            entries.append(entry)
            try:
                self._save_manifest_unlocked(entries)
            except Exception:
                # Roll back file move so manifest and filesystem remain consistent.
                if dest.exists() and not src.exists():
                    shutil.move(str(dest), str(src))
                raise

            return entry

    def restore_file(
        self,
        quarantine_id: str,
        *,
        overwrite: bool = False,
        allowed_root: Path | str | None = None,
    ) -> Path:
        """Restore a quarantined file back to its original path and remove its manifest entry."""
        _validate_quarantine_id(quarantine_id)
        root_limit = Path(allowed_root) if allowed_root is not None else None

        with self._lock:
            entries = self._load_manifest_unlocked()
            entry = next((item for item in entries if item.quarantine_id == quarantine_id), None)
            if entry is None:
                raise QuarantineNotFoundError(f"Quarantine ID not found: {quarantine_id}")

            stored_path = self._resolve_stored_payload(entry.quarantined_filename)
            if not stored_path.exists():
                raise QuarantineError(f"Quarantined payload is missing on disk: {stored_path.name}")

            dest = _validate_restore_destination(entry.original_path, allowed_root=root_limit)
            if dest.exists() and not overwrite:
                raise QuarantineError(
                    f"Restore destination already exists: {dest}. Pass overwrite=True to replace."
                )

            # Stage a verified copy next to the destination so that a failure at any point
            # keeps both the quarantined payload and any existing destination file.
            staged = dest.parent / f".{dest.name}.{uuid.uuid4().hex[:8]}.restore"
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(stored_path, staged)
                if _compute_sha256(staged) != entry.sha256:
                    raise QuarantineSecurityError(
                        f"SHA-256 mismatch for quarantined item {quarantine_id}; refusing restore."
                    )
                if overwrite:
                    os.replace(staged, dest)
                else:
                    os.rename(staged, dest)
            except OSError as exc:
                raise QuarantineError(f"Failed to restore file to {dest}: {exc}") from exc
            finally:
                with contextlib.suppress(OSError):
                    remove_file(staged)

            remaining = [item for item in entries if item.quarantine_id != quarantine_id]
            self._save_manifest_unlocked(remaining)
            with contextlib.suppress(OSError):
                remove_file(stored_path)
            return dest

    def delete_permanently(self, quarantine_id: str) -> bool:
        """Permanently delete a single quarantined payload and remove its manifest entry."""
        _validate_quarantine_id(quarantine_id)

        with self._lock:
            entries = self._load_manifest_unlocked()
            entry = next((item for item in entries if item.quarantine_id == quarantine_id), None)
            if entry is None:
                raise QuarantineNotFoundError(f"Quarantine ID not found: {quarantine_id}")

            stored_path = self._resolve_stored_payload(entry.quarantined_filename)
            try:
                remove_file(stored_path)
            except OSError as exc:
                raise QuarantineError(
                    f"Unable to permanently delete {stored_path.name}: {exc}"
                ) from exc

            remaining = [item for item in entries if item.quarantine_id != quarantine_id]
            self._save_manifest_unlocked(remaining)
            return True

    def empty_quarantine(self) -> QuarantineCleanupResult:
        """Permanently remove all quarantined payloads while preserving any locked entries."""
        with self._lock:
            entries = self._load_manifest_unlocked()
            if not entries:
                return QuarantineCleanupResult(deleted_count=0)

            deleted_count = 0
            failed: dict[str, str] = {}
            remaining: list[QuarantineEntry] = []

            for entry in entries:
                try:
                    stored_path = self._resolve_stored_payload(entry.quarantined_filename)
                    remove_file(stored_path)
                    deleted_count += 1
                except (OSError, QuarantineError) as exc:
                    failed[entry.quarantine_id] = str(exc)
                    remaining.append(entry)

            self._save_manifest_unlocked(remaining)
            return QuarantineCleanupResult(deleted_count=deleted_count, failed=failed)
