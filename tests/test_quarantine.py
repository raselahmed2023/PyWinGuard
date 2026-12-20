"""Unit tests for the two-step QuarantineManager."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pywinguard.core.quarantine import (
    QuarantineError,
    QuarantineManager,
    QuarantineNotFoundError,
    QuarantineSecurityError,
)


def test_quarantine_list_and_restore_roundtrip(tmp_path: Path) -> None:
    """Quarantining a file moves it cleanly and restores it with SHA-256 verification."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    target = repo_dir / "postcss.config.js"
    payload = b"const _0x1234 = 'evil';\n"
    target.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()

    qm = QuarantineManager(tmp_path / "quarantine")
    entry = qm.quarantine_file(target, rule_id="PR-001", campaign="PolinRider")

    assert not target.exists()
    assert entry.original_path == str(target.resolve())
    assert entry.sha256 == expected_sha
    assert entry.size_bytes == len(payload)
    assert entry.rule_id == "PR-001"
    assert entry.campaign == "PolinRider"
    assert entry.quarantined_filename.endswith(".qbin")

    entries = qm.list_quarantined()
    assert len(entries) == 1
    assert entries[0].quarantine_id == entry.quarantine_id

    restored_path = qm.restore_file(entry.quarantine_id, allowed_root=repo_dir)
    assert restored_path == target.resolve()
    assert target.read_bytes() == payload
    assert qm.list_quarantined() == []


def test_restore_does_not_overwrite_existing_file_unless_requested(tmp_path: Path) -> None:
    """Restoring over an existing file fails safely unless overwrite=True."""
    target = tmp_path / "tasks.json"
    target.write_text("malicious", encoding="utf-8")

    qm = QuarantineManager(tmp_path / "quarantine")
    entry = qm.quarantine_file(target, rule_id="PR-002")

    target.write_text("clean replacement", encoding="utf-8")
    with pytest.raises(QuarantineError, match="already exists"):
        qm.restore_file(entry.quarantine_id)

    qm.restore_file(entry.quarantine_id, overwrite=True)
    assert target.read_text(encoding="utf-8") == "malicious"


def test_delete_permanently_and_empty_quarantine(tmp_path: Path) -> None:
    """Permanent delete and empty_quarantine purge stored payloads and manifest entries."""
    f1 = tmp_path / "a.js"
    f2 = tmp_path / "b.sh"
    f3 = tmp_path / "c.yml"
    for item in (f1, f2, f3):
        item.write_text("bad", encoding="utf-8")

    qm = QuarantineManager(tmp_path / "quarantine")
    e1 = qm.quarantine_file(f1, rule_id="PR-001")
    e2 = qm.quarantine_file(f2, rule_id="WFX-003")
    e3 = qm.quarantine_file(f3, rule_id="GA-001")

    assert qm.delete_permanently(e1.quarantine_id) is True
    assert len(qm.list_quarantined()) == 2

    with pytest.raises(QuarantineNotFoundError):
        qm.delete_permanently(e1.quarantine_id)

    result = qm.empty_quarantine()
    assert result.deleted_count == 2
    assert result.failed == {}
    assert qm.list_quarantined() == []
    assert not (qm.quarantine_dir / e2.quarantined_filename).exists()
    assert not (qm.quarantine_dir / e3.quarantined_filename).exists()


def test_quarantine_guards_against_traversal_and_tampering(tmp_path: Path) -> None:
    """Tampered manifest filenames, traversal IDs, and SHA mismatches are blocked."""
    qm = QuarantineManager(tmp_path / "quarantine")

    with pytest.raises(QuarantineSecurityError):
        qm.restore_file("../escape")

    with pytest.raises(QuarantineSecurityError):
        qm.delete_permanently("sub/item")

    # Tamper manifest with path traversal payload filename.
    qm.quarantine_dir.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me", encoding="utf-8")
    qm.manifest_path.write_text(
        json.dumps(
            [
                {
                    "quarantine_id": "20261220T000000Z_deadbeef",
                    "original_path": str((tmp_path / "restored.txt").resolve()),
                    "quarantined_filename": "../outside.txt",
                    "sha256": hashlib.sha256(b"keep me").hexdigest(),
                    "size_bytes": 7,
                    "rule_id": "PR-001",
                    "campaign": "PolinRider",
                    "quarantined_at": "2026-12-20T00:00:00+00:00",
                }
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(QuarantineSecurityError):
        qm.delete_permanently("20261220T000000Z_deadbeef")
    assert outside.exists()

    # Valid entry with tampered payload bytes fails SHA-256 integrity check on restore.
    target = tmp_path / "evil.js"
    target.write_text("original", encoding="utf-8")
    qm2 = QuarantineManager(tmp_path / "quarantine2")
    entry = qm2.quarantine_file(target, rule_id="PR-001")
    (qm2.quarantine_dir / entry.quarantined_filename).write_text("corrupted", encoding="utf-8")

    with pytest.raises(QuarantineSecurityError, match="SHA-256 mismatch"):
        qm2.restore_file(entry.quarantine_id)


def test_quarantine_handles_missing_and_locked_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing files, directories, self-quarantine, and locked files fail gracefully."""
    qm = QuarantineManager(tmp_path / "quarantine")

    with pytest.raises(FileNotFoundError):
        qm.quarantine_file(tmp_path / "missing.js", rule_id="PR-001")

    folder = tmp_path / "folder"
    folder.mkdir()
    with pytest.raises(QuarantineError, match="directory"):
        qm.quarantine_file(folder, rule_id="PR-001")

    # Refuse quarantining a file already located inside quarantine_dir.
    qm.quarantine_dir.mkdir(parents=True, exist_ok=True)
    inside = qm.quarantine_dir / "already.qbin"
    inside.write_text("x", encoding="utf-8")
    with pytest.raises(QuarantineSecurityError):
        qm.quarantine_file(inside, rule_id="PR-001")

    # Simulate locked file during quarantine_file.
    locked = tmp_path / "locked.js"
    locked.write_text("locked", encoding="utf-8")

    def _raise_permission(*_args: object, **_kwargs: object) -> None:
        raise PermissionError("File in use")

    monkeypatch.setattr("pywinguard.core.quarantine.shutil.move", _raise_permission)
    with pytest.raises(QuarantineError, match="locked"):
        qm.quarantine_file(locked, rule_id="PR-001")
    assert locked.exists()


def test_empty_quarantine_preserves_locked_entries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """empty_quarantine deletes unlocked entries and keeps locked ones in manifest."""
    f1 = tmp_path / "unlocked.js"
    f2 = tmp_path / "locked.js"
    f1.write_text("one", encoding="utf-8")
    f2.write_text("two", encoding="utf-8")

    qm = QuarantineManager(tmp_path / "quarantine")
    e1 = qm.quarantine_file(f1, rule_id="PR-001")
    e2 = qm.quarantine_file(f2, rule_id="PR-001")

    original_unlink = Path.unlink

    def _selective_unlink(self: Path, missing_ok: bool = False) -> None:
        if self.name == e2.quarantined_filename:
            raise PermissionError("Locked by process")
        original_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", _selective_unlink)

    result = qm.empty_quarantine()
    assert result.deleted_count == 1
    assert e2.quarantine_id in result.failed
    remaining = qm.list_quarantined()
    assert [item.quarantine_id for item in remaining] == [e2.quarantine_id]
    assert not (qm.quarantine_dir / e1.quarantined_filename).exists()
