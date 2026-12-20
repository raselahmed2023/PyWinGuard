"""Validation tests for PyInstaller spec, GitHub workflows, and community docs."""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_pyinstaller_spec_syntax_and_bundle_entries() -> None:
    """pywinguard.spec parses cleanly and bundles rules, presets, schemas, and CustomTkinter."""
    spec_path = REPO_ROOT / "pywinguard.spec"
    assert spec_path.is_file()

    content = spec_path.read_text(encoding="utf-8")
    ast.parse(content, filename=str(spec_path))

    for expected in (
        '"rules"',
        '"presets"',
        '"schemas"',
        '"assets"',
        '"customtkinter"',
        'name="PyWinGuard"',
        "console=False",
        "upx=False",
    ):
        assert expected in content

    gitignore_lines = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "!pywinguard.spec" in gitignore_lines


def test_github_workflows_configured_and_gitkeep_removed() -> None:
    """CI and Release Build workflows exist and replace the temporary .gitkeep placeholder."""
    workflows_dir = REPO_ROOT / ".github" / "workflows"
    assert not (workflows_dir / ".gitkeep").exists()

    ci_yml = (workflows_dir / "ci.yml").read_text(encoding="utf-8")
    for token in ("windows-latest", "ruff check .", "ruff format --check .", "pytest"):
        assert token in ci_yml

    build_yml = (workflows_dir / "build.yml").read_text(encoding="utf-8")
    for token in (
        "windows-latest",
        "ruff check .",
        "ruff format --check .",
        "pytest",
        "pyinstaller --clean --noconfirm pywinguard.spec",
        "SHA256SUMS.txt",
        "PyWinGuard.exe",
    ):
        assert token in build_yml


def test_community_documentation_files_present() -> None:
    """Open-source documentation files exist and are populated."""
    for doc_name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "LICENSE"):
        path = REPO_ROOT / doc_name
        assert path.is_file()
        assert len(path.read_text(encoding="utf-8").strip()) > 100
