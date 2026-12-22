"""Headless-safe smoke tests for PyWinGuard entry points, helpers, and UI modules."""

from __future__ import annotations

import importlib
import sys
import time
import tkinter as tk
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from pywinguard import __version__
from pywinguard.core.backup import RegistryBackupInfo
from pywinguard.main import main, restart_as_admin
from pywinguard.scanner.rule_engine import Finding
from pywinguard.ui.app import PyWinGuardApp, build_app_services, format_bytes
from pywinguard.ui.tab_debloat import format_backup_label
from pywinguard.ui.tab_optimizer import truncate_command
from pywinguard.ui.tab_scanner import is_safe_web_url, summarize_findings
from pywinguard.ui.theme import COLOR_CANVAS, COLOR_HERO_BG, pick_color


def test_ui_modules_import_cleanly_without_display() -> None:
    """All entry-point and UI modules import cleanly without instantiating Tk windows."""
    for module_name in (
        "pywinguard.__main__",
        "pywinguard.main",
        "pywinguard.ui.app",
        "pywinguard.ui.tab_dashboard",
        "pywinguard.ui.tab_scanner",
        "pywinguard.ui.tab_optimizer",
        "pywinguard.ui.tab_debloat",
        "pywinguard.ui.theme",
    ):
        module = importlib.import_module(module_name)
        assert module is not None


def test_pyproject_registers_pywinguard_script() -> None:
    """pyproject.toml exposes pywinguard = 'pywinguard.main:main'."""
    pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    scripts = data["project"]["scripts"]
    assert scripts["pywinguard"] == "pywinguard.main:main"


def test_main_version_and_tcl_error_handling(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """main(['--version']) prints version and main() handles TclError gracefully."""
    assert main(["--version"]) == 0
    captured = capsys.readouterr()
    assert f"PyWinGuard {__version__}" in captured.out

    def _raise_tcl_error(*_args: object, **_kwargs: object) -> None:
        raise tk.TclError("no display")

    monkeypatch.setattr("pywinguard.ui.app.PyWinGuardApp", _raise_tcl_error)
    assert main([]) == 1
    err_out = capsys.readouterr().err
    assert "Tcl/Tk" in err_out


def test_restart_as_admin_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    """restart_as_admin invokes ShellExecuteW with runas on Windows and handles non-Windows."""
    calls: list[tuple[object, ...]] = []

    class _FakeShell32:
        def __init__(self, rc: int) -> None:
            self._rc = rc

        def ShellExecuteW(self, *args: object) -> int:
            calls.append(args)
            return self._rc

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "frozen", False, raising=False)

    assert (
        restart_as_admin(
            argv=["--flag"],
            executable=r"C:\Python312\python.exe",
            shell32=_FakeShell32(42),
        )
        is True
    )
    assert calls[0][1] == "runas"
    assert calls[0][2] == r"C:\Python312\python.exe"
    assert "-m pywinguard --flag" in str(calls[0][3])

    calls.clear()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert (
        restart_as_admin(
            argv=[],
            executable=r"C:\Apps\PyWinGuard.exe",
            shell32=_FakeShell32(5),
        )
        is False
    )
    assert calls[0][2] == r"C:\Apps\PyWinGuard.exe"

    monkeypatch.setattr(sys, "platform", "linux")
    assert restart_as_admin() is False


def test_ui_pure_helpers_and_services() -> None:
    """Shared UI formatting helpers, URL guards, and service wiring work headlessly."""
    assert format_bytes(512) == "512 B"
    assert format_bytes(1024 * 1024) == "1.00 MB"
    assert pick_color(COLOR_CANVAS, "Light") == "#FAF9F6"
    assert pick_color(COLOR_CANVAS, "Dark") == "#171A19"
    assert pick_color(COLOR_HERO_BG, "Light") == "#EBF3EE"
    assert pick_color(COLOR_HERO_BG, "Dark") == "#1F2D26"
    assert is_safe_web_url("https://github.com/octocat/repo") is True
    assert is_safe_web_url("http://example.com") is True
    assert is_safe_web_url("javascript:alert(1)") is False
    assert is_safe_web_url("file:///C:/Windows/win.ini") is False

    findings = [
        Finding(
            rule_id="GA-001",
            rule_name="Test",
            campaign="GhostAction",
            severity="critical",
            target="workflow_filename",
            location="security-audit.yml",
            evidence="security-audit.yml",
            description="desc",
            remediation="fix",
        ),
        Finding(
            rule_id="PR-003",
            rule_name="Test 2",
            campaign="PolinRider",
            severity="medium",
            target="file_content",
            location=".vscode/tasks.json",
            evidence="folderOpen",
            description="desc",
            remediation="fix",
        ),
    ]
    summary = summarize_findings(findings)
    assert "2 finding(s)" in summary
    assert "Critical: 1" in summary
    assert "Medium: 1" in summary
    assert summarize_findings([]) == "No threats detected."

    assert truncate_command("a " * 60, max_len=30).endswith("...")
    backup_info = RegistryBackupInfo(
        backup_path=Path("reg_backup_1.json"),
        filename="reg_backup_1.json",
        created_at="2026-12-20T00:00:00+00:00",
        entry_count=6,
        size_bytes=2048,
        preset_label="minimal",
    )
    label = format_backup_label(backup_info)
    assert "minimal" in label
    assert "6 keys" in label
    assert "2.00 KB" in label

    services = build_app_services()
    try:
        assert services.paths.rules_dir.is_dir()
        assert services.paths.presets_dir.is_dir()
        assert len(services.rule_engine.rules) > 0
        assert isinstance(SimpleNamespace(services=services).services.paths.backups_dir, Path)
    finally:
        services.task_runner.shutdown(wait=True)


def test_live_app_construction_when_tk_available() -> None:
    """Instantiate PyWinGuardApp when a working Tcl/Tk display exists; skip otherwise."""
    services = build_app_services()
    try:
        app = PyWinGuardApp(services=services)
    except tk.TclError as exc:
        services.task_runner.shutdown(wait=True)
        pytest.skip(f"Tcl/Tk display unavailable in this environment: {exc}")

    try:
        app.update_idletasks()
        assert app.appearance_mode == "Light"
        assert app.debloat_tab.restore_point_var.get() is False
        app.toggle_theme()
        assert app.appearance_mode == "Dark"
        app.toggle_theme()
        assert app.appearance_mode == "Light"

        # The selected list must be the one on screen, not hidden behind its sibling.
        scanner, debloat = app.scanner_tab, app.debloat_tab
        scanner.display_findings([], errors=["one item"], source_label="Test")
        for front, back in (
            (scanner.findings_scroll, scanner.quarantine_scroll),
            (debloat.tweaks_scroll, debloat.apps_scroll),
        ):
            # Tk lists sibling widgets from the bottom of the stack to the top.
            order = app.tk.splitlist(app.tk.call("winfo", "children", front._parent_frame.master))
            assert order.index(str(front._parent_frame)) > order.index(str(back._parent_frame))
        labels = [str(child.cget("text")) for child in scanner.findings_scroll.winfo_children()]
        assert not any("Clean" in label for label in labels)
        assert any("one item" in label for label in labels)

        # A failing callback must not stop event polling.
        errors: list[object] = []
        app.report_callback_exception = lambda *args: errors.append(args)
        app.run_background_task("Broken", lambda: 1, on_complete=lambda *_: 1 / 0)
        finished: list[object] = []
        app.run_background_task("Fine", lambda: 2, on_complete=lambda *_: finished.append(1))
        deadline = time.monotonic() + 30
        while not finished and time.monotonic() < deadline:
            app.update()
            time.sleep(0.02)
        assert finished
        assert errors

        app._hide_progress_controls("Idle")
        app.update_idletasks()
        assert app.progress_bar is not None and not app.progress_bar.winfo_ismapped()
        assert app.cancel_button is not None and not app.cancel_button.winfo_ismapped()

        app.select_tab("scanner")
        app.select_tab("optimizer")
        app.select_tab("debloat")
        app.select_tab("overview")
    finally:
        app.on_closing()
