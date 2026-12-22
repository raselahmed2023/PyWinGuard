"""PyWinGuard desktop entry point and least-privilege UAC elevation helper."""

from __future__ import annotations

import argparse
import ctypes
import subprocess
import sys
import tkinter as tk
from collections.abc import Sequence
from typing import Any

from pywinguard import __version__


def restart_as_admin(
    *,
    argv: Sequence[str] | None = None,
    executable: str | None = None,
    shell32: Any | None = None,
) -> bool:
    """Relaunch PyWinGuard with Windows UAC Administrator elevation.

    Returns True if the UAC launch succeeded (``ShellExecuteW`` return > 32),
    or False when cancelled, unsupported, or on non-Windows platforms.
    """
    if shell32 is None and sys.platform != "win32":
        return False

    shell_api = shell32
    if shell_api is None:
        windll = getattr(ctypes, "windll", None)
        shell_api = getattr(windll, "shell32", None) if windll is not None else None
    if shell_api is None:
        return False

    extra_args = list(sys.argv[1:] if argv is None else argv)
    exe_path = executable or sys.executable
    if getattr(sys, "frozen", False):
        params = subprocess.list2cmdline(extra_args)
    else:
        params = subprocess.list2cmdline(["-m", "pywinguard", *extra_args])

    try:
        rc = shell_api.ShellExecuteW(None, "runas", exe_path, params, None, 1)
    except (AttributeError, OSError):
        return False

    return int(rc or 0) > 32


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for PyWinGuard."""
    parser = argparse.ArgumentParser(
        prog="pywinguard",
        description="PyWinGuard — Developer supply-chain security scanner and Windows optimizer.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the PyWinGuard version and exit.",
    )
    return parser


def _report_fatal_error(message: str) -> None:
    """Show a startup failure, including in the windowed executable, which has no console."""
    if sys.stderr is not None:
        print(message, file=sys.stderr)
        return
    windll = getattr(ctypes, "windll", None)
    if windll is not None:
        error_icon = 0x10
        windll.user32.MessageBoxW(None, message, "PyWinGuard", error_icon)


def main(argv: Sequence[str] | None = None) -> int:
    """Launch the PyWinGuard CustomTkinter desktop application."""
    args = build_arg_parser().parse_args(list(argv) if argv is not None else None)
    if args.version:
        print(f"PyWinGuard {__version__}")
        return 0

    from pywinguard.debloat.apps import BloatwareLoadError
    from pywinguard.debloat.telemetry import TelemetryLoadError
    from pywinguard.scanner.rule_engine import RuleLoadError
    from pywinguard.ui.app import PyWinGuardApp

    try:
        app = PyWinGuardApp()
    except tk.TclError as exc:
        _report_fatal_error(
            "Unable to initialize the PyWinGuard GUI (Tcl/Tk display or runtime unavailable): "
            f"{exc}"
        )
        return 1
    except (RuleLoadError, TelemetryLoadError, BloatwareLoadError) as exc:
        _report_fatal_error(f"PyWinGuard's rule or preset files are missing or damaged: {exc}")
        return 1

    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
