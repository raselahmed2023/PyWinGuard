"""Main CustomTkinter application window with top pill navigation and calm footer."""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Callable
from dataclasses import dataclass
from tkinter import messagebox
from typing import Any

import customtkinter as ctk

from pywinguard.core.backup import RegistryBackupManager, is_admin
from pywinguard.core.config import AppPaths, get_app_paths
from pywinguard.core.quarantine import QuarantineManager
from pywinguard.core.task_runner import (
    BackgroundTaskRunner,
    TaskCompletedEvent,
    TaskEvent,
    TaskFailedEvent,
    TaskHandle,
    TaskProgressEvent,
)
from pywinguard.debloat.apps import BloatwareManager
from pywinguard.debloat.telemetry import TelemetryManager
from pywinguard.main import restart_as_admin
from pywinguard.optimizer.cleaner import CleanupManager
from pywinguard.optimizer.startup import StartupManager
from pywinguard.scanner.github_scanner import GitHubScanner
from pywinguard.scanner.local_scanner import LocalScanner
from pywinguard.scanner.rule_engine import RuleEngine
from pywinguard.ui.theme import (
    BORDER_WIDTH,
    COLOR_ACCENT,
    COLOR_ACCENT_HOVER,
    COLOR_ACCENT_TEXT,
    COLOR_BORDER,
    COLOR_CANVAS,
    COLOR_DANGER,
    COLOR_DANGER_BORDER,
    COLOR_DANGER_GHOST_HOVER,
    COLOR_HERO_BG,
    COLOR_HERO_BORDER,
    COLOR_PILL_HOVER,
    COLOR_PILL_TRACK,
    COLOR_SURFACE,
    COLOR_TEXT,
    COLOR_TEXT_MUTED,
    PAD_PAGE,
    RADIUS_CONTROL,
    RADIUS_PILL,
    RISK_COLORS,
    SEVERITY_COLORS,
    font_body,
    font_heading,
    font_small,
)

DEFAULT_SAFETY_NOTE = "Read-only by default · You confirm before any change."

# These rewrite the same registry values and packages, so only one may run at a time.
_SYSTEM_CHANGE_TASKS: frozenset[str] = frozenset({"Apply Tweaks", "Revert Backup", "Remove Apps"})

__all__ = [
    "DEFAULT_SAFETY_NOTE",
    "RISK_COLORS",
    "SEVERITY_COLORS",
    "AppServices",
    "PyWinGuardApp",
    "build_app_services",
    "format_bytes",
]


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a human-readable B/KB/MB/GB string."""
    value = float(max(num_bytes, 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


@dataclass(slots=True)
class AppServices:
    """Container bundling shared backend managers and scanners for UI tabs."""

    paths: AppPaths
    task_runner: BackgroundTaskRunner
    quarantine_manager: QuarantineManager
    rule_engine: RuleEngine
    local_scanner: LocalScanner
    github_scanner: GitHubScanner
    cleanup_manager: CleanupManager
    startup_manager: StartupManager
    backup_manager: RegistryBackupManager
    telemetry_manager: TelemetryManager
    bloatware_manager: BloatwareManager


def build_app_services() -> AppServices:
    """Instantiate the shared backend service instances."""
    paths = get_app_paths()
    rule_engine = RuleEngine(rules_dir=paths.rules_dir)
    backup_manager = RegistryBackupManager(backups_dir=paths.backups_dir)
    return AppServices(
        paths=paths,
        task_runner=BackgroundTaskRunner(max_workers=2),
        quarantine_manager=QuarantineManager(quarantine_dir=paths.quarantine_dir),
        rule_engine=rule_engine,
        local_scanner=LocalScanner(rule_engine=rule_engine),
        github_scanner=GitHubScanner(rule_engine=rule_engine),
        cleanup_manager=CleanupManager(),
        startup_manager=StartupManager(),
        backup_manager=backup_manager,
        telemetry_manager=TelemetryManager(
            presets_dir=paths.presets_dir,
            backup_manager=backup_manager,
        ),
        bloatware_manager=BloatwareManager(presets_dir=paths.presets_dir),
    )


class PyWinGuardApp(ctk.CTk):
    """Main PyWinGuard desktop application window."""

    def __init__(self, services: AppServices | None = None) -> None:
        self._appearance_mode = "Light"
        ctk.set_appearance_mode(self._appearance_mode)
        ctk.set_default_color_theme("green")
        super().__init__(fg_color=COLOR_CANVAS)

        self.services = services if services is not None else build_app_services()
        self._closing = False
        self._poll_after_id: str | None = None
        self._active_tasks: dict[
            str,
            tuple[
                str,
                Callable[[Any, bool], None] | None,
                Callable[[Exception], None] | None,
            ],
        ] = {}
        self._indeterminate_running = False
        self._current_tab_key = "dashboard"

        self.title("PyWinGuard")
        self.geometry("1120x740")
        self.minsize(960, 640)
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=0)

        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._tabs: dict[str, ctk.CTkFrame] = {}
        self.status_label: ctk.CTkLabel | None = None
        self.progress_bar: ctk.CTkProgressBar | None = None
        self.cancel_button: ctk.CTkButton | None = None
        self.theme_toggle_btn: ctk.CTkButton | None = None

        self._build_top_header()
        self._build_footer_bar()
        self._build_content_area()
        self.select_tab("dashboard")
        self._poll_after_id = self.after(100, self._poll_task_events)

    @property
    def appearance_mode(self) -> str:
        """Return the active theme mode ('Light' or 'Dark')."""
        return self._appearance_mode

    def _build_top_header(self) -> None:
        header = ctk.CTkFrame(
            self,
            height=62,
            corner_radius=0,
            fg_color=COLOR_SURFACE,
        )
        header.grid(row=0, column=0, sticky="ew")
        header.grid_propagate(False)
        header.grid_columnconfigure(0, weight=1)
        header.grid_columnconfigure(1, weight=0)
        header.grid_columnconfigure(2, weight=1)

        # Left: calm brand mark + title
        brand = ctk.CTkFrame(header, fg_color="transparent")
        brand.grid(row=0, column=0, padx=PAD_PAGE, sticky="w")

        brand_badge = ctk.CTkLabel(
            brand,
            text="✦",
            width=30,
            height=30,
            corner_radius=9,
            fg_color=COLOR_HERO_BG,
            text_color=COLOR_ACCENT,
            font=font_heading(),
        )
        brand_badge.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(
            brand,
            text="PyWinGuard",
            font=font_heading(),
            text_color=COLOR_TEXT,
        ).pack(side="left")

        # Center: pill navigation track
        pill_track = ctk.CTkFrame(
            header,
            corner_radius=12,
            fg_color=COLOR_PILL_TRACK,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        pill_track.grid(row=0, column=1, pady=10)

        nav_items = (
            ("dashboard", "Overview"),
            ("scanner", "Scanner"),
            ("optimizer", "Optimizer"),
            ("debloat", "Debloat"),
        )
        for idx, (key, label) in enumerate(nav_items):
            btn = ctk.CTkButton(
                pill_track,
                text=label,
                height=32,
                width=94,
                corner_radius=RADIUS_PILL,
                font=font_body(bold=True),
                command=lambda k=key: self.select_tab(k),
            )
            btn.grid(row=0, column=idx, padx=3, pady=3)
            self._nav_buttons[key] = btn

        # Right: privilege pill + compact Light/Dark toggle
        right_controls = ctk.CTkFrame(header, fg_color="transparent")
        right_controls.grid(row=0, column=2, padx=PAD_PAGE, sticky="e")

        elevated = is_admin()
        self.admin_pill = ctk.CTkButton(
            right_controls,
            text="Admin" if elevated else "Standard",
            height=30,
            width=82,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_HERO_BORDER if elevated else COLOR_BORDER,
            fg_color=COLOR_HERO_BG if elevated else "transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_ACCENT if elevated else COLOR_TEXT_MUTED,
            font=font_small(bold=True),
            command=self.prompt_elevate,
        )
        self.admin_pill.pack(side="left", padx=(0, 8))

        self.theme_toggle_btn = ctk.CTkButton(
            right_controls,
            text="☾",
            width=34,
            height=30,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_body(bold=True),
            command=self.toggle_theme,
        )
        self.theme_toggle_btn.pack(side="left")

        # Subtle 1px bottom divider line
        divider = ctk.CTkFrame(header, height=1, fg_color=COLOR_BORDER, corner_radius=0)
        divider.place(relx=0, rely=1.0, relwidth=1.0, anchor="sw")

    def _build_content_area(self) -> None:
        from pywinguard.ui.tab_dashboard import DashboardTab
        from pywinguard.ui.tab_debloat import DebloatTab
        from pywinguard.ui.tab_optimizer import OptimizerTab
        from pywinguard.ui.tab_scanner import ScannerTab

        container = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        container.grid(row=1, column=0, sticky="nsew", padx=PAD_PAGE, pady=(16, 12))
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        self.dashboard_tab = DashboardTab(container, app=self)
        self.scanner_tab = ScannerTab(container, app=self)
        self.optimizer_tab = OptimizerTab(container, app=self)
        self.debloat_tab = DebloatTab(container, app=self)

        self._tabs = {
            "dashboard": self.dashboard_tab,
            "scanner": self.scanner_tab,
            "optimizer": self.optimizer_tab,
            "debloat": self.debloat_tab,
        }
        for tab in self._tabs.values():
            tab.grid(row=0, column=0, sticky="nsew")

    def _build_footer_bar(self) -> None:
        footer = ctk.CTkFrame(
            self,
            height=42,
            corner_radius=0,
            fg_color=COLOR_SURFACE,
        )
        footer.grid(row=2, column=0, sticky="ew")
        footer.grid_propagate(False)
        footer.grid_columnconfigure(0, weight=1)

        divider = ctk.CTkFrame(footer, height=1, fg_color=COLOR_BORDER, corner_radius=0)
        divider.place(relx=0, rely=0.0, relwidth=1.0, anchor="nw")

        self.status_label = ctk.CTkLabel(
            footer,
            text=DEFAULT_SAFETY_NOTE,
            anchor="w",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        )
        self.status_label.grid(row=0, column=0, padx=(PAD_PAGE, 12), pady=9, sticky="ew")

        self.progress_bar = ctk.CTkProgressBar(
            footer,
            width=190,
            height=7,
            mode="determinate",
            fg_color=COLOR_PILL_TRACK,
            progress_color=COLOR_ACCENT,
        )
        self.progress_bar.set(0.0)
        self.progress_bar.grid(row=0, column=1, padx=(0, 10), pady=9)
        self.progress_bar.grid_remove()

        self.cancel_button = ctk.CTkButton(
            footer,
            text="Cancel",
            width=76,
            height=26,
            corner_radius=8,
            border_width=BORDER_WIDTH,
            border_color=COLOR_DANGER_BORDER,
            fg_color="transparent",
            hover_color=COLOR_DANGER_GHOST_HOVER,
            text_color=COLOR_DANGER,
            font=font_small(bold=True),
            command=self.cancel_active_tasks,
        )
        self.cancel_button.grid(row=0, column=2, padx=(0, PAD_PAGE), pady=8)
        self.cancel_button.grid_remove()

    def toggle_theme(self) -> None:
        """Switch between Light and Dark themes and repaint theme-aware canvases."""
        next_mode = "Dark" if self._appearance_mode == "Light" else "Light"
        self.set_theme_mode(next_mode)

    def set_theme_mode(self, mode: str) -> None:
        """Apply ``Light`` or ``Dark`` mode consistently across the app."""
        normalized = "Dark" if mode.lower() == "dark" else "Light"
        self._appearance_mode = normalized
        ctk.set_appearance_mode(normalized)
        if self.theme_toggle_btn is not None:
            self.theme_toggle_btn.configure(text="☀" if normalized == "Dark" else "☾")
        if hasattr(self, "dashboard_tab"):
            self.dashboard_tab.redraw_hero_illustration()

    def select_tab(self, key: str) -> None:
        """Show the selected tab and highlight its top navigation pill."""
        canonical = "dashboard" if key == "overview" else key
        if canonical not in self._tabs:
            return
        self._current_tab_key = canonical
        self._tabs[canonical].tkraise()
        for nav_key, btn in self._nav_buttons.items():
            if nav_key == canonical:
                btn.configure(
                    fg_color=COLOR_ACCENT,
                    hover_color=COLOR_ACCENT_HOVER,
                    text_color=COLOR_ACCENT_TEXT,
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    hover_color=COLOR_PILL_HOVER,
                    text_color=COLOR_TEXT_MUTED,
                )

    def prompt_elevate(self) -> bool:
        """Ask the user to relaunch PyWinGuard with UAC Administrator elevation."""
        if is_admin():
            messagebox.showinfo(
                "Already Elevated",
                "PyWinGuard is already running as Administrator.",
            )
            return True

        confirmed = messagebox.askyesno(
            "Administrator Elevation",
            "Restart PyWinGuard as Administrator to apply system-wide changes?",
        )
        if not confirmed:
            return False

        if restart_as_admin():
            self.on_closing()
            return True

        messagebox.showwarning(
            "Elevation Cancelled",
            "Unable to relaunch as Administrator (UAC prompt cancelled or unavailable).",
        )
        return False

    def set_status(self, message: str) -> None:
        """Update the calm bottom footer text."""
        if self.status_label is not None:
            self.status_label.configure(text=message)

    def _show_progress_controls(self) -> None:
        if self.progress_bar is not None:
            self.progress_bar.grid()
        if self.cancel_button is not None:
            self.cancel_button.configure(state="normal")
            self.cancel_button.grid()

    def _hide_progress_controls(self, status_text: str) -> None:
        if self.progress_bar is not None:
            if self._indeterminate_running:
                self.progress_bar.stop()
                self._indeterminate_running = False
            self.progress_bar.configure(mode="determinate")
            self.progress_bar.set(0.0)
            self.progress_bar.grid_remove()
        if self.cancel_button is not None:
            self.cancel_button.configure(state="disabled")
            self.cancel_button.grid_remove()
        self.set_status(status_text)

    def run_background_task(
        self,
        label: str,
        fn: Callable[..., Any],
        *args: Any,
        on_complete: Callable[[Any, bool], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
        **kwargs: Any,
    ) -> TaskHandle | None:
        """Submit ``fn`` to the shared BackgroundTaskRunner without blocking the UI.

        Returns None when the same task, or a conflicting system change, is still running.
        """
        running = {meta[0] for meta in self._active_tasks.values()}
        if label in _SYSTEM_CHANGE_TASKS:
            conflicts = running & _SYSTEM_CHANGE_TASKS
        else:
            conflicts = running & {label}
        if conflicts:
            self.set_status(f"Please wait, {conflicts.pop()} is still running...")
            return None

        try:
            handle = self.services.task_runner.submit(fn, *args, **kwargs)
        except RuntimeError as exc:
            messagebox.showerror("Task Runner Unavailable", str(exc))
            return None

        self._active_tasks[handle.task_id] = (label, on_complete, on_error)
        self.set_status(f"Running {label}...")
        self._show_progress_controls()
        if self.progress_bar is not None and not self._indeterminate_running:
            self.progress_bar.configure(mode="indeterminate")
            self.progress_bar.start()
            self._indeterminate_running = True
        return handle

    def cancel_active_tasks(self) -> None:
        """Request cooperative cancellation for all currently running tasks."""
        if not self._active_tasks:
            return
        self.services.task_runner.cancel_all()
        self.set_status("Cancelling task...")
        if self.cancel_button is not None:
            self.cancel_button.configure(state="disabled")

    def _poll_task_events(self) -> None:
        for event in self.services.task_runner.poll_events():
            if self._closing:
                return
            try:
                self._handle_task_event(event)
            except Exception:
                # A faulty callback must not stop polling, or every later task would hang.
                self.report_callback_exception(*sys.exc_info())

        if not self._closing:
            self._poll_after_id = self.after(100, self._poll_task_events)

    def _handle_task_event(self, event: TaskEvent) -> None:
        if isinstance(event, TaskProgressEvent):
            if event.task_id not in self._active_tasks:
                return
            self.set_status(event.message)
            if event.total > 0 and self.progress_bar is not None:
                if self._indeterminate_running:
                    self.progress_bar.stop()
                    self._indeterminate_running = False
                self.progress_bar.configure(mode="determinate")
                self.progress_bar.set(min(max(event.current / event.total, 0.0), 1.0))
            return

        label, on_complete, on_error = self._active_tasks.pop(event.task_id, ("Task", None, None))
        if isinstance(event, TaskCompletedEvent):
            if not self._active_tasks:
                self._hide_progress_controls(
                    f"{label} cancelled · {DEFAULT_SAFETY_NOTE}"
                    if event.cancelled
                    else DEFAULT_SAFETY_NOTE
                )
            # A task cancelled before it started has no result to show.
            never_started = event.cancelled and event.result is None
            if on_complete is not None and not never_started:
                on_complete(event.result, event.cancelled)
        elif isinstance(event, TaskFailedEvent):
            if not self._active_tasks:
                self._hide_progress_controls(f"{label} failed: {event.error}")
            if on_error is not None:
                on_error(event.error)
            else:
                messagebox.showerror(f"{label} Error", str(event.error))

    def on_closing(self) -> None:
        """Stop polling callbacks, shut down background workers, and destroy window."""
        self._closing = True
        if self._poll_after_id is not None:
            with contextlib.suppress(Exception):
                self.after_cancel(self._poll_after_id)
            self._poll_after_id = None

        with contextlib.suppress(Exception):
            self.dashboard_tab.stop_polling()

        with contextlib.suppress(Exception):
            self.services.task_runner.shutdown(wait=False)

        with contextlib.suppress(Exception):
            self.destroy()
