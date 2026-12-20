"""Main CustomTkinter application window, navigation sidebar, and task polling."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from dataclasses import dataclass
from tkinter import messagebox
from typing import Any

import customtkinter as ctk

from pywinguard import __version__
from pywinguard.core.backup import RegistryBackupManager, is_admin
from pywinguard.core.config import AppPaths, get_app_paths
from pywinguard.core.quarantine import QuarantineManager
from pywinguard.core.task_runner import (
    BackgroundTaskRunner,
    TaskCompletedEvent,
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

SEVERITY_COLORS: dict[str, str] = {
    "critical": "#DC2626",
    "high": "#EA580C",
    "medium": "#D97706",
    "low": "#2563EB",
}

RISK_COLORS: dict[str, str] = {
    "high": "#DC2626",
    "medium": "#D97706",
    "low": "#16A34A",
}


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
        ctk.set_appearance_mode("Dark")
        ctk.set_default_color_theme("blue")
        super().__init__()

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

        self.title("PyWinGuard — Security Scanner & PC Optimizer")
        self.geometry("1120x720")
        self.minsize(960, 620)
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0)

        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._tabs: dict[str, ctk.CTkFrame] = {}

        self._build_sidebar()
        self._build_content_area()
        self._build_status_bar()
        self.select_tab("dashboard")
        self._poll_after_id = self.after(100, self._poll_task_events)

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(self, width=220, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(7, weight=1)

        title_lbl = ctk.CTkLabel(
            sidebar,
            text="PyWinGuard",
            font=ctk.CTkFont(size=22, weight="bold"),
        )
        title_lbl.grid(row=0, column=0, padx=20, pady=(20, 2), sticky="w")

        subtitle_lbl = ctk.CTkLabel(
            sidebar,
            text=f"v{__version__} • MIT Open Source",
            font=ctk.CTkFont(size=12),
            text_color=("gray40", "gray70"),
        )
        subtitle_lbl.grid(row=1, column=0, padx=20, pady=(0, 14), sticky="w")

        admin_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        admin_frame.grid(row=2, column=0, padx=16, pady=(0, 18), sticky="ew")
        admin_frame.grid_columnconfigure(0, weight=1)

        elevated = is_admin()
        badge_text = "Administrator" if elevated else "Standard User"
        badge_color = "#16A34A" if elevated else "#D97706"
        self.admin_badge = ctk.CTkLabel(
            admin_frame,
            text=badge_text,
            fg_color=badge_color,
            text_color="white",
            corner_radius=6,
            height=26,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.admin_badge.grid(row=0, column=0, sticky="ew")

        if not elevated:
            elevate_btn = ctk.CTkButton(
                admin_frame,
                text="Elevate (Admin)",
                height=28,
                fg_color=("gray75", "gray28"),
                hover_color=("gray65", "gray36"),
                text_color=("gray10", "gray90"),
                command=self.prompt_elevate,
            )
            elevate_btn.grid(row=1, column=0, pady=(6, 0), sticky="ew")

        nav_items = (
            ("dashboard", "Dashboard"),
            ("scanner", "Security Scanner"),
            ("optimizer", "PC Optimizer"),
            ("debloat", "Telemetry & Debloat"),
        )
        for idx, (key, label) in enumerate(nav_items, start=3):
            btn = ctk.CTkButton(
                sidebar,
                text=label,
                height=38,
                anchor="w",
                corner_radius=8,
                command=lambda k=key: self.select_tab(k),
            )
            btn.grid(row=idx, column=0, padx=16, pady=4, sticky="ew")
            self._nav_buttons[key] = btn

        theme_label = ctk.CTkLabel(
            sidebar,
            text="Theme",
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        theme_label.grid(row=8, column=0, padx=20, pady=(8, 2), sticky="w")

        self.theme_menu = ctk.CTkOptionMenu(
            sidebar,
            values=["Dark", "Light", "System"],
            command=self._on_theme_change,
        )
        self.theme_menu.set("Dark")
        self.theme_menu.grid(row=9, column=0, padx=16, pady=(0, 18), sticky="ew")

    def _build_content_area(self) -> None:
        from pywinguard.ui.tab_dashboard import DashboardTab
        from pywinguard.ui.tab_debloat import DebloatTab
        from pywinguard.ui.tab_optimizer import OptimizerTab
        from pywinguard.ui.tab_scanner import ScannerTab

        container = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        container.grid(row=0, column=1, sticky="nsew", padx=12, pady=(12, 6))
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

    def _build_status_bar(self) -> None:
        bar = ctk.CTkFrame(self, height=44, corner_radius=0)
        bar.grid(row=1, column=0, columnspan=2, sticky="ew")
        bar.grid_columnconfigure(0, weight=1)

        self.status_label = ctk.CTkLabel(
            bar,
            text="Ready",
            anchor="w",
            font=ctk.CTkFont(size=12),
        )
        self.status_label.grid(row=0, column=0, padx=(16, 12), pady=8, sticky="ew")

        self.progress_bar = ctk.CTkProgressBar(bar, width=220, mode="determinate")
        self.progress_bar.set(0.0)
        self.progress_bar.grid(row=0, column=1, padx=(0, 12), pady=8)

        self.cancel_button = ctk.CTkButton(
            bar,
            text="Cancel",
            width=90,
            height=28,
            state="disabled",
            fg_color="#DC2626",
            hover_color="#B91C1C",
            command=self.cancel_active_tasks,
        )
        self.cancel_button.grid(row=0, column=2, padx=(0, 16), pady=8)

    def _on_theme_change(self, mode: str) -> None:
        ctk.set_appearance_mode(mode)

    def select_tab(self, key: str) -> None:
        """Show the selected tab and highlight its sidebar navigation button."""
        if key not in self._tabs:
            return
        self._tabs[key].tkraise()
        for nav_key, btn in self._nav_buttons.items():
            if nav_key == key:
                btn.configure(
                    fg_color=("#1D4ED8", "#2563EB"),
                    text_color="white",
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    text_color=("gray15", "gray85"),
                )

    def prompt_elevate(self) -> bool:
        """Ask the user to relaunch PyWinGuard with UAC Administrator elevation."""
        if is_admin():
            messagebox.showinfo(
                "Already Elevated", "PyWinGuard is already running as Administrator."
            )
            return True

        confirmed = messagebox.askyesno(
            "Administrator Elevation",
            "Restart PyWinGuard as Administrator to perform system-wide changes?",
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
        """Update the bottom status bar text."""
        self.status_label.configure(text=message)

    def run_background_task(
        self,
        label: str,
        fn: Callable[..., Any],
        *args: Any,
        on_complete: Callable[[Any, bool], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
        **kwargs: Any,
    ) -> TaskHandle | None:
        """Submit ``fn`` to the shared BackgroundTaskRunner without blocking the UI."""
        try:
            handle = self.services.task_runner.submit(fn, *args, **kwargs)
        except RuntimeError as exc:
            messagebox.showerror("Task Runner Unavailable", str(exc))
            return None

        self._active_tasks[handle.task_id] = (label, on_complete, on_error)
        self.status_label.configure(text=f"Running: {label}...")
        self.cancel_button.configure(state="normal")
        if not self._indeterminate_running:
            self.progress_bar.configure(mode="indeterminate")
            self.progress_bar.start()
            self._indeterminate_running = True
        return handle

    def cancel_active_tasks(self) -> None:
        """Request cooperative cancellation for all currently running tasks."""
        if not self._active_tasks:
            return
        self.services.task_runner.cancel_all()
        self.status_label.configure(text="Cancelling active task...")
        self.cancel_button.configure(state="disabled")

    def _finish_progress_indicator(self, status_text: str) -> None:
        if self._indeterminate_running:
            self.progress_bar.stop()
            self._indeterminate_running = False
        self.progress_bar.configure(mode="determinate")
        self.progress_bar.set(0.0)
        self.cancel_button.configure(state="disabled")
        self.status_label.configure(text=status_text)

    def _poll_task_events(self) -> None:
        if self._closing:
            return

        for event in self.services.task_runner.poll_events():
            if isinstance(event, TaskProgressEvent):
                self.status_label.configure(text=event.message)
                if event.total > 0:
                    if self._indeterminate_running:
                        self.progress_bar.stop()
                        self._indeterminate_running = False
                    self.progress_bar.configure(mode="determinate")
                    fraction = min(max(event.current / event.total, 0.0), 1.0)
                    self.progress_bar.set(fraction)
            elif isinstance(event, TaskCompletedEvent):
                task_meta = self._active_tasks.pop(event.task_id, None)
                label = task_meta[0] if task_meta else "Task"
                if not self._active_tasks:
                    msg = f"{label} cancelled." if event.cancelled else f"{label} complete."
                    self._finish_progress_indicator(msg)
                if task_meta and task_meta[1] is not None:
                    task_meta[1](event.result, event.cancelled)
            elif isinstance(event, TaskFailedEvent):
                task_meta = self._active_tasks.pop(event.task_id, None)
                label = task_meta[0] if task_meta else "Task"
                if not self._active_tasks:
                    self._finish_progress_indicator(f"{label} failed: {event.error}")
                if task_meta and task_meta[2] is not None:
                    task_meta[2](event.error)
                else:
                    messagebox.showerror(f"{label} Error", str(event.error))

        self._poll_after_id = self.after(100, self._poll_task_events)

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
