"""Dashboard tab: live CPU/RAM monitor, top 10 processes, and quick actions."""

from __future__ import annotations

import contextlib
from tkinter import messagebox
from typing import TYPE_CHECKING

import customtkinter as ctk

from pywinguard.optimizer.cleaner import CleanupResult
from pywinguard.optimizer.memory import (
    MemoryTrimResult,
    ProcessMemoryInfo,
    ProtectedProcessError,
    get_system_snapshot,
    terminate_process,
    trim_working_sets,
)
from pywinguard.scanner.rule_engine import Finding
from pywinguard.ui.app import format_bytes

if TYPE_CHECKING:
    from pywinguard.ui.app import PyWinGuardApp

_TOP_PROCESS_ROWS = 10
_REFRESH_INTERVAL_MS = 2000


class DashboardTab(ctk.CTkFrame):
    """Live system monitor, protected process list, and one-click quick actions."""

    def __init__(self, master: ctk.CTkBaseClass, *, app: PyWinGuardApp) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app
        self._refresh_after_id: str | None = None
        self._stopped = False
        self._row_widgets: list[
            tuple[
                ctk.CTkFrame,
                ctk.CTkLabel,
                ctk.CTkLabel,
                ctk.CTkLabel,
                ctk.CTkLabel,
                ctk.CTkButton,
            ]
        ] = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        self._build_header()
        self._build_stat_cards()
        self._build_quick_actions()
        self._build_process_table()
        self.refresh_snapshot()
        self._schedule_refresh()

    def _build_header(self) -> None:
        header = ctk.CTkLabel(
            self,
            text="System Dashboard",
            font=ctk.CTkFont(size=22, weight="bold"),
        )
        header.grid(row=0, column=0, padx=8, pady=(4, 10), sticky="w")

    def _build_stat_cards(self) -> None:
        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.grid(row=1, column=0, padx=8, pady=(0, 12), sticky="ew")
        cards.grid_columnconfigure((0, 1), weight=1)

        cpu_card = ctk.CTkFrame(cards, corner_radius=10)
        cpu_card.grid(row=0, column=0, padx=(0, 8), sticky="ew")
        cpu_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            cpu_card,
            text="CPU Usage",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=("gray40", "gray70"),
        ).grid(row=0, column=0, padx=16, pady=(12, 2), sticky="w")

        self.cpu_value_label = ctk.CTkLabel(
            cpu_card,
            text="-- %",
            font=ctk.CTkFont(size=26, weight="bold"),
        )
        self.cpu_value_label.grid(row=1, column=0, padx=16, pady=(0, 8), sticky="w")

        self.cpu_bar = ctk.CTkProgressBar(cpu_card)
        self.cpu_bar.set(0.0)
        self.cpu_bar.grid(row=2, column=0, padx=16, pady=(0, 14), sticky="ew")

        ram_card = ctk.CTkFrame(cards, corner_radius=10)
        ram_card.grid(row=0, column=1, padx=(8, 0), sticky="ew")
        ram_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            ram_card,
            text="Memory Usage",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=("gray40", "gray70"),
        ).grid(row=0, column=0, padx=16, pady=(12, 2), sticky="w")

        self.ram_value_label = ctk.CTkLabel(
            ram_card,
            text="-- / -- GB (--%)",
            font=ctk.CTkFont(size=22, weight="bold"),
        )
        self.ram_value_label.grid(row=1, column=0, padx=16, pady=(0, 8), sticky="w")

        self.ram_bar = ctk.CTkProgressBar(ram_card)
        self.ram_bar.set(0.0)
        self.ram_bar.grid(row=2, column=0, padx=16, pady=(0, 14), sticky="ew")

    def _build_quick_actions(self) -> None:
        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=2, column=0, padx=8, pady=(0, 12), sticky="ew")
        actions.grid_columnconfigure((0, 1, 2), weight=1)

        scan_card = ctk.CTkFrame(actions, corner_radius=10)
        scan_card.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        ctk.CTkLabel(
            scan_card,
            text="PC Threat Check",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=14, pady=(12, 2))
        ctk.CTkLabel(
            scan_card,
            text="Read-only scan of Startup, Scheduled Tasks & Runners.",
            font=ctk.CTkFont(size=11),
            text_color=("gray40", "gray70"),
            wraplength=240,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 10))
        ctk.CTkButton(
            scan_card,
            text="Quick PC Persistence Scan",
            command=self._on_quick_persistence_scan,
        ).pack(fill="x", padx=14, pady=(0, 12))

        ram_card = ctk.CTkFrame(actions, corner_radius=10)
        ram_card.grid(row=0, column=1, padx=6, sticky="ew")
        ctk.CTkLabel(
            ram_card,
            text="RAM Working Set Trim",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=14, pady=(12, 2))
        ctk.CTkLabel(
            ram_card,
            text="Safely release unused working-set RAM via Windows API.",
            font=ctk.CTkFont(size=11),
            text_color=("gray40", "gray70"),
            wraplength=240,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 10))
        ctk.CTkButton(
            ram_card,
            text="Trim RAM Now",
            command=self._on_trim_ram,
        ).pack(fill="x", padx=14, pady=(0, 12))

        clean_card = ctk.CTkFrame(actions, corner_radius=10)
        clean_card.grid(row=0, column=2, padx=(6, 0), sticky="ew")
        ctk.CTkLabel(
            clean_card,
            text="Safe Temp & Dev Cleanup",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=14, pady=(12, 2))
        ctk.CTkLabel(
            clean_card,
            text="Direct cleanup of %TEMP% and npm/yarn/pip caches.",
            font=ctk.CTkFont(size=11),
            text_color=("gray40", "gray70"),
            wraplength=240,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 10))
        ctk.CTkButton(
            clean_card,
            text="Quick Safe Cleanup",
            command=self._on_quick_cleanup,
        ).pack(fill="x", padx=14, pady=(0, 12))

    def _build_process_table(self) -> None:
        wrapper = ctk.CTkFrame(self, corner_radius=10)
        wrapper.grid(row=3, column=0, padx=8, pady=(0, 8), sticky="nsew")
        wrapper.grid_columnconfigure(0, weight=1)
        wrapper.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            wrapper,
            text="Top 10 Memory-Consuming Processes",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(10, 6), sticky="w")

        header_row = ctk.CTkFrame(wrapper, fg_color=("gray82", "gray22"), height=30)
        header_row.grid(row=1, column=0, padx=14, sticky="ew")
        header_row.grid_columnconfigure(1, weight=1)
        for col, (text, width) in enumerate(
            [
                ("PID", 75),
                ("Process Name", 260),
                ("Memory (MB)", 110),
                ("CPU %", 80),
                ("Action", 110),
            ]
        ):
            lbl = ctk.CTkLabel(
                header_row,
                text=text,
                width=width,
                anchor="w" if col < 2 else "e",
                font=ctk.CTkFont(size=12, weight="bold"),
            )
            lbl.grid(row=0, column=col, padx=8, pady=4, sticky="ew" if col == 1 else "")

        self.process_scroll = ctk.CTkScrollableFrame(wrapper, fg_color="transparent")
        self.process_scroll.grid(row=2, column=0, padx=10, pady=(4, 10), sticky="nsew")
        self.process_scroll.grid_columnconfigure(0, weight=1)

        for row_idx in range(_TOP_PROCESS_ROWS):
            row = ctk.CTkFrame(self.process_scroll, height=34)
            row.grid(row=row_idx, column=0, pady=2, sticky="ew")
            row.grid_columnconfigure(1, weight=1)

            pid_lbl = ctk.CTkLabel(row, text="-", width=75, anchor="w")
            name_lbl = ctk.CTkLabel(row, text="-", anchor="w")
            mem_lbl = ctk.CTkLabel(row, text="-", width=110, anchor="e")
            cpu_lbl = ctk.CTkLabel(row, text="-", width=80, anchor="e")
            end_btn = ctk.CTkButton(row, text="End Process", width=105, height=26)

            pid_lbl.grid(row=0, column=0, padx=8, pady=4, sticky="w")
            name_lbl.grid(row=0, column=1, padx=8, pady=4, sticky="ew")
            mem_lbl.grid(row=0, column=2, padx=8, pady=4, sticky="e")
            cpu_lbl.grid(row=0, column=3, padx=8, pady=4, sticky="e")
            end_btn.grid(row=0, column=4, padx=8, pady=4, sticky="e")

            self._row_widgets.append((row, pid_lbl, name_lbl, mem_lbl, cpu_lbl, end_btn))

    def refresh_snapshot(self) -> None:
        """Fetch current CPU/RAM stats and top processes and update dashboard widgets."""
        if self._stopped:
            return
        snap = get_system_snapshot(top_n=_TOP_PROCESS_ROWS)
        self.cpu_value_label.configure(text=f"{snap.cpu_percent:.1f}%")
        self.cpu_bar.set(min(max(snap.cpu_percent / 100.0, 0.0), 1.0))

        self.ram_value_label.configure(
            text=f"{snap.ram_used_gb:.2f} / {snap.ram_total_gb:.2f} GB ({snap.ram_percent:.1f}%)"
        )
        self.ram_bar.set(min(max(snap.ram_percent / 100.0, 0.0), 1.0))

        for idx, widgets in enumerate(self._row_widgets):
            row, pid_lbl, name_lbl, mem_lbl, cpu_lbl, end_btn = widgets
            if idx < len(snap.top_processes):
                proc: ProcessMemoryInfo = snap.top_processes[idx]
                pid_lbl.configure(text=str(proc.pid))
                name_lbl.configure(text=proc.name)
                mem_lbl.configure(text=f"{proc.memory_mb:.1f} MB")
                cpu_lbl.configure(text=f"{proc.cpu_percent:.1f}%")
                if proc.protected:
                    end_btn.configure(
                        text="Protected",
                        state="disabled",
                        fg_color=("gray70", "gray30"),
                        command=lambda p=proc: self._on_end_process(p),
                    )
                else:
                    end_btn.configure(
                        text="End Process",
                        state="normal",
                        fg_color="#DC2626",
                        hover_color="#B91C1C",
                        command=lambda p=proc: self._on_end_process(p),
                    )
                row.grid()
            else:
                row.grid_remove()

    def _schedule_refresh(self) -> None:
        if self._stopped:
            return
        self._refresh_after_id = self.after(_REFRESH_INTERVAL_MS, self._refresh_tick)

    def _refresh_tick(self) -> None:
        if self._stopped:
            return
        self.refresh_snapshot()
        self._schedule_refresh()

    def stop_polling(self) -> None:
        """Cancel the periodic 2-second system monitor refresh timer."""
        self._stopped = True
        if self._refresh_after_id is not None:
            with contextlib.suppress(Exception):
                self.after_cancel(self._refresh_after_id)
            self._refresh_after_id = None

    def _on_end_process(self, proc: ProcessMemoryInfo) -> None:
        if not messagebox.askyesno(
            "Confirm End Process",
            f"Terminate '{proc.name}' (PID {proc.pid})?",
        ):
            return
        try:
            res = terminate_process(proc.pid)
        except ProtectedProcessError as exc:
            messagebox.showwarning("Protected Process", str(exc))
            return

        if res.success:
            self.app.set_status(res.message)
        else:
            messagebox.showwarning("Unable to End Process", res.message)
        self.refresh_snapshot()

    def _on_quick_persistence_scan(self) -> None:
        def _done(findings: list[Finding], cancelled: bool) -> None:
            if cancelled:
                return
            self.app.scanner_tab.display_findings(findings, source_label="Quick Persistence Scan")
            self.app.select_tab("scanner")

        self.app.run_background_task(
            "Quick PC Persistence Scan",
            self.app.services.local_scanner.scan_persistence,
            on_complete=_done,
        )

    def _on_trim_ram(self) -> None:
        def _done(result: MemoryTrimResult, cancelled: bool) -> None:
            if cancelled:
                return
            self.refresh_snapshot()
            if not result.supported:
                messagebox.showinfo(
                    "Memory Trim Unavailable",
                    "Windows working-set trimming is only supported on Windows.",
                )
                return
            messagebox.showinfo(
                "RAM Trimmed",
                f"Trimmed {result.trimmed_processes} processes.\n"
                f"Estimated reclaimed working set: {result.reclaimed_mb:.2f} MB.",
            )

        self.app.run_background_task(
            "RAM Working-Set Trim",
            trim_working_sets,
            on_complete=_done,
        )

    def _on_quick_cleanup(self) -> None:
        def _done(result: CleanupResult, cancelled: bool) -> None:
            if cancelled:
                return
            messagebox.showinfo(
                "Quick Cleanup Complete",
                f"Freed {format_bytes(result.freed_bytes)} "
                f"({result.deleted_files} files deleted, {result.skipped_locked} locked skipped).",
            )

        self.app.run_background_task(
            "Quick Safe Cleanup",
            self.app.services.cleanup_manager.run_cleanup,
            None,
            on_complete=_done,
        )
