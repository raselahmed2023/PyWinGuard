"""Overview tab: cozy sage hero card, 4 quick-action cards, and airy top processes."""

from __future__ import annotations

import contextlib
import threading
import tkinter as tk
from collections.abc import Callable
from dataclasses import dataclass
from tkinter import messagebox
from typing import TYPE_CHECKING

import customtkinter as ctk

from pywinguard.optimizer.cleaner import CleanupResult
from pywinguard.optimizer.memory import (
    MemoryTrimResult,
    ProcessMemoryInfo,
    SystemSnapshot,
    TerminateResult,
    get_system_snapshot,
    terminate_process,
    trim_working_sets,
)
from pywinguard.scanner.local_scanner import LocalScanResult
from pywinguard.ui.app import format_bytes
from pywinguard.ui.tab_optimizer import confirm_cleanup
from pywinguard.ui.theme import (
    BORDER_WIDTH,
    COLOR_ACCENT,
    COLOR_ACCENT_HOVER,
    COLOR_ACCENT_TEXT,
    COLOR_BORDER,
    COLOR_DANGER_GHOST_HOVER,
    COLOR_HERO_ACCENT_SOFT,
    COLOR_HERO_BG,
    COLOR_HERO_BORDER,
    COLOR_PILL_HOVER,
    COLOR_SURFACE,
    COLOR_SURFACE_SUBTLE,
    COLOR_TEXT,
    COLOR_TEXT_MUTED,
    PAD_CARD,
    PAD_GAP,
    RADIUS_CARD,
    RADIUS_CONTROL,
    font_body,
    font_heading,
    font_hero,
    font_small,
    pick_color,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pywinguard.ui.app import PyWinGuardApp

_TOP_PROCESS_ROWS = 8
_REFRESH_INTERVAL_MS = 2000
_SNAPSHOT_POLL_MS = 100


@dataclass(slots=True)
class _ProcessRow:
    """Widgets of one table row plus what they currently show.

    Reconfiguring a CustomTkinter widget redraws it, which costs tens of milliseconds. Cell
    text therefore goes through ``StringVar`` and widgets change only when they have to.
    """

    frame: ctk.CTkFrame
    cells: tuple[tk.StringVar, ...]
    protected_label: ctk.CTkLabel
    end_button: ctk.CTkButton
    process: ProcessMemoryInfo | None = None
    visible: bool = True
    shows_end_button: bool | None = None


class DashboardTab(ctk.CTkFrame):
    """Calm overview screen with sage system-health hero, 4 action cards, and top processes."""

    def __init__(self, master: ctk.CTkBaseClass, *, app: PyWinGuardApp) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app
        self._refresh_after_id: str | None = None
        self._stopped = False
        self._snapshot_thread: threading.Thread | None = None
        self._snapshot: SystemSnapshot | None = None
        self._rows: list[_ProcessRow] = []
        self._hero_ram_text = tk.StringVar(self, "-- GB Free RAM")
        self._hero_metrics_text = tk.StringVar(self, "CPU --%  ·  RAM --%  ·  Disk Free -- GB")

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_hero_card()
        self._build_action_cards()
        self._build_process_table()
        self.refresh_snapshot()

    def _build_hero_card(self) -> None:
        hero = ctk.CTkFrame(
            self,
            corner_radius=RADIUS_CARD,
            fg_color=COLOR_HERO_BG,
            border_width=BORDER_WIDTH,
            border_color=COLOR_HERO_BORDER,
        )
        hero.grid(row=0, column=0, pady=(0, PAD_GAP), sticky="ew")
        hero.grid_columnconfigure(0, weight=1)

        left = ctk.CTkFrame(hero, fg_color="transparent")
        left.grid(row=0, column=0, padx=(24, 12), pady=20, sticky="w")

        ctk.CTkLabel(
            left,
            text="SYSTEM HEALTH · LIVE",
            font=font_small(bold=True),
            text_color=COLOR_ACCENT,
        ).pack(anchor="w")

        self.hero_ram_label = ctk.CTkLabel(
            left,
            textvariable=self._hero_ram_text,
            font=font_hero(),
            text_color=COLOR_TEXT,
        )
        self.hero_ram_label.pack(anchor="w", pady=(2, 2))

        self.hero_metrics_label = ctk.CTkLabel(
            left,
            textvariable=self._hero_metrics_text,
            font=font_body(),
            text_color=COLOR_TEXT_MUTED,
        )
        self.hero_metrics_label.pack(anchor="w", pady=(0, 14))

        ctk.CTkButton(
            left,
            text="Start Smart Scan",
            height=36,
            width=164,
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            text_color=COLOR_ACCENT_TEXT,
            font=font_body(bold=True),
            command=self._on_smart_scan,
        ).pack(anchor="w")

        self.hero_canvas = tk.Canvas(
            hero,
            width=230,
            height=134,
            highlightthickness=0,
            bd=0,
        )
        self.hero_canvas.grid(row=0, column=1, padx=(12, 24), pady=16, sticky="e")
        self.redraw_hero_illustration()

    def redraw_hero_illustration(self) -> None:
        """Render a calm, minimalist vector-style sage botanical/shield scene."""
        if not hasattr(self, "hero_canvas"):
            return
        canvas = self.hero_canvas
        mode = self.app.appearance_mode
        bg = pick_color(COLOR_HERO_BG, mode)
        soft_circle = pick_color(COLOR_HERO_ACCENT_SOFT, mode)
        card_fill = pick_color(COLOR_SURFACE, mode)
        card_border = pick_color(COLOR_HERO_BORDER, mode)
        accent = pick_color(COLOR_ACCENT, mode)
        muted = pick_color(COLOR_TEXT_MUTED, mode)

        canvas.configure(bg=bg)
        canvas.delete("all")

        # Soft organic sage backdrop blobs
        canvas.create_oval(22, 18, 136, 132, fill=soft_circle, outline="")
        canvas.create_oval(118, 8, 214, 104, fill=soft_circle, outline="")

        # Minimal floating card silhouette
        canvas.create_rectangle(48, 24, 182, 108, fill=card_fill, outline=card_border, width=1.5)
        # Subtle window dots
        canvas.create_oval(60, 34, 66, 40, fill=soft_circle, outline="")
        canvas.create_oval(70, 34, 76, 40, fill=soft_circle, outline="")
        canvas.create_oval(80, 34, 86, 40, fill=soft_circle, outline="")

        # Minimal status bars inside card
        canvas.create_rectangle(60, 52, 128, 58, fill=soft_circle, outline="")
        canvas.create_rectangle(60, 66, 114, 72, fill=soft_circle, outline="")
        canvas.create_rectangle(60, 80, 100, 86, fill=muted, outline="")

        # Minimal forest-green shield / calm check badge
        canvas.create_oval(138, 54, 198, 114, fill=accent, outline="")
        canvas.create_line(
            156,
            85,
            165,
            94,
            182,
            74,
            fill=card_fill,
            width=3.2,
            capstyle="round",
            joinstyle="round",
        )

    def _build_action_cards(self) -> None:
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.grid(row=1, column=0, pady=(0, PAD_GAP), sticky="ew")
        row.grid_columnconfigure((0, 1, 2, 3), weight=1)

        cards: tuple[tuple[str, str, str, str, Callable[[], None]], ...] = (
            (
                "◈",
                "Threat Scan",
                "Startup, tasks & runners",
                "Run Scan",
                self._on_quick_persistence_scan,
            ),
            ("◎", "RAM Trim", "Free idle memory", "Trim Now", self._on_trim_ram),
            ("✦", "Temp & Dev Cache", "Clean safe caches", "Clean Now", self._on_quick_cleanup),
            ("▷", "Startup Apps", "Manage boot items", "Open List", self._on_open_startup),
        )

        for col, (icon, title, subtitle, btn_label, handler) in enumerate(cards):
            pad_left = 0 if col == 0 else 6
            pad_right = 0 if col == 3 else 6
            card = ctk.CTkFrame(
                row,
                corner_radius=RADIUS_CARD,
                fg_color=COLOR_SURFACE,
                border_width=BORDER_WIDTH,
                border_color=COLOR_BORDER,
            )
            card.grid(row=0, column=col, padx=(pad_left, pad_right), sticky="nsew")
            card.grid_columnconfigure(0, weight=1)

            top_line = ctk.CTkFrame(card, fg_color="transparent")
            top_line.grid(row=0, column=0, padx=PAD_CARD, pady=(14, 6), sticky="ew")

            ctk.CTkLabel(
                top_line,
                text=icon,
                width=28,
                height=28,
                corner_radius=8,
                fg_color=COLOR_HERO_BG,
                text_color=COLOR_ACCENT,
                font=font_body(bold=True),
            ).pack(side="left", padx=(0, 8))

            ctk.CTkLabel(
                top_line,
                text=title,
                font=font_heading(),
                text_color=COLOR_TEXT,
                anchor="w",
            ).pack(side="left", fill="x")

            ctk.CTkLabel(
                card,
                text=subtitle,
                font=font_small(),
                text_color=COLOR_TEXT_MUTED,
                anchor="w",
            ).grid(row=1, column=0, padx=PAD_CARD, pady=(0, 10), sticky="ew")

            ctk.CTkButton(
                card,
                text=btn_label,
                height=30,
                corner_radius=RADIUS_CONTROL,
                border_width=BORDER_WIDTH,
                border_color=COLOR_BORDER,
                fg_color="transparent",
                hover_color=COLOR_PILL_HOVER,
                text_color=COLOR_TEXT,
                font=font_small(bold=True),
                command=handler,
            ).grid(row=2, column=0, padx=PAD_CARD, pady=(0, 14), sticky="ew")

    def _build_process_table(self) -> None:
        wrapper = ctk.CTkFrame(
            self,
            corner_radius=RADIUS_CARD,
            fg_color=COLOR_SURFACE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        wrapper.grid(row=2, column=0, sticky="nsew")
        wrapper.grid_columnconfigure(0, weight=1)
        wrapper.grid_rowconfigure(2, weight=1)

        title_bar = ctk.CTkFrame(wrapper, fg_color="transparent")
        title_bar.grid(row=0, column=0, padx=18, pady=(14, 6), sticky="ew")
        title_bar.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            title_bar,
            text="Top Processes",
            font=font_heading(),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            title_bar,
            text="Ranked by memory · Critical Windows processes protected",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        ).grid(row=0, column=1, sticky="e")

        header_row = ctk.CTkFrame(
            wrapper,
            fg_color=COLOR_SURFACE_SUBTLE,
            corner_radius=8,
            height=30,
        )
        header_row.grid(row=1, column=0, padx=16, pady=(0, 4), sticky="ew")
        header_row.grid_columnconfigure(1, weight=1)

        for col, (text, width) in enumerate(
            [("PID", 72), ("Process", 240), ("Memory", 105), ("CPU", 72), ("", 88)]
        ):
            ctk.CTkLabel(
                header_row,
                text=text,
                width=width,
                anchor="w" if col < 2 else "e",
                font=font_small(bold=True),
                text_color=COLOR_TEXT_MUTED,
            ).grid(row=0, column=col, padx=10, pady=5, sticky="ew" if col == 1 else "")

        self.process_scroll = ctk.CTkScrollableFrame(wrapper, fg_color="transparent")
        self.process_scroll.grid(row=2, column=0, padx=12, pady=(0, 10), sticky="nsew")
        self.process_scroll.grid_columnconfigure(0, weight=1)

        for row_idx in range(_TOP_PROCESS_ROWS):
            row = ctk.CTkFrame(
                self.process_scroll,
                fg_color="transparent",
                height=38,
            )
            row.grid(row=row_idx, column=0, pady=2, sticky="ew")
            row.grid_columnconfigure(1, weight=1)

            cells = tuple(tk.StringVar(self, "-") for _ in range(4))
            pid_lbl = ctk.CTkLabel(
                row,
                textvariable=cells[0],
                width=72,
                anchor="w",
                font=font_small(),
                text_color=COLOR_TEXT_MUTED,
            )
            name_lbl = ctk.CTkLabel(
                row,
                textvariable=cells[1],
                anchor="w",
                font=font_body(bold=True),
                text_color=COLOR_TEXT,
            )
            mem_lbl = ctk.CTkLabel(
                row,
                textvariable=cells[2],
                width=105,
                anchor="e",
                font=font_body(),
                text_color=COLOR_TEXT,
            )
            cpu_lbl = ctk.CTkLabel(
                row,
                textvariable=cells[3],
                width=72,
                anchor="e",
                font=font_small(),
                text_color=COLOR_TEXT_MUTED,
            )
            protected_lbl = ctk.CTkLabel(
                row,
                text="Protected",
                width=74,
                anchor="e",
                font=font_small(),
                text_color=COLOR_TEXT_MUTED,
            )
            end_btn = ctk.CTkButton(
                row,
                text="End",
                width=68,
                height=26,
                corner_radius=8,
                border_width=BORDER_WIDTH,
                border_color=COLOR_BORDER,
                fg_color="transparent",
                hover_color=COLOR_DANGER_GHOST_HOVER,
                text_color=COLOR_TEXT_MUTED,
                font=font_small(bold=True),
                command=lambda index=row_idx: self._on_end_row(index),
            )

            pid_lbl.grid(row=0, column=0, padx=10, pady=6, sticky="w")
            name_lbl.grid(row=0, column=1, padx=10, pady=6, sticky="ew")
            mem_lbl.grid(row=0, column=2, padx=10, pady=6, sticky="e")
            cpu_lbl.grid(row=0, column=3, padx=10, pady=6, sticky="e")
            protected_lbl.grid(row=0, column=4, padx=10, pady=6, sticky="e")
            end_btn.grid(row=0, column=4, padx=10, pady=6, sticky="e")

            self._rows.append(_ProcessRow(row, cells, protected_lbl, end_btn))

    def refresh_snapshot(self) -> None:
        """Collect live system stats on a worker thread, then update the Overview.

        Listing every process can take over half a second, which would freeze the window.
        """
        if self._stopped or self._snapshot_thread is not None:
            return
        self._cancel_scheduled_refresh()
        self._snapshot = None
        self._snapshot_thread = threading.Thread(target=self._collect_snapshot, daemon=True)
        self._snapshot_thread.start()
        self._refresh_after_id = self.after(_SNAPSHOT_POLL_MS, self._finish_snapshot)

    def _collect_snapshot(self) -> None:
        # Runs off the UI thread, so it must not touch any widget.
        with contextlib.suppress(Exception):
            self._snapshot = get_system_snapshot(top_n=_TOP_PROCESS_ROWS)

    def _finish_snapshot(self) -> None:
        self._refresh_after_id = None
        if self._stopped or self._snapshot_thread is None:
            return
        if self._snapshot_thread.is_alive():
            self._refresh_after_id = self.after(_SNAPSHOT_POLL_MS, self._finish_snapshot)
            return
        self._snapshot_thread = None
        if self._snapshot is not None:
            self._show_snapshot(self._snapshot)
        self._refresh_after_id = self.after(_REFRESH_INTERVAL_MS, self.refresh_snapshot)

    def _show_snapshot(self, snap: SystemSnapshot) -> None:
        self._hero_ram_text.set(f"{snap.ram_free_gb:.1f} GB Free RAM")
        self._hero_metrics_text.set(
            f"CPU {snap.cpu_percent:.0f}%  ·  "
            f"RAM {snap.ram_percent:.0f}% of {snap.ram_total_gb:.1f} GB  ·  "
            f"Disk Free {snap.disk_free_gb:.0f} GB"
        )

        for idx, row in enumerate(self._rows):
            row.process = snap.top_processes[idx] if idx < len(snap.top_processes) else None
            if (row.process is not None) != row.visible:
                row.visible = row.process is not None
                if row.visible:
                    row.frame.grid()
                else:
                    row.frame.grid_remove()
            if row.process is None:
                continue

            proc = row.process
            texts = (
                str(proc.pid),
                proc.name,
                f"{proc.memory_mb:.0f} MB",
                f"{proc.cpu_percent:.1f}%",
            )
            for cell, text in zip(row.cells, texts, strict=True):
                if cell.get() != text:
                    cell.set(text)

            if row.shows_end_button is not (not proc.protected):
                row.shows_end_button = not proc.protected
                shown, hidden = row.end_button, row.protected_label
                if proc.protected:
                    shown, hidden = hidden, shown
                hidden.grid_remove()
                shown.grid()

    def _cancel_scheduled_refresh(self) -> None:
        if self._refresh_after_id is not None:
            with contextlib.suppress(Exception):
                self.after_cancel(self._refresh_after_id)
            self._refresh_after_id = None

    def stop_polling(self) -> None:
        """Cancel the periodic system monitor refresh timer."""
        self._stopped = True
        self._cancel_scheduled_refresh()

    def _on_end_row(self, index: int) -> None:
        process = self._rows[index].process
        if process is not None:
            self._on_end_process(process)

    def _on_end_process(self, proc: ProcessMemoryInfo) -> None:
        if not messagebox.askyesno(
            "Confirm End Process",
            f"Terminate '{proc.name}' (PID {proc.pid})?",
        ):
            return

        def _done(result: TerminateResult, _cancelled: bool) -> None:
            if result.success:
                self.app.set_status(result.message)
            else:
                messagebox.showwarning("Unable to End Process", result.message)
            self.refresh_snapshot()

        self.app.run_background_task(
            "End Process",
            terminate_process,
            proc.pid,
            expected_name=proc.name,
            on_complete=_done,
            on_error=lambda exc: messagebox.showwarning("Unable to End Process", str(exc)),
        )

    def _on_smart_scan(self) -> None:
        folder = self.app.scanner_tab.selected_folder()
        self._run_scan("Smart Scan", [folder] if folder is not None else [])

    def _on_quick_persistence_scan(self) -> None:
        self._run_scan("Persistence Scan", [])

    def _run_scan(self, label: str, folders: list[Path]) -> None:
        """Scan ``folders`` plus Windows persistence and show the outcome in the Scanner tab."""

        def _done(result: LocalScanResult, cancelled: bool) -> None:
            self.app.scanner_tab.display_findings(
                result.findings,
                source_label=f"{label} ({result.scanned_files} files)" if folders else label,
                errors=result.errors,
                cancelled=cancelled,
            )
            self.app.select_tab("scanner")

        self.app.run_background_task(
            label,
            self.app.services.local_scanner.scan_directories,
            folders,
            include_git_history=True,
            include_persistence=True,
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
                f"Trimmed {result.trimmed_processes} process(es).\n"
                f"Reclaimed ~{result.reclaimed_mb:.1f} MB.",
            )

        self.app.run_background_task(
            "RAM Trim",
            trim_working_sets,
            on_complete=_done,
        )

    def _on_quick_cleanup(self) -> None:
        targets = [
            target
            for target in self.app.services.cleanup_manager.available_targets()
            if target.default_enabled
        ]
        if not confirm_cleanup(targets):
            return

        def _done(result: CleanupResult, cancelled: bool) -> None:
            message = (
                f"Freed {format_bytes(result.freed_bytes)} "
                f"({result.deleted_files} deleted, {result.skipped_locked} locked skipped, "
                f"{result.skipped_recent} recent kept)."
            )
            if result.errors:
                message += f"\n\n{len(result.errors)} warning(s), first: {result.errors[0]}"
            messagebox.showinfo("Cleanup Cancelled" if cancelled else "Cleanup Complete", message)

        self.app.run_background_task(
            "Safe Cleanup",
            self.app.services.cleanup_manager.run_cleanup,
            [target.target_id for target in targets],
            on_complete=_done,
        )

    def _on_open_startup(self) -> None:
        self.app.select_tab("optimizer")
