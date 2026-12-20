"""Overview tab: cozy sage hero card, 4 quick-action cards, and airy top processes."""

from __future__ import annotations

import contextlib
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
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
from pywinguard.scanner.local_scanner import LocalScanResult
from pywinguard.scanner.rule_engine import Finding
from pywinguard.ui.app import format_bytes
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
    from pywinguard.ui.app import PyWinGuardApp

_TOP_PROCESS_ROWS = 8
_REFRESH_INTERVAL_MS = 2000


class DashboardTab(ctk.CTkFrame):
    """Calm overview screen with sage system-health hero, 4 action cards, and top processes."""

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
                ctk.CTkLabel,
                ctk.CTkButton,
            ]
        ] = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_hero_card()
        self._build_action_cards()
        self._build_process_table()
        self.refresh_snapshot()
        self._schedule_refresh()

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
            text="-- GB Free RAM",
            font=font_hero(),
            text_color=COLOR_TEXT,
        )
        self.hero_ram_label.pack(anchor="w", pady=(2, 2))

        self.hero_metrics_label = ctk.CTkLabel(
            left,
            text="CPU --%  ·  RAM --%  ·  Disk Free -- GB",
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
                "Repos & persistence",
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

            pid_lbl = ctk.CTkLabel(
                row, text="-", width=72, anchor="w", font=font_small(), text_color=COLOR_TEXT_MUTED
            )
            name_lbl = ctk.CTkLabel(
                row, text="-", anchor="w", font=font_body(bold=True), text_color=COLOR_TEXT
            )
            mem_lbl = ctk.CTkLabel(
                row, text="-", width=105, anchor="e", font=font_body(), text_color=COLOR_TEXT
            )
            cpu_lbl = ctk.CTkLabel(
                row, text="-", width=72, anchor="e", font=font_small(), text_color=COLOR_TEXT_MUTED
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
            )

            pid_lbl.grid(row=0, column=0, padx=10, pady=6, sticky="w")
            name_lbl.grid(row=0, column=1, padx=10, pady=6, sticky="ew")
            mem_lbl.grid(row=0, column=2, padx=10, pady=6, sticky="e")
            cpu_lbl.grid(row=0, column=3, padx=10, pady=6, sticky="e")
            protected_lbl.grid(row=0, column=4, padx=10, pady=6, sticky="e")
            end_btn.grid(row=0, column=4, padx=10, pady=6, sticky="e")

            self._row_widgets.append(
                (row, pid_lbl, name_lbl, mem_lbl, cpu_lbl, protected_lbl, end_btn)
            )

    def refresh_snapshot(self) -> None:
        """Fetch live CPU/RAM/Disk stats and top processes and update Overview."""
        if self._stopped:
            return
        snap = get_system_snapshot(top_n=_TOP_PROCESS_ROWS)
        self.hero_ram_label.configure(text=f"{snap.ram_free_gb:.1f} GB Free RAM")
        self.hero_metrics_label.configure(
            text=(
                f"CPU {snap.cpu_percent:.0f}%  ·  "
                f"RAM {snap.ram_percent:.0f}% of {snap.ram_total_gb:.1f} GB  ·  "
                f"Disk Free {snap.disk_free_gb:.0f} GB"
            )
        )

        for idx, widgets in enumerate(self._row_widgets):
            row, pid_lbl, name_lbl, mem_lbl, cpu_lbl, protected_lbl, end_btn = widgets
            if idx < len(snap.top_processes):
                proc: ProcessMemoryInfo = snap.top_processes[idx]
                pid_lbl.configure(text=str(proc.pid))
                name_lbl.configure(text=proc.name)
                mem_lbl.configure(text=f"{proc.memory_mb:.0f} MB")
                cpu_lbl.configure(text=f"{proc.cpu_percent:.1f}%")
                if proc.protected:
                    end_btn.grid_remove()
                    protected_lbl.grid()
                else:
                    protected_lbl.grid_remove()
                    end_btn.configure(command=lambda p=proc: self._on_end_process(p))
                    end_btn.grid()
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

    def _on_smart_scan(self) -> None:
        def _done(result: LocalScanResult, cancelled: bool) -> None:
            if cancelled:
                return
            label = f"Smart Scan ({result.scanned_files} files)"
            self.app.scanner_tab.display_findings(
                result.findings,
                source_label=label,
                errors=result.errors,
            )
            self.app.select_tab("scanner")

        self.app.run_background_task(
            "Smart Security Scan",
            self.app.services.local_scanner.scan_directories,
            [Path.cwd()],
            include_git_history=True,
            include_persistence=True,
            on_complete=_done,
        )

    def _on_quick_persistence_scan(self) -> None:
        def _done(findings: list[Finding], cancelled: bool) -> None:
            if cancelled:
                return
            self.app.scanner_tab.display_findings(findings, source_label="Persistence Scan")
            self.app.select_tab("scanner")

        self.app.run_background_task(
            "Persistence Scan",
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
                f"Trimmed {result.trimmed_processes} process(es).\n"
                f"Reclaimed ~{result.reclaimed_mb:.1f} MB.",
            )

        self.app.run_background_task(
            "RAM Trim",
            trim_working_sets,
            on_complete=_done,
        )

    def _on_quick_cleanup(self) -> None:
        def _done(result: CleanupResult, cancelled: bool) -> None:
            if cancelled:
                return
            messagebox.showinfo(
                "Cleanup Complete",
                f"Freed {format_bytes(result.freed_bytes)} "
                f"({result.deleted_files} deleted, {result.skipped_locked} locked skipped).",
            )

        self.app.run_background_task(
            "Safe Cleanup",
            self.app.services.cleanup_manager.run_cleanup,
            None,
            on_complete=_done,
        )

    def _on_open_startup(self) -> None:
        self.app.select_tab("optimizer")
