"""Optimizer tab: cozy Safe Cleanup, Memory Trim, and Startup Apps manager."""

from __future__ import annotations

from collections.abc import Sequence
from tkinter import messagebox
from typing import TYPE_CHECKING

import customtkinter as ctk

from pywinguard.optimizer.cleaner import CleanupPreview, CleanupResult, CleanupTargetInfo
from pywinguard.optimizer.memory import MemoryTrimResult, trim_working_sets
from pywinguard.optimizer.startup import StartupEntry
from pywinguard.ui.app import format_bytes
from pywinguard.ui.theme import (
    BORDER_WIDTH,
    COLOR_ACCENT,
    COLOR_ACCENT_HOVER,
    COLOR_ACCENT_TEXT,
    COLOR_BORDER,
    COLOR_HERO_BG,
    COLOR_HERO_BORDER,
    COLOR_PILL_HOVER,
    COLOR_SURFACE,
    COLOR_SURFACE_SUBTLE,
    COLOR_TEXT,
    COLOR_TEXT_MUTED,
    COLOR_WARNING,
    COLOR_WARNING_SOFT,
    PAD_CARD,
    PAD_GAP,
    RADIUS_CARD,
    RADIUS_CONTROL,
    font_body,
    font_heading,
    font_mono,
    font_small,
)

if TYPE_CHECKING:
    from pywinguard.ui.app import PyWinGuardApp


def truncate_command(command: str, max_len: int = 72) -> str:
    """Shorten long startup command lines for clean display."""
    cleaned = " ".join(command.split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def confirm_cleanup(targets: Sequence[CleanupTargetInfo]) -> bool:
    """Ask before a cleanup, which deletes files without a backup."""
    names = "\n".join(f"  • {target.label}" for target in targets)
    return messagebox.askyesno(
        "Confirm Cleanup",
        f"Permanently delete the contents of:\n\n{names}\n\n"
        "Files in use and temp files from the last 24 hours are kept. This cannot be undone.",
    )


class OptimizerTab(ctk.CTkFrame):
    """Temp/browser/dev cache cleanup, RAM working-set trim, and Startup manager."""

    def __init__(self, master: ctk.CTkBaseClass, *, app: PyWinGuardApp) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app
        self._targets: list[CleanupTargetInfo] = []
        self._target_vars: dict[str, ctk.BooleanVar] = {}
        self._target_size_labels: dict[str, ctk.CTkLabel] = {}
        self._startup_switches: dict[str, ctk.CTkSwitch] = {}

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_cleanup_and_memory()
        self._build_startup_manager()
        self.refresh_startup_entries()

    def _build_cleanup_and_memory(self) -> None:
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, pady=(0, PAD_GAP), sticky="ew")
        top.grid_columnconfigure(0, weight=2)
        top.grid_columnconfigure(1, weight=1)

        # Safe Cleanup card
        clean_card = ctk.CTkFrame(
            top,
            corner_radius=RADIUS_CARD,
            fg_color=COLOR_SURFACE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        clean_card.grid(row=0, column=0, padx=(0, 6), sticky="nsew")
        clean_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            clean_card,
            text="Safe Cleanup",
            font=font_heading(),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, padx=PAD_CARD, pady=(14, 2), sticky="w")

        ctk.CTkLabel(
            clean_card,
            text="Direct delete for Temp, browser & dev caches",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        ).grid(row=1, column=0, padx=PAD_CARD, pady=(0, 8), sticky="w")

        targets_frame = ctk.CTkScrollableFrame(
            clean_card,
            height=155,
            fg_color=COLOR_SURFACE_SUBTLE,
            corner_radius=10,
        )
        targets_frame.grid(row=2, column=0, padx=PAD_CARD, pady=(0, 10), sticky="ew")
        targets_frame.grid_columnconfigure(0, weight=1)

        self._targets = self.app.services.cleanup_manager.available_targets()
        for idx, target in enumerate(self._targets):
            var = ctk.BooleanVar(value=target.default_enabled)
            self._target_vars[target.target_id] = var

            row = ctk.CTkFrame(targets_frame, fg_color="transparent")
            row.grid(row=idx, column=0, pady=2, sticky="ew")
            row.grid_columnconfigure(0, weight=1)

            ctk.CTkCheckBox(
                row,
                text=target.label,
                variable=var,
                font=font_small(),
                text_color=COLOR_TEXT,
                fg_color=COLOR_ACCENT,
                hover_color=COLOR_ACCENT_HOVER,
            ).grid(row=0, column=0, padx=6, sticky="w")

            size_lbl = ctk.CTkLabel(
                row,
                text="--",
                width=90,
                anchor="e",
                text_color=COLOR_TEXT_MUTED,
                font=font_small(),
            )
            size_lbl.grid(row=0, column=1, padx=8, sticky="e")
            self._target_size_labels[target.target_id] = size_lbl

        clean_actions = ctk.CTkFrame(clean_card, fg_color="transparent")
        clean_actions.grid(row=3, column=0, padx=PAD_CARD, pady=(0, 14), sticky="ew")
        clean_actions.grid_columnconfigure(2, weight=1)

        ctk.CTkButton(
            clean_actions,
            text="Preview",
            width=96,
            height=32,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self._on_preview_cleanup,
        ).grid(row=0, column=0, padx=(0, 8))

        ctk.CTkButton(
            clean_actions,
            text="Clean Selected",
            width=126,
            height=32,
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            text_color=COLOR_ACCENT_TEXT,
            font=font_small(bold=True),
            command=self._on_run_cleanup,
        ).grid(row=0, column=1, padx=(0, 12))

        self.cleanup_status_label = ctk.CTkLabel(
            clean_actions,
            text="Select targets to preview or clean.",
            anchor="w",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        )
        self.cleanup_status_label.grid(row=0, column=2, sticky="ew")

        # Memory Trim card
        mem_card = ctk.CTkFrame(
            top,
            corner_radius=RADIUS_CARD,
            fg_color=COLOR_HERO_BG,
            border_width=BORDER_WIDTH,
            border_color=COLOR_HERO_BORDER,
        )
        mem_card.grid(row=0, column=1, padx=(6, 0), sticky="nsew")
        mem_card.grid_columnconfigure(0, weight=1)
        mem_card.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            mem_card,
            text="Memory Trim",
            font=font_heading(),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, padx=PAD_CARD, pady=(14, 2), sticky="w")

        ctk.CTkLabel(
            mem_card,
            text="Release idle working-set RAM safely",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
            wraplength=240,
            justify="left",
        ).grid(row=1, column=0, padx=PAD_CARD, pady=(0, 14), sticky="w")

        self.memory_status_label = ctk.CTkLabel(
            mem_card,
            text="Ready to trim working sets.",
            wraplength=240,
            justify="left",
            font=font_body(),
            text_color=COLOR_TEXT,
        )
        self.memory_status_label.grid(row=2, column=0, padx=PAD_CARD, pady=(0, 12), sticky="sw")

        ctk.CTkButton(
            mem_card,
            text="Trim RAM Now",
            height=34,
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            text_color=COLOR_ACCENT_TEXT,
            font=font_body(bold=True),
            command=self._on_trim_ram,
        ).grid(row=3, column=0, padx=PAD_CARD, pady=(0, 14), sticky="ew")

    def _build_startup_manager(self) -> None:
        card = ctk.CTkFrame(
            self,
            corner_radius=RADIUS_CARD,
            fg_color=COLOR_SURFACE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        card.grid(row=1, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        top_bar = ctk.CTkFrame(card, fg_color="transparent")
        top_bar.grid(row=0, column=0, padx=18, pady=(14, 8), sticky="ew")
        top_bar.grid_columnconfigure(0, weight=1)

        title_col = ctk.CTkFrame(top_bar, fg_color="transparent")
        title_col.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            title_col,
            text="Startup Apps",
            font=font_heading(),
            text_color=COLOR_TEXT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_col,
            text="HKCU/HKLM Run keys & Startup folders · HKLM needs Admin",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        ).pack(anchor="w")

        ctk.CTkButton(
            top_bar,
            text="Refresh",
            width=84,
            height=30,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self.refresh_startup_entries,
        ).grid(row=0, column=1, sticky="e")

        self.startup_scroll = ctk.CTkScrollableFrame(card, fg_color="transparent")
        self.startup_scroll.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.startup_scroll.grid_columnconfigure(0, weight=1)

    def _selected_target_ids(self) -> list[str]:
        return [target_id for target_id, var in self._target_vars.items() if var.get()]

    def _on_preview_cleanup(self) -> None:
        selected = self._selected_target_ids()
        if not selected:
            messagebox.showinfo("No Targets Selected", "Select at least one cleanup category.")
            return

        def _done(preview: CleanupPreview, cancelled: bool) -> None:
            for target_id, size_bytes in preview.bytes_by_target.items():
                lbl = self._target_size_labels.get(target_id)
                if lbl is not None:
                    lbl.configure(text=format_bytes(size_bytes))
            suffix = " (cancelled)" if cancelled else ""
            if preview.errors:
                suffix += (
                    f" · {len(preview.errors)} warning(s): {truncate_command(preview.errors[0])}"
                )
            self.cleanup_status_label.configure(
                text=f"Estimated: {format_bytes(preview.total_bytes)} "
                f"({preview.total_files} files, {preview.skipped_recent} recent kept){suffix}"
            )

        self.app.run_background_task(
            "Cleanup Preview",
            self.app.services.cleanup_manager.preview_cleanup,
            selected,
            on_complete=_done,
        )

    def _on_run_cleanup(self) -> None:
        selected = self._selected_target_ids()
        if not selected:
            messagebox.showinfo("No Targets Selected", "Select at least one cleanup category.")
            return

        if not confirm_cleanup([t for t in self._targets if t.target_id in selected]):
            return

        def _done(result: CleanupResult, cancelled: bool) -> None:
            for target_id, freed in result.bytes_by_target.items():
                lbl = self._target_size_labels.get(target_id)
                if lbl is not None:
                    lbl.configure(text=f"Freed {format_bytes(freed)}")
            suffix = " (cancelled)" if cancelled else ""
            if result.errors:
                suffix += (
                    f" · {len(result.errors)} warning(s): {truncate_command(result.errors[0])}"
                )
            self.cleanup_status_label.configure(
                text=f"Freed {format_bytes(result.freed_bytes)} · "
                f"{result.deleted_files} deleted, {result.skipped_locked} locked, "
                f"{result.skipped_recent} recent kept{suffix}"
            )

        self.app.run_background_task(
            "Safe Cleanup",
            self.app.services.cleanup_manager.run_cleanup,
            selected,
            on_complete=_done,
        )

    def _on_trim_ram(self) -> None:
        def _done(result: MemoryTrimResult, cancelled: bool) -> None:
            if cancelled:
                return
            self.app.dashboard_tab.refresh_snapshot()
            if not result.supported:
                self.memory_status_label.configure(
                    text="Working-set trim is only supported on Windows."
                )
                return
            self.memory_status_label.configure(
                text=f"Reclaimed ~{result.reclaimed_mb:.1f} MB "
                f"across {result.trimmed_processes} process(es)."
            )

        self.app.run_background_task(
            "RAM Trim",
            trim_working_sets,
            on_complete=_done,
        )

    def refresh_startup_entries(self) -> None:
        """Reload Startup Registry and Startup folder items."""
        for child in self.startup_scroll.winfo_children():
            child.destroy()
        self._startup_switches.clear()

        entries = self.app.services.startup_manager.list_entries()
        if not entries:
            ctk.CTkLabel(
                self.startup_scroll,
                text="No Windows Startup entries discovered.",
                font=font_body(),
                text_color=COLOR_TEXT_MUTED,
            ).grid(row=0, column=0, padx=8, pady=20, sticky="w")
            return

        for idx, entry in enumerate(entries):
            self._render_startup_row(idx, entry)

    def _render_startup_row(self, row_idx: int, entry: StartupEntry) -> None:
        row = ctk.CTkFrame(
            self.startup_scroll,
            corner_radius=10,
            fg_color=COLOR_SURFACE_SUBTLE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        row.grid(row=row_idx, column=0, padx=4, pady=3, sticky="ew")
        row.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            row,
            text=f"{entry.name}  ·  {entry.location}",
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
        ).grid(row=0, column=0, padx=12, pady=(8, 1), sticky="ew")

        ctk.CTkLabel(
            row,
            text=truncate_command(entry.command),
            font=font_mono(),
            text_color=COLOR_TEXT_MUTED,
            anchor="w",
        ).grid(row=1, column=0, padx=12, pady=(0, 8), sticky="ew")

        if entry.requires_admin:
            ctk.CTkLabel(
                row,
                text="ADMIN",
                fg_color=COLOR_WARNING_SOFT,
                text_color=COLOR_WARNING,
                corner_radius=6,
                width=54,
                height=22,
                font=font_small(bold=True),
            ).grid(row=0, column=1, rowspan=2, padx=(0, 10))

        switch = ctk.CTkSwitch(
            row,
            text="On" if entry.enabled else "Off",
            width=72,
            progress_color=COLOR_ACCENT,
            font=font_small(bold=True),
            text_color=COLOR_TEXT_MUTED,
        )
        if entry.enabled:
            switch.select()
        else:
            switch.deselect()
        switch.configure(command=lambda e=entry, s=switch: self._on_toggle_startup(e, s))
        switch.grid(row=0, column=2, rowspan=2, padx=12, pady=8)
        self._startup_switches[entry.entry_id] = switch

    def _on_toggle_startup(self, entry: StartupEntry, switch: ctk.CTkSwitch) -> None:
        desired = bool(switch.get())
        res = self.app.services.startup_manager.set_enabled(entry, desired)
        if not res.success:
            if entry.enabled:
                switch.select()
            else:
                switch.deselect()
            switch.configure(text="On" if entry.enabled else "Off")
            messagebox.showwarning("Startup Item Not Changed", res.message)
            return

        switch.configure(text="On" if res.enabled else "Off")
        self.app.set_status(res.message)
        self.refresh_startup_entries()
