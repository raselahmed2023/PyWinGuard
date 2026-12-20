"""PC Optimizer tab: Safe Cleanup, RAM Working-Set Trim, and Startup Manager."""

from __future__ import annotations

from tkinter import messagebox
from typing import TYPE_CHECKING

import customtkinter as ctk

from pywinguard.optimizer.cleaner import CleanupPreview, CleanupResult, CleanupTargetInfo
from pywinguard.optimizer.memory import MemoryTrimResult, trim_working_sets
from pywinguard.optimizer.startup import StartupEntry
from pywinguard.ui.app import format_bytes

if TYPE_CHECKING:
    from pywinguard.ui.app import PyWinGuardApp


def truncate_command(command: str, max_len: int = 72) -> str:
    """Shorten long startup command lines for clean display."""
    cleaned = " ".join(command.split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


class OptimizerTab(ctk.CTkFrame):
    """Temp/browser/dev cache cleanup, RAM working-set trim, and Startup manager."""

    def __init__(self, master: ctk.CTkBaseClass, *, app: PyWinGuardApp) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app
        self._target_vars: dict[str, ctk.BooleanVar] = {}
        self._target_size_labels: dict[str, ctk.CTkLabel] = {}
        self._startup_switches: dict[str, ctk.CTkSwitch] = {}

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_cleanup_and_memory()
        self._build_startup_manager()
        self.refresh_startup_entries()

    def _build_header(self) -> None:
        ctk.CTkLabel(
            self,
            text="PC Optimizer & Memory Cleanup",
            font=ctk.CTkFont(size=22, weight="bold"),
        ).grid(row=0, column=0, padx=8, pady=(4, 10), sticky="w")

    def _build_cleanup_and_memory(self) -> None:
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=1, column=0, padx=8, pady=(0, 10), sticky="ew")
        top.grid_columnconfigure(0, weight=2)
        top.grid_columnconfigure(1, weight=1)

        # Safe Cleanup card
        clean_card = ctk.CTkFrame(top, corner_radius=10)
        clean_card.grid(row=0, column=0, padx=(0, 6), sticky="nsew")
        clean_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            clean_card,
            text="Safe Temp, Browser & Dev Cache Cleanup (Direct Delete)",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(10, 6), sticky="w")

        targets_frame = ctk.CTkScrollableFrame(clean_card, height=165)
        targets_frame.grid(row=1, column=0, padx=12, pady=(0, 8), sticky="ew")
        targets_frame.grid_columnconfigure(0, weight=1)

        targets: list[CleanupTargetInfo] = self.app.services.cleanup_manager.available_targets()
        for idx, target in enumerate(targets):
            var = ctk.BooleanVar(value=target.default_enabled)
            self._target_vars[target.target_id] = var

            row = ctk.CTkFrame(targets_frame, fg_color="transparent")
            row.grid(row=idx, column=0, pady=2, sticky="ew")
            row.grid_columnconfigure(0, weight=1)

            cb = ctk.CTkCheckBox(row, text=target.label, variable=var)
            cb.grid(row=0, column=0, padx=4, sticky="w")

            size_lbl = ctk.CTkLabel(
                row,
                text="--",
                width=90,
                anchor="e",
                text_color=("gray40", "gray70"),
                font=ctk.CTkFont(size=12),
            )
            size_lbl.grid(row=0, column=1, padx=6, sticky="e")
            self._target_size_labels[target.target_id] = size_lbl

        clean_actions = ctk.CTkFrame(clean_card, fg_color="transparent")
        clean_actions.grid(row=2, column=0, padx=14, pady=(0, 6), sticky="ew")
        clean_actions.grid_columnconfigure(2, weight=1)

        ctk.CTkButton(
            clean_actions,
            text="Preview Size",
            width=120,
            command=self._on_preview_cleanup,
        ).grid(row=0, column=0, padx=(0, 8))

        ctk.CTkButton(
            clean_actions,
            text="Clean Selected",
            width=130,
            fg_color="#16A34A",
            hover_color="#15803D",
            command=self._on_run_cleanup,
        ).grid(row=0, column=1, padx=(0, 10))

        self.cleanup_status_label = ctk.CTkLabel(
            clean_actions,
            text="Select targets to preview or clean.",
            anchor="w",
            font=ctk.CTkFont(size=12),
        )
        self.cleanup_status_label.grid(row=0, column=2, sticky="ew")

        # Memory Cleanup card
        mem_card = ctk.CTkFrame(top, corner_radius=10)
        mem_card.grid(row=0, column=1, padx=(6, 0), sticky="nsew")
        mem_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            mem_card,
            text="Safe Memory Optimization",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(10, 4), sticky="w")

        ctk.CTkLabel(
            mem_card,
            text=(
                "Uses Windows EmptyWorkingSet / SetProcessWorkingSetSize to release "
                "unused working-set pages without closing active apps."
            ),
            wraplength=260,
            justify="left",
            font=ctk.CTkFont(size=12),
            text_color=("gray35", "gray75"),
        ).grid(row=1, column=0, padx=14, pady=(0, 14), sticky="w")

        ctk.CTkButton(
            mem_card,
            text="Trim RAM Working Sets",
            height=36,
            command=self._on_trim_ram,
        ).grid(row=2, column=0, padx=14, pady=(0, 10), sticky="ew")

        self.memory_status_label = ctk.CTkLabel(
            mem_card,
            text="Ready to trim unused working sets.",
            wraplength=260,
            justify="left",
            font=ctk.CTkFont(size=12),
        )
        self.memory_status_label.grid(row=3, column=0, padx=14, pady=(0, 12), sticky="w")

    def _build_startup_manager(self) -> None:
        card = ctk.CTkFrame(self, corner_radius=10)
        card.grid(row=2, column=0, padx=8, pady=(0, 8), sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        top_bar = ctk.CTkFrame(card, fg_color="transparent")
        top_bar.grid(row=0, column=0, padx=14, pady=(10, 6), sticky="ew")
        top_bar.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top_bar,
            text="Windows Startup Manager",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            top_bar,
            text="HKLM entries require Administrator privileges to modify.",
            font=ctk.CTkFont(size=12),
            text_color=("gray40", "gray70"),
        ).grid(row=0, column=1, padx=(0, 12), sticky="e")

        ctk.CTkButton(
            top_bar,
            text="Refresh",
            width=90,
            command=self.refresh_startup_entries,
        ).grid(row=0, column=2)

        self.startup_scroll = ctk.CTkScrollableFrame(card)
        self.startup_scroll.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        self.startup_scroll.grid_columnconfigure(0, weight=1)

    def _selected_target_ids(self) -> list[str]:
        return [target_id for target_id, var in self._target_vars.items() if var.get()]

    def _on_preview_cleanup(self) -> None:
        selected = self._selected_target_ids()
        if not selected:
            messagebox.showinfo("No Targets Selected", "Check at least one cleanup category first.")
            return

        def _done(preview: CleanupPreview, cancelled: bool) -> None:
            for target_id, size_bytes in preview.bytes_by_target.items():
                lbl = self._target_size_labels.get(target_id)
                if lbl is not None:
                    lbl.configure(text=format_bytes(size_bytes))
            suffix = " (cancelled)" if cancelled else ""
            self.cleanup_status_label.configure(
                text=f"Estimated: {format_bytes(preview.total_bytes)} "
                f"({preview.total_files} files){suffix}"
            )

        self.app.run_background_task(
            "Cleanup Size Preview",
            self.app.services.cleanup_manager.preview_cleanup,
            selected,
            on_complete=_done,
        )

    def _on_run_cleanup(self) -> None:
        selected = self._selected_target_ids()
        if not selected:
            messagebox.showinfo("No Targets Selected", "Check at least one cleanup category first.")
            return

        def _done(result: CleanupResult, cancelled: bool) -> None:
            for target_id, freed in result.bytes_by_target.items():
                lbl = self._target_size_labels.get(target_id)
                if lbl is not None:
                    lbl.configure(text=f"Freed {format_bytes(freed)}")
            suffix = " (cancelled)" if cancelled else ""
            self.cleanup_status_label.configure(
                text=f"Freed {format_bytes(result.freed_bytes)} — "
                f"{result.deleted_files} deleted, {result.skipped_locked} locked skipped{suffix}."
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
                text=f"Reclaimed ~{result.reclaimed_mb:.2f} MB "
                f"across {result.trimmed_processes} process(es)."
            )

        self.app.run_background_task(
            "RAM Working-Set Trim",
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
                text="No Windows Startup entries discovered (or running outside Windows).",
                text_color=("gray40", "gray70"),
            ).grid(row=0, column=0, padx=12, pady=18, sticky="w")
            return

        for idx, entry in enumerate(entries):
            self._render_startup_row(idx, entry)

    def _render_startup_row(self, row_idx: int, entry: StartupEntry) -> None:
        row = ctk.CTkFrame(self.startup_scroll, corner_radius=8)
        row.grid(row=row_idx, column=0, padx=4, pady=3, sticky="ew")
        row.grid_columnconfigure(0, weight=1)

        info_text = f"{entry.name}  [{entry.location}]\n{truncate_command(entry.command)}"
        ctk.CTkLabel(
            row,
            text=info_text,
            justify="left",
            anchor="w",
            font=ctk.CTkFont(size=12),
        ).grid(row=0, column=0, padx=12, pady=8, sticky="ew")

        if entry.requires_admin:
            ctk.CTkLabel(
                row,
                text="Admin",
                fg_color="#D97706",
                text_color="white",
                corner_radius=5,
                width=56,
                height=22,
                font=ctk.CTkFont(size=11, weight="bold"),
            ).grid(row=0, column=1, padx=(0, 10))

        switch = ctk.CTkSwitch(
            row,
            text="Enabled" if entry.enabled else "Disabled",
            width=105,
        )
        if entry.enabled:
            switch.select()
        else:
            switch.deselect()
        switch.configure(command=lambda e=entry, s=switch: self._on_toggle_startup(e, s))
        switch.grid(row=0, column=2, padx=12, pady=8)
        self._startup_switches[entry.entry_id] = switch

    def _on_toggle_startup(self, entry: StartupEntry, switch: ctk.CTkSwitch) -> None:
        desired = bool(switch.get())
        res = self.app.services.startup_manager.set_enabled(entry, desired)
        if not res.success:
            if entry.enabled:
                switch.select()
            else:
                switch.deselect()
            switch.configure(text="Enabled" if entry.enabled else "Disabled")
            messagebox.showwarning("Startup Toggle Failed", res.message)
            return

        switch.configure(text="Enabled" if res.enabled else "Disabled")
        self.app.set_status(res.message)
        self.refresh_startup_entries()
