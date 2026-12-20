"""Telemetry & Debloat tab: Minimal/Standard/Custom presets, backups, and Restore Point."""

from __future__ import annotations

from tkinter import messagebox
from typing import TYPE_CHECKING

import customtkinter as ctk

from pywinguard.core.backup import RegistryBackupInfo, is_admin
from pywinguard.debloat.apps import AppRemovalResult, BloatwareApp
from pywinguard.debloat.telemetry import (
    DebloatApplyResult,
    DebloatRevertResult,
    TelemetryTweak,
)
from pywinguard.ui.app import RISK_COLORS, format_bytes

if TYPE_CHECKING:
    from pywinguard.ui.app import PyWinGuardApp


def format_backup_label(info: RegistryBackupInfo) -> str:
    """Format a RegistryBackupInfo entry for the Undo/Revert dropdown."""
    preset = info.preset_label or "custom"
    return f"{info.filename} ({preset}, {info.entry_count} keys, {format_bytes(info.size_bytes)})"


class DebloatTab(ctk.CTkFrame):
    """Reversible Windows telemetry tweaks and UWP bloatware removal presets."""

    def __init__(self, master: ctk.CTkBaseClass, *, app: PyWinGuardApp) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app
        self._tweaks: list[TelemetryTweak] = self.app.services.telemetry_manager.load_tweaks()
        self._apps: list[BloatwareApp] = self.app.services.bloatware_manager.load_apps()
        self._tweak_vars: dict[str, ctk.BooleanVar] = {}
        self._tweak_status_labels: dict[str, ctk.CTkLabel] = {}
        self._app_vars: dict[str, ctk.BooleanVar] = {}
        self._app_status_labels: dict[str, ctk.CTkLabel] = {}
        self._backup_map: dict[str, RegistryBackupInfo] = {}

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        self._build_header_and_presets()
        self._build_safety_and_backup_bar()
        self._build_action_bar()
        self._build_lists_tabview()

        self._apply_preset_selection("Standard")
        self.refresh_backups()
        self.refresh_statuses()

    def _build_header_and_presets(self) -> None:
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, padx=8, pady=(4, 8), sticky="ew")
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top,
            text="Telemetry & Bloatware Presets",
            font=ctk.CTkFont(size=22, weight="bold"),
        ).grid(row=0, column=0, sticky="w")

        self.preset_selector = ctk.CTkSegmentedButton(
            top,
            values=["Minimal", "Standard", "Custom"],
            command=self._apply_preset_selection,
        )
        self.preset_selector.set("Standard")
        self.preset_selector.grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            top,
            text="Refresh Status",
            width=115,
            command=self.refresh_statuses,
        ).grid(row=0, column=2)

    def _build_safety_and_backup_bar(self) -> None:
        safety = ctk.CTkFrame(self, corner_radius=10)
        safety.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="ew")
        safety.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            safety,
            text=(
                "Safety: A lightweight JSON registry backup (<100 KB) is automatically saved "
                "before any registry tweak is applied for 1-click Undo."
            ),
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#16A34A",
            anchor="w",
        ).grid(row=0, column=0, columnspan=2, padx=14, pady=(10, 4), sticky="ew")

        # Unchecked by default per SPEC.md
        self.restore_point_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            safety,
            text="Create Windows System Restore Point before applying",
            variable=self.restore_point_var,
        ).grid(row=1, column=0, columnspan=2, padx=14, pady=(2, 8), sticky="w")

        backup_row = ctk.CTkFrame(safety, fg_color="transparent")
        backup_row.grid(row=2, column=0, columnspan=2, padx=14, pady=(0, 10), sticky="ew")
        backup_row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            backup_row,
            text="Saved Backups:",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=0, padx=(0, 8))

        self.backup_menu = ctk.CTkOptionMenu(backup_row, values=["No backups found"])
        self.backup_menu.grid(row=0, column=1, padx=(0, 8), sticky="ew")

        ctk.CTkButton(
            backup_row,
            text="Undo / Revert Backup",
            width=165,
            fg_color="#D97706",
            hover_color="#B45309",
            command=self._on_revert_backup,
        ).grid(row=0, column=2)

    def _build_action_bar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=2, column=0, padx=8, pady=(0, 8), sticky="ew")
        bar.grid_columnconfigure(2, weight=1)

        ctk.CTkButton(
            bar,
            text="Apply Selected Tweaks",
            height=34,
            fg_color="#2563EB",
            hover_color="#1D4ED8",
            command=self._on_apply_tweaks,
        ).grid(row=0, column=0, padx=(0, 8))

        ctk.CTkButton(
            bar,
            text="Remove Selected Bloatware",
            height=34,
            fg_color="#DC2626",
            hover_color="#B91C1C",
            command=self._on_remove_bloatware,
        ).grid(row=0, column=1, padx=(0, 12))

        self.preset_hint_label = ctk.CTkLabel(
            bar,
            text="",
            anchor="w",
            font=ctk.CTkFont(size=12),
            text_color=("gray35", "gray75"),
        )
        self.preset_hint_label.grid(row=0, column=2, sticky="ew")

    def _build_lists_tabview(self) -> None:
        self.tabview = ctk.CTkTabview(self)
        self.tabview.grid(row=3, column=0, padx=8, pady=(0, 8), sticky="nsew")

        tweaks_tab = self.tabview.add(f"Telemetry Tweaks ({len(self._tweaks)})")
        tweaks_tab.grid_columnconfigure(0, weight=1)
        tweaks_tab.grid_rowconfigure(0, weight=1)

        self.tweaks_scroll = ctk.CTkScrollableFrame(tweaks_tab)
        self.tweaks_scroll.grid(row=0, column=0, padx=4, pady=4, sticky="nsew")
        self.tweaks_scroll.grid_columnconfigure(0, weight=1)

        for idx, tweak in enumerate(self._tweaks):
            self._render_tweak_row(idx, tweak)

        apps_tab = self.tabview.add(f"UWP Bloatware ({len(self._apps)})")
        apps_tab.grid_columnconfigure(0, weight=1)
        apps_tab.grid_rowconfigure(0, weight=1)

        self.apps_scroll = ctk.CTkScrollableFrame(apps_tab)
        self.apps_scroll.grid(row=0, column=0, padx=4, pady=4, sticky="nsew")
        self.apps_scroll.grid_columnconfigure(0, weight=1)

        for idx, app in enumerate(self._apps):
            self._render_app_row(idx, app)

    def _render_tweak_row(self, row_idx: int, tweak: TelemetryTweak) -> None:
        row = ctk.CTkFrame(self.tweaks_scroll, corner_radius=8)
        row.grid(row=row_idx, column=0, padx=4, pady=3, sticky="ew")
        row.grid_columnconfigure(0, weight=1)

        var = ctk.BooleanVar(value=False)
        self._tweak_vars[tweak.id] = var

        cb = ctk.CTkCheckBox(
            row,
            text=tweak.name,
            variable=var,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._mark_custom_mode,
        )
        cb.grid(row=0, column=0, padx=10, pady=(8, 2), sticky="w")

        badges = ctk.CTkFrame(row, fg_color="transparent")
        badges.grid(row=0, column=1, padx=10, pady=(8, 2), sticky="e")

        ctk.CTkLabel(
            badges,
            text=tweak.preset.upper(),
            fg_color=("gray75", "gray28"),
            corner_radius=5,
            width=72,
            height=22,
            font=ctk.CTkFont(size=10, weight="bold"),
        ).pack(side="left", padx=3)

        if tweak.requires_admin:
            ctk.CTkLabel(
                badges,
                text="ADMIN",
                fg_color="#D97706",
                text_color="white",
                corner_radius=5,
                width=54,
                height=22,
                font=ctk.CTkFont(size=10, weight="bold"),
            ).pack(side="left", padx=3)

        status_lbl = ctk.CTkLabel(
            badges,
            text="Unknown",
            width=76,
            font=ctk.CTkFont(size=11),
            text_color=("gray40", "gray70"),
        )
        status_lbl.pack(side="left", padx=(6, 0))
        self._tweak_status_labels[tweak.id] = status_lbl

        ctk.CTkLabel(
            row,
            text=f"{tweak.description} ({tweak.hive}\\{tweak.path}\\{tweak.value_name})",
            wraplength=760,
            justify="left",
            anchor="w",
            font=ctk.CTkFont(size=11),
            text_color=("gray35", "gray75"),
        ).grid(row=1, column=0, columnspan=2, padx=36, pady=(0, 8), sticky="ew")

    def _render_app_row(self, row_idx: int, app: BloatwareApp) -> None:
        row = ctk.CTkFrame(self.apps_scroll, corner_radius=8)
        row.grid(row=row_idx, column=0, padx=4, pady=3, sticky="ew")
        row.grid_columnconfigure(0, weight=1)

        var = ctk.BooleanVar(value=False)
        self._app_vars[app.id] = var

        cb = ctk.CTkCheckBox(
            row,
            text=f"{app.name} ({app.package_name})",
            variable=var,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._mark_custom_mode,
        )
        cb.grid(row=0, column=0, padx=10, pady=(8, 2), sticky="w")

        badges = ctk.CTkFrame(row, fg_color="transparent")
        badges.grid(row=0, column=1, padx=10, pady=(8, 2), sticky="e")

        ctk.CTkLabel(
            badges,
            text=f"RISK: {app.risk.upper()}",
            fg_color=RISK_COLORS.get(app.risk.lower(), "#4B5563"),
            text_color="white",
            corner_radius=5,
            width=82,
            height=22,
            font=ctk.CTkFont(size=10, weight="bold"),
        ).pack(side="left", padx=3)

        status_lbl = ctk.CTkLabel(
            badges,
            text="Checking...",
            width=88,
            font=ctk.CTkFont(size=11),
            text_color=("gray40", "gray70"),
        )
        status_lbl.pack(side="left", padx=(6, 0))
        self._app_status_labels[app.id] = status_lbl

        ctk.CTkLabel(
            row,
            text=app.description,
            wraplength=760,
            justify="left",
            anchor="w",
            font=ctk.CTkFont(size=11),
            text_color=("gray35", "gray75"),
        ).grid(row=1, column=0, columnspan=2, padx=36, pady=(0, 8), sticky="ew")

    def _mark_custom_mode(self) -> None:
        self.preset_selector.set("Custom")
        self.preset_hint_label.configure(text="Custom selection active.")

    def _apply_preset_selection(self, choice: str) -> None:
        normalized = choice.lower()
        if normalized == "custom":
            self.preset_hint_label.configure(text="Custom selection: toggle individual items.")
            return

        selected_tweaks = {
            t.id for t in self.app.services.telemetry_manager.filter_tweaks(preset=normalized)
        }
        selected_apps = {
            a.id for a in self.app.services.bloatware_manager.filter_apps(preset=normalized)
        }
        for tweak_id, var in self._tweak_vars.items():
            var.set(tweak_id in selected_tweaks)
        for app_id, var in self._app_vars.items():
            var.set(app_id in selected_apps)

        if normalized == "minimal":
            self.preset_hint_label.configure(
                text=(
                    f"Minimal: {len(selected_tweaks)} safe privacy tweaks; "
                    "keeps Store & apps intact."
                )
            )
        else:
            self.preset_hint_label.configure(
                text=(
                    f"Standard: {len(selected_tweaks)} telemetry tweaks + "
                    f"{len(selected_apps)} low-risk bloatware apps."
                )
            )

    def refresh_backups(self) -> None:
        """Reload available JSON backups from RegistryBackupManager."""
        backups = self.app.services.backup_manager.list_backups()
        self._backup_map.clear()
        if not backups:
            self.backup_menu.configure(values=["No backups found"])
            self.backup_menu.set("No backups found")
            return

        labels: list[str] = []
        for info in backups:
            label = format_backup_label(info)
            self._backup_map[label] = info
            labels.append(label)
        self.backup_menu.configure(values=labels)
        self.backup_menu.set(labels[0])

    def refresh_statuses(self) -> None:
        """Refresh registry tweak applied states and installed UWP app status."""
        tm = self.app.services.telemetry_manager
        for tweak in self._tweaks:
            lbl = self._tweak_status_labels.get(tweak.id)
            if lbl is None:
                continue
            status = tm.get_tweak_status(tweak)
            if status is True:
                lbl.configure(text="Applied", text_color="#16A34A")
            elif status is False:
                lbl.configure(text="Default", text_color=("gray40", "gray70"))
            else:
                lbl.configure(text="Unavailable", text_color=("gray45", "gray60"))

        def _done(detected: list[BloatwareApp], cancelled: bool) -> None:
            if cancelled:
                return
            for app in detected:
                lbl = self._app_status_labels.get(app.id)
                if lbl is None:
                    continue
                if app.installed is True:
                    lbl.configure(text="Installed", text_color="#D97706")
                elif app.installed is False:
                    lbl.configure(text="Not Installed", text_color="#16A34A")
                else:
                    lbl.configure(text="Unknown", text_color=("gray45", "gray60"))

        self.app.run_background_task(
            "Detect Installed UWP Apps",
            self.app.services.bloatware_manager.detect_installed_apps,
            self._apps,
            on_complete=_done,
        )

    def _selected_tweaks(self) -> list[TelemetryTweak]:
        return [t for t in self._tweaks if self._tweak_vars[t.id].get()]

    def _selected_apps(self) -> list[BloatwareApp]:
        return [a for a in self._apps if self._app_vars[a.id].get()]

    def _on_apply_tweaks(self) -> None:
        selected = self._selected_tweaks()
        if not selected:
            messagebox.showinfo("No Tweaks Selected", "Select at least one telemetry tweak.")
            return

        create_rp = bool(self.restore_point_var.get())
        needs_admin = create_rp or any(t.requires_admin for t in selected)
        if needs_admin and not is_admin():
            if messagebox.askyesno(
                "Administrator Required",
                "One or more selected tweaks (HKLM or System Restore Point) require "
                "Administrator privileges.\n\nRestart PyWinGuard as Administrator now?",
            ):
                self.app.prompt_elevate()
            return

        preset_label = self.preset_selector.get().lower()

        def _done(result: DebloatApplyResult, cancelled: bool) -> None:
            if cancelled:
                return
            self.refresh_backups()
            self.refresh_statuses()
            msg = f"Applied {len(result.applied_ids)} tweak(s)."
            if result.backup_path is not None:
                msg += f"\nBackup saved: {result.backup_path.name}"
            if result.restore_point is not None:
                msg += f"\nRestore Point: {result.restore_point.message}"
            if result.failed:
                msg += f"\nFailed ({len(result.failed)}): " + "; ".join(
                    f"{k}: {v}" for k, v in result.failed.items()
                )
                messagebox.showwarning("Tweaks Partially Applied", msg)
            else:
                messagebox.showinfo("Tweaks Applied", msg)

        self.app.run_background_task(
            "Apply Telemetry Tweaks",
            self.app.services.telemetry_manager.apply_tweaks,
            selected,
            create_restore_point_flag=create_rp,
            preset_label=preset_label,
            on_complete=_done,
        )

    def _on_remove_bloatware(self) -> None:
        selected = self._selected_apps()
        if not selected:
            messagebox.showinfo("No Apps Selected", "Select at least one UWP app to remove.")
            return

        if not is_admin():
            if messagebox.askyesno(
                "Administrator Recommended",
                "Removing pre-installed and provisioned UWP bloatware packages works best "
                "with Administrator privileges.\n\nRestart PyWinGuard as Administrator now?",
            ):
                self.app.prompt_elevate()
            return

        if not messagebox.askyesno(
            "Confirm UWP App Removal",
            f"Remove {len(selected)} selected UWP bloatware package(s)?\n\n"
            "Core Windows apps (Store, Terminal, Defender, Calculator, Notepad, Photos) "
            "are protected and never removed.",
        ):
            return

        def _done(result: AppRemovalResult, cancelled: bool) -> None:
            if cancelled:
                return
            self.refresh_statuses()
            msg = f"Removed {len(result.removed_ids)} app(s)."
            if result.skipped_protected:
                msg += f"\nSkipped protected: {', '.join(result.skipped_protected)}"
            if result.failed:
                msg += f"\nFailed ({len(result.failed)}): " + "; ".join(
                    f"{k}: {v}" for k, v in result.failed.items()
                )
                messagebox.showwarning("Bloatware Removal Summary", msg)
            else:
                messagebox.showinfo("Bloatware Removed", msg)

        self.app.run_background_task(
            "Remove Selected Bloatware",
            self.app.services.bloatware_manager.remove_apps,
            selected,
            on_complete=_done,
        )

    def _on_revert_backup(self) -> None:
        chosen_label = self.backup_menu.get()
        info = self._backup_map.get(chosen_label)
        if info is None:
            messagebox.showinfo("No Backup Selected", "There is no saved backup to revert.")
            return

        if not messagebox.askyesno(
            "Confirm Undo / Revert",
            f"Restore original registry values from:\n{info.filename}?",
        ):
            return

        def _done(result: DebloatRevertResult, cancelled: bool) -> None:
            if cancelled:
                return
            self.refresh_statuses()
            msg = f"Reverted {len(result.reverted_ids)} registry entry(s)."
            if result.failed:
                msg += f"\nFailed ({len(result.failed)}): " + "; ".join(
                    f"{k}: {v}" for k, v in result.failed.items()
                )
                messagebox.showwarning("Partial Revert", msg)
            else:
                messagebox.showinfo("Backup Reverted", msg)

        self.app.run_background_task(
            "Revert Registry Backup",
            self.app.services.telemetry_manager.revert_from_backup,
            info.backup_path,
            on_complete=_done,
        )
