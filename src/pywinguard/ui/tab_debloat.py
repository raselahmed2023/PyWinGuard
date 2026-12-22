"""Debloat tab: calm Minimal/Standard/Custom presets, auto-backup, and Restore Point."""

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
from pywinguard.ui.app import format_bytes
from pywinguard.ui.theme import (
    BORDER_WIDTH,
    COLOR_ACCENT,
    COLOR_ACCENT_HOVER,
    COLOR_ACCENT_TEXT,
    COLOR_BORDER,
    COLOR_DANGER,
    COLOR_DANGER_BORDER,
    COLOR_DANGER_GHOST_HOVER,
    COLOR_HERO_ACCENT_SOFT,
    COLOR_HERO_BG,
    COLOR_HERO_BORDER,
    COLOR_PILL_HOVER,
    COLOR_PILL_TRACK,
    COLOR_SUCCESS,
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
    RISK_COLORS,
    ThemePair,
    font_body,
    font_heading,
    font_small,
)

if TYPE_CHECKING:
    from pywinguard.ui.app import PyWinGuardApp


def format_backup_label(info: RegistryBackupInfo) -> str:
    """Format a RegistryBackupInfo entry for the Undo/Revert dropdown."""
    preset = info.preset_label or "custom"
    return f"{info.filename} ({preset}, {info.entry_count} keys, {format_bytes(info.size_bytes)})"


def _set_status(label: ctk.CTkLabel, text: str, color: ThemePair) -> None:
    """Update a status label only when it changes, because every redraw is slow."""
    if label.cget("text") != text:
        label.configure(text=text, text_color=color)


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
        self.grid_rowconfigure(1, weight=1)

        self._build_top_controls()
        self._build_lists_card()

        self._apply_preset_selection("Standard")
        self.refresh_backups()
        self.refresh_statuses()

    def _build_top_controls(self) -> None:
        card = ctk.CTkFrame(
            self,
            corner_radius=RADIUS_CARD,
            fg_color=COLOR_SURFACE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        card.grid(row=0, column=0, pady=(0, PAD_GAP), sticky="ew")
        card.grid_columnconfigure(0, weight=1)

        # Row 0: Preset bar + Refresh
        top_row = ctk.CTkFrame(card, fg_color="transparent")
        top_row.grid(row=0, column=0, padx=PAD_CARD, pady=(14, 10), sticky="ew")
        top_row.grid_columnconfigure(0, weight=1)

        title_col = ctk.CTkFrame(top_row, fg_color="transparent")
        title_col.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            title_col,
            text="Privacy & Debloat",
            font=font_heading(),
            text_color=COLOR_TEXT,
        ).pack(anchor="w")
        self.preset_hint_label = ctk.CTkLabel(
            title_col,
            text="Reversible tweaks with automatic JSON backup (<100 KB)",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        )
        self.preset_hint_label.pack(anchor="w")

        self.preset_selector = ctk.CTkSegmentedButton(
            top_row,
            values=["Minimal", "Standard", "Custom"],
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_PILL_TRACK,
            selected_color=COLOR_HERO_ACCENT_SOFT,
            selected_hover_color=COLOR_HERO_ACCENT_SOFT,
            unselected_color=COLOR_PILL_TRACK,
            unselected_hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self._apply_preset_selection,
        )
        self.preset_selector.set("Standard")
        self.preset_selector.grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            top_row,
            text="Refresh",
            width=78,
            height=30,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self.refresh_statuses,
        ).grid(row=0, column=2)

        # Row 1: Safety + Backup restore + Action buttons
        safety_row = ctk.CTkFrame(
            card,
            corner_radius=10,
            fg_color=COLOR_HERO_BG,
            border_width=BORDER_WIDTH,
            border_color=COLOR_HERO_BORDER,
        )
        safety_row.grid(row=1, column=0, padx=PAD_CARD, pady=(0, 10), sticky="ew")
        safety_row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            safety_row,
            text="Auto-backup <100 KB before edits",
            font=font_small(bold=True),
            text_color=COLOR_ACCENT,
        ).grid(row=0, column=0, padx=12, pady=8, sticky="w")

        # Unchecked by default per SPEC.md
        self.restore_point_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            safety_row,
            text="Create System Restore Point",
            variable=self.restore_point_var,
            font=font_small(),
            text_color=COLOR_TEXT,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
        ).grid(row=0, column=1, padx=8, pady=8, sticky="w")

        action_row = ctk.CTkFrame(card, fg_color="transparent")
        action_row.grid(row=2, column=0, padx=PAD_CARD, pady=(0, 14), sticky="ew")
        action_row.grid_columnconfigure(0, weight=1)

        self.backup_menu = ctk.CTkOptionMenu(
            action_row,
            values=["No backups found"],
            height=32,
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_SURFACE_SUBTLE,
            button_color=COLOR_PILL_TRACK,
            button_hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(),
        )
        self.backup_menu.grid(row=0, column=0, padx=(0, 8), sticky="ew")

        ctk.CTkButton(
            action_row,
            text="Revert Backup",
            width=114,
            height=32,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self._on_revert_backup,
        ).grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            action_row,
            text="Apply Tweaks",
            width=122,
            height=32,
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            text_color=COLOR_ACCENT_TEXT,
            font=font_small(bold=True),
            command=self._on_apply_tweaks,
        ).grid(row=0, column=2, padx=(0, 8))

        ctk.CTkButton(
            action_row,
            text="Remove Apps",
            width=116,
            height=32,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_DANGER_BORDER,
            fg_color="transparent",
            hover_color=COLOR_DANGER_GHOST_HOVER,
            text_color=COLOR_DANGER,
            font=font_small(bold=True),
            command=self._on_remove_bloatware,
        ).grid(row=0, column=3)

    def _build_lists_card(self) -> None:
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

        tweaks_label = f"Telemetry Tweaks ({len(self._tweaks)})"
        apps_label = f"UWP Apps ({len(self._apps)})"
        self._tweaks_tab_label = tweaks_label
        self._apps_tab_label = apps_label

        bar = ctk.CTkFrame(card, fg_color="transparent")
        bar.grid(row=0, column=0, padx=18, pady=(12, 6), sticky="ew")

        self.list_switcher = ctk.CTkSegmentedButton(
            bar,
            values=[tweaks_label, apps_label],
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_PILL_TRACK,
            selected_color=COLOR_HERO_ACCENT_SOFT,
            selected_hover_color=COLOR_HERO_ACCENT_SOFT,
            unselected_color=COLOR_PILL_TRACK,
            unselected_hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self._switch_list_view,
        )
        self.list_switcher.set(tweaks_label)
        self.list_switcher.pack(anchor="w")

        self.tweaks_scroll = ctk.CTkScrollableFrame(card, fg_color="transparent")
        self.tweaks_scroll.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.tweaks_scroll.grid_columnconfigure(0, weight=1)
        for idx, tweak in enumerate(self._tweaks):
            self._render_tweak_row(idx, tweak)

        self.apps_scroll = ctk.CTkScrollableFrame(card, fg_color="transparent")
        self.apps_scroll.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.apps_scroll.grid_columnconfigure(0, weight=1)
        for idx, app in enumerate(self._apps):
            self._render_app_row(idx, app)

        self.tweaks_scroll.lift()

    def _switch_list_view(self, view: str) -> None:
        if view == self._apps_tab_label:
            self.apps_scroll.lift()
        else:
            self.tweaks_scroll.lift()

    def _render_tweak_row(self, row_idx: int, tweak: TelemetryTweak) -> None:
        row = ctk.CTkFrame(
            self.tweaks_scroll,
            corner_radius=10,
            fg_color=COLOR_SURFACE_SUBTLE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        row.grid(row=row_idx, column=0, padx=4, pady=3, sticky="ew")
        row.grid_columnconfigure(0, weight=1)

        var = ctk.BooleanVar(value=False)
        self._tweak_vars[tweak.id] = var

        ctk.CTkCheckBox(
            row,
            text=tweak.name,
            variable=var,
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            command=self._mark_custom_mode,
        ).grid(row=0, column=0, padx=12, pady=(10, 2), sticky="w")

        badges = ctk.CTkFrame(row, fg_color="transparent")
        badges.grid(row=0, column=1, padx=12, pady=(10, 2), sticky="e")

        ctk.CTkLabel(
            badges,
            text=tweak.preset.upper(),
            fg_color=COLOR_PILL_TRACK,
            text_color=COLOR_TEXT_MUTED,
            corner_radius=6,
            width=72,
            height=22,
            font=font_small(bold=True),
        ).pack(side="left", padx=3)

        if tweak.requires_admin:
            ctk.CTkLabel(
                badges,
                text="ADMIN",
                fg_color=COLOR_WARNING_SOFT,
                text_color=COLOR_WARNING,
                corner_radius=6,
                width=52,
                height=22,
                font=font_small(bold=True),
            ).pack(side="left", padx=3)

        status_lbl = ctk.CTkLabel(
            badges,
            text="Unknown",
            width=74,
            anchor="e",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        )
        status_lbl.pack(side="left", padx=(6, 0))
        self._tweak_status_labels[tweak.id] = status_lbl

        ctk.CTkLabel(
            row,
            text=tweak.description,
            wraplength=760,
            justify="left",
            anchor="w",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        ).grid(row=1, column=0, columnspan=2, padx=38, pady=(0, 10), sticky="ew")

    def _render_app_row(self, row_idx: int, app: BloatwareApp) -> None:
        row = ctk.CTkFrame(
            self.apps_scroll,
            corner_radius=10,
            fg_color=COLOR_SURFACE_SUBTLE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        row.grid(row=row_idx, column=0, padx=4, pady=3, sticky="ew")
        row.grid_columnconfigure(0, weight=1)

        var = ctk.BooleanVar(value=False)
        self._app_vars[app.id] = var

        ctk.CTkCheckBox(
            row,
            text=f"{app.name}  ({app.package_name})",
            variable=var,
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            command=self._mark_custom_mode,
        ).grid(row=0, column=0, padx=12, pady=(10, 2), sticky="w")

        badges = ctk.CTkFrame(row, fg_color="transparent")
        badges.grid(row=0, column=1, padx=12, pady=(10, 2), sticky="e")

        ctk.CTkLabel(
            badges,
            text=app.risk.upper(),
            fg_color=RISK_COLORS.get(app.risk.lower(), COLOR_TEXT_MUTED),
            text_color=COLOR_ACCENT_TEXT,
            corner_radius=6,
            width=58,
            height=22,
            font=font_small(bold=True),
        ).pack(side="left", padx=3)

        status_lbl = ctk.CTkLabel(
            badges,
            text="Checking...",
            width=84,
            anchor="e",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        )
        status_lbl.pack(side="left", padx=(6, 0))
        self._app_status_labels[app.id] = status_lbl

        ctk.CTkLabel(
            row,
            text=app.description,
            wraplength=760,
            justify="left",
            anchor="w",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        ).grid(row=1, column=0, columnspan=2, padx=38, pady=(0, 10), sticky="ew")

    def _mark_custom_mode(self) -> None:
        self.preset_selector.set("Custom")
        self.preset_hint_label.configure(text="Custom selection active")

    def _apply_preset_selection(self, choice: str) -> None:
        normalized = choice.lower()
        if normalized == "custom":
            self.preset_hint_label.configure(text="Custom selection · toggle items individually")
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
                text=f"Minimal · {len(selected_tweaks)} privacy tweaks, keeps all apps"
            )
        else:
            self.preset_hint_label.configure(
                text=(
                    f"Standard · {len(selected_tweaks)} telemetry tweaks, "
                    f"{len(selected_apps)} bloatware apps"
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
                _set_status(lbl, "Applied", COLOR_SUCCESS)
            elif status is False:
                _set_status(lbl, "Default", COLOR_TEXT_MUTED)
            else:
                _set_status(lbl, "Unavailable", COLOR_TEXT_MUTED)

        def _done(detected: list[BloatwareApp], cancelled: bool) -> None:
            if cancelled:
                return
            for app in detected:
                lbl = self._app_status_labels.get(app.id)
                if lbl is None:
                    continue
                if app.installed is True:
                    _set_status(lbl, "Installed", COLOR_WARNING)
                elif app.installed is False:
                    _set_status(lbl, "Not installed", COLOR_SUCCESS)
                else:
                    _set_status(lbl, "Unknown", COLOR_TEXT_MUTED)

        self.app.run_background_task(
            "Detect UWP Apps",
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

        if not messagebox.askyesno(
            "Confirm Tweaks",
            f"Apply {len(selected)} registry tweak(s)?\n\n"
            "The current values are backed up first, so you can revert them.",
        ):
            return

        def _done(result: DebloatApplyResult, _cancelled: bool) -> None:
            self.refresh_backups()
            self.refresh_statuses()
            msg = f"Applied {len(result.applied_ids)} tweak(s)."
            if result.already_applied_ids:
                msg += f"\nAlready in place: {len(result.already_applied_ids)}"
            if result.backup_path is not None:
                msg += f"\nBackup saved: {result.backup_path.name}"
            if result.restore_point is not None:
                msg += f"\nRestore Point: {result.restore_point.message}"
            if result.failed:
                msg += f"\nFailed ({len(result.failed)}): " + "; ".join(
                    f"{k}: {v}" for k, v in result.failed.items()
                )
            restore_point_missing = (
                result.restore_point is not None and not result.restore_point.created
            )
            if result.failed or restore_point_missing:
                messagebox.showwarning("Tweaks Applied With Warnings", msg)
            else:
                messagebox.showinfo("Tweaks Applied", msg)

        self.app.run_background_task(
            "Apply Tweaks",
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
                "Removing pre-installed and provisioned UWP packages requires "
                "Administrator privileges.\n\nRestart PyWinGuard as Administrator now?",
            ):
                self.app.prompt_elevate()
            return

        if not messagebox.askyesno(
            "Confirm App Removal",
            f"Remove {len(selected)} selected UWP app(s)?\n\n"
            "Core Windows apps (Store, Terminal, Defender, Calculator, Notepad, Photos) "
            "are protected.",
        ):
            return

        def _done(result: AppRemovalResult, cancelled: bool) -> None:
            self.refresh_statuses()
            msg = f"Removed {len(result.removed_ids)} app(s)."
            if cancelled:
                msg += "\nCancelled before the remaining apps were removed."
            if result.warnings:
                msg += "\n" + "\n".join(result.warnings)
            if result.skipped_protected:
                msg += f"\nSkipped protected: {', '.join(result.skipped_protected)}"
            if result.failed:
                msg += f"\nFailed ({len(result.failed)}): " + "; ".join(
                    f"{k}: {v}" for k, v in result.failed.items()
                )
            if result.failed or result.warnings or cancelled:
                messagebox.showwarning("Removal Summary", msg)
            else:
                messagebox.showinfo("Apps Removed", msg)

        self.app.run_background_task(
            "Remove Apps",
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
            "Confirm Revert",
            f"Restore original registry values from:\n{info.filename}?",
        ):
            return

        def _done(result: DebloatRevertResult, _cancelled: bool) -> None:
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
            "Revert Backup",
            self.app.services.telemetry_manager.revert_from_backup,
            info.backup_path,
            on_complete=_done,
        )
