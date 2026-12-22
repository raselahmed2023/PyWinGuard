"""Scanner tab: cozy local/GitHub scan cards, severity chips, and Quarantine vault."""

from __future__ import annotations

import os
import sys
import webbrowser
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import customtkinter as ctk

from pywinguard.core.quarantine import QuarantineEntry, QuarantineError
from pywinguard.scanner.github_scanner import GitHubScanResult
from pywinguard.scanner.local_scanner import LocalScanResult
from pywinguard.scanner.rule_engine import Finding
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
    COLOR_PILL_HOVER,
    COLOR_PILL_TRACK,
    COLOR_SUCCESS,
    COLOR_SURFACE,
    COLOR_SURFACE_SUBTLE,
    COLOR_TEXT,
    COLOR_TEXT_MUTED,
    COLOR_WARNING,
    PAD_CARD,
    PAD_GAP,
    RADIUS_CARD,
    RADIUS_CONTROL,
    SEVERITY_COLORS,
    font_body,
    font_heading,
    font_mono,
    font_small,
)

if TYPE_CHECKING:
    from pywinguard.ui.app import PyWinGuardApp


# Each result is several widgets; thousands of them would freeze the window.
_MAX_RENDERED_FINDINGS = 200
_MAX_RENDERED_WARNINGS = 50


def default_scan_folder() -> str:
    """Suggest the current directory, unless the app was started from an unrelated place.

    Double-clicking the executable or elevating through UAC leaves the current directory at
    the Downloads folder or ``System32``, which nobody means to scan.
    """
    current = Path.cwd()
    windir = os.environ.get("WINDIR", "").strip()
    if (
        getattr(sys, "frozen", False)
        or current.parent == current
        or (windir and current.is_relative_to(windir))
    ):
        return ""
    return str(current)


def is_safe_web_url(url: str) -> bool:
    """Allow opening only http/https URLs in the external web browser."""
    parsed = urlparse(url.strip())
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def summarize_findings(findings: Sequence[Finding]) -> str:
    """Return a concise severity breakdown summary string."""
    if not findings:
        return "No threats detected."
    counts = Counter(item.severity for item in findings)
    parts = [
        f"{sev.title()}: {counts[sev]}"
        for sev in ("critical", "high", "medium", "low")
        if counts.get(sev, 0) > 0
    ]
    return f"{len(findings)} finding(s) — " + ", ".join(parts)


class ScannerTab(ctk.CTkFrame):
    """Local repository/persistence and remote GitHub read-only security scanner."""

    def __init__(self, master: ctk.CTkBaseClass, *, app: PyWinGuardApp) -> None:
        super().__init__(master, fg_color="transparent")
        self.app = app
        self._findings: list[Finding] = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_scan_controls()
        self._build_results_card()
        self.refresh_quarantine()

    def _build_scan_controls(self) -> None:
        controls = ctk.CTkFrame(self, fg_color="transparent")
        controls.grid(row=0, column=0, pady=(0, PAD_GAP), sticky="ew")
        controls.grid_columnconfigure((0, 1), weight=1)

        # Local scan card
        local_card = ctk.CTkFrame(
            controls,
            corner_radius=RADIUS_CARD,
            fg_color=COLOR_SURFACE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        local_card.grid(row=0, column=0, padx=(0, 6), sticky="nsew")
        local_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            local_card,
            text="Local Folder Scan",
            font=font_heading(),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, columnspan=2, padx=PAD_CARD, pady=(14, 2), sticky="w")

        ctk.CTkLabel(
            local_card,
            text="Repos, workflows & local runners",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        ).grid(row=1, column=0, columnspan=2, padx=PAD_CARD, pady=(0, 10), sticky="w")

        self.folder_entry = ctk.CTkEntry(
            local_card,
            height=34,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color=COLOR_SURFACE_SUBTLE,
            text_color=COLOR_TEXT,
            placeholder_text="Select folder path...",
        )
        suggested_folder = default_scan_folder()
        if suggested_folder:
            self.folder_entry.insert(0, suggested_folder)
        self.folder_entry.grid(row=2, column=0, padx=(PAD_CARD, 6), pady=4, sticky="ew")

        ctk.CTkButton(
            local_card,
            text="Browse",
            width=82,
            height=34,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self._browse_folder,
        ).grid(row=2, column=1, padx=(0, PAD_CARD), pady=4)

        self.persistence_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            local_card,
            text="Include Windows persistence & runners",
            variable=self.persistence_var,
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
        ).grid(row=3, column=0, columnspan=2, padx=PAD_CARD, pady=(8, 10), sticky="w")

        ctk.CTkButton(
            local_card,
            text="Scan Folder",
            height=34,
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            text_color=COLOR_ACCENT_TEXT,
            font=font_body(bold=True),
            command=self._start_local_scan,
        ).grid(row=4, column=0, columnspan=2, padx=PAD_CARD, pady=(0, 14), sticky="ew")

        # GitHub remote scan card
        gh_card = ctk.CTkFrame(
            controls,
            corner_radius=RADIUS_CARD,
            fg_color=COLOR_SURFACE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        gh_card.grid(row=0, column=1, padx=(6, 0), sticky="nsew")
        gh_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            gh_card,
            text="GitHub Remote Scan",
            font=font_heading(),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, padx=PAD_CARD, pady=(14, 2), sticky="w")

        ctk.CTkLabel(
            gh_card,
            text="Read-only audit via PAT or username",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        ).grid(row=1, column=0, padx=PAD_CARD, pady=(0, 10), sticky="w")

        self.pat_entry = ctk.CTkEntry(
            gh_card,
            show="*",
            height=34,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color=COLOR_SURFACE_SUBTLE,
            text_color=COLOR_TEXT,
            placeholder_text="Read-only PAT (kept in memory only)",
        )
        self.pat_entry.grid(row=2, column=0, padx=PAD_CARD, pady=4, sticky="ew")

        self.github_user_entry = ctk.CTkEntry(
            gh_card,
            height=34,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color=COLOR_SURFACE_SUBTLE,
            text_color=COLOR_TEXT,
            placeholder_text="Or public GitHub username",
        )
        self.github_user_entry.grid(row=3, column=0, padx=PAD_CARD, pady=(4, 10), sticky="ew")

        ctk.CTkButton(
            gh_card,
            text="Scan GitHub",
            height=34,
            corner_radius=RADIUS_CONTROL,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_body(bold=True),
            command=self._start_github_scan,
        ).grid(row=4, column=0, padx=PAD_CARD, pady=(0, 14), sticky="ew")

    def _build_results_card(self) -> None:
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
        top_bar.grid_columnconfigure(1, weight=1)

        self.results_switcher = ctk.CTkSegmentedButton(
            top_bar,
            values=["Findings", "Quarantine"],
            corner_radius=RADIUS_CONTROL,
            fg_color=COLOR_PILL_TRACK,
            selected_color=COLOR_HERO_ACCENT_SOFT,
            selected_hover_color=COLOR_HERO_ACCENT_SOFT,
            unselected_color=COLOR_PILL_TRACK,
            unselected_hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self._switch_results_view,
        )
        self.results_switcher.set("Findings")
        self.results_switcher.grid(row=0, column=0, padx=(0, 12), sticky="w")

        self.findings_summary_label = ctk.CTkLabel(
            top_bar,
            text="Ready to scan local folders or GitHub.",
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
            anchor="w",
        )
        self.findings_summary_label.grid(row=0, column=1, sticky="ew")

        self.q_actions = ctk.CTkFrame(top_bar, fg_color="transparent")
        self.q_actions.grid(row=0, column=2, sticky="e")

        ctk.CTkButton(
            self.q_actions,
            text="Refresh",
            width=76,
            height=28,
            corner_radius=8,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=self.refresh_quarantine,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            self.q_actions,
            text="Empty Vault",
            width=96,
            height=28,
            corner_radius=8,
            border_width=BORDER_WIDTH,
            border_color=COLOR_DANGER_BORDER,
            fg_color="transparent",
            hover_color=COLOR_DANGER_GHOST_HOVER,
            text_color=COLOR_DANGER,
            font=font_small(bold=True),
            command=self._on_empty_quarantine,
        ).pack(side="left")
        self.q_actions.grid_remove()

        # Findings panel
        self.findings_scroll = ctk.CTkScrollableFrame(card, fg_color="transparent")
        self.findings_scroll.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.findings_scroll.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self.findings_scroll,
            text="No scan results yet.",
            font=font_body(),
            text_color=COLOR_TEXT_MUTED,
        ).grid(row=0, column=0, padx=8, pady=24, sticky="w")

        # Quarantine panel
        self.quarantine_scroll = ctk.CTkScrollableFrame(card, fg_color="transparent")
        self.quarantine_scroll.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.quarantine_scroll.grid_columnconfigure(0, weight=1)
        self.findings_scroll.lift()

    def _switch_results_view(self, view: str) -> None:
        if view == "Quarantine":
            self.quarantine_scroll.lift()
            self.q_actions.grid()
            self.refresh_quarantine()
        else:
            self.findings_scroll.lift()
            self.q_actions.grid_remove()

    def selected_folder(self) -> Path | None:
        """Return the folder chosen for scanning, or None if it is empty or missing."""
        text = self.folder_entry.get().strip()
        folder = Path(text)
        return folder if text and folder.is_dir() else None

    def _browse_folder(self) -> None:
        selected = filedialog.askdirectory(
            initialdir=self.folder_entry.get().strip() or str(Path.home()),
            title="Select Folder or Repository to Scan",
        )
        if selected:
            self.folder_entry.delete(0, "end")
            self.folder_entry.insert(0, selected)

    def _start_local_scan(self) -> None:
        folder = self.selected_folder()
        if folder is None:
            messagebox.showwarning("Invalid Folder", "Please select an existing folder to scan.")
            return

        include_persistence = bool(self.persistence_var.get())

        def _done(result: LocalScanResult, cancelled: bool) -> None:
            self.display_findings(
                result.findings,
                source_label=f"Local ({result.scanned_files} files, {result.scanned_repos} repos)",
                errors=result.errors,
                cancelled=cancelled,
            )

        self.app.run_background_task(
            "Local Scan",
            self.app.services.local_scanner.scan_directories,
            [folder],
            include_git_history=True,
            include_persistence=include_persistence,
            on_complete=_done,
        )

    def _start_github_scan(self) -> None:
        token = self.pat_entry.get().strip() or None
        username = self.github_user_entry.get().strip() or None
        if token is None and username is None:
            messagebox.showwarning(
                "Credentials Needed",
                "Enter a read-only PAT or a public GitHub username.",
            )
            return

        def _done(result: GitHubScanResult, cancelled: bool) -> None:
            errors = list(result.errors)
            if result.truncated:
                errors.insert(0, "Only the most recently pushed repositories were scanned.")
            self.display_findings(
                result.findings,
                source_label=f"GitHub ({result.username or 'user'}, {result.scanned_repos} repos)",
                errors=errors,
                cancelled=cancelled,
            )

        self.app.run_background_task(
            "GitHub Scan",
            self.app.services.github_scanner.scan_owned_repositories,
            token=token,
            username=username,
            on_complete=_done,
        )

    def display_findings(
        self,
        findings: Sequence[Finding],
        *,
        source_label: str = "Scan",
        errors: Sequence[str] = (),
        cancelled: bool = False,
    ) -> None:
        """Render scan findings, followed by anything that could not be checked."""
        self._findings = list(findings)
        for child in self.findings_scroll.winfo_children():
            child.destroy()

        if cancelled:
            source_label += " · Cancelled"
        summary_text = f"{source_label} · {summarize_findings(self._findings)}"
        if errors:
            summary_text += f" ({len(errors)} warning(s))"
        self.findings_summary_label.configure(text=summary_text)
        self.results_switcher.set("Findings")
        self._switch_results_view("Findings")

        if not self._findings:
            # Only a scan that finished and could read everything may be called clean.
            if cancelled:
                text, color = "Scan stopped early — nothing matched so far.", COLOR_WARNING
            elif errors:
                text, color = (
                    "No indicators matched, but some items could not be checked.",
                    COLOR_WARNING,
                )
            else:
                text, color = (
                    "✓ Clean — no PolinRider, GhostAction, or wfx indicators matched.",
                    COLOR_SUCCESS,
                )
            ctk.CTkLabel(
                self.findings_scroll, text=text, text_color=color, font=font_heading()
            ).grid(row=0, column=0, padx=10, pady=24, sticky="w")

        shown = self._findings[:_MAX_RENDERED_FINDINGS]
        for idx, finding in enumerate(shown):
            self._render_finding_card(idx, finding)

        notes = [f"• {error}" for error in errors[:_MAX_RENDERED_WARNINGS]]
        if len(errors) > _MAX_RENDERED_WARNINGS:
            notes.append(f"… and {len(errors) - _MAX_RENDERED_WARNINGS} more warning(s).")
        if len(self._findings) > len(shown):
            notes.insert(0, f"Showing the first {len(shown)} of {len(self._findings)} findings.")
        if notes:
            ctk.CTkLabel(
                self.findings_scroll,
                text="\n".join(notes),
                justify="left",
                anchor="w",
                wraplength=860,
                font=font_small(),
                text_color=COLOR_TEXT_MUTED,
            ).grid(row=len(shown) + 1, column=0, padx=10, pady=(8, 16), sticky="ew")

    def _render_finding_card(self, row_idx: int, finding: Finding) -> None:
        card = ctk.CTkFrame(
            self.findings_scroll,
            corner_radius=12,
            fg_color=COLOR_SURFACE_SUBTLE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        card.grid(row=row_idx, column=0, padx=4, pady=4, sticky="ew")
        card.grid_columnconfigure(1, weight=1)

        sev_color = SEVERITY_COLORS.get(finding.severity.lower(), COLOR_TEXT_MUTED)
        badge = ctk.CTkLabel(
            card,
            text=finding.severity.upper(),
            fg_color=sev_color,
            text_color=COLOR_ACCENT_TEXT,
            corner_radius=7,
            width=74,
            height=22,
            font=font_small(bold=True),
        )
        badge.grid(row=0, column=0, padx=(12, 10), pady=(12, 4), sticky="nw")

        ctk.CTkLabel(
            card,
            text=f"[{finding.rule_id}] {finding.rule_name} · {finding.campaign}",
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
        ).grid(row=0, column=1, padx=(0, 8), pady=(12, 4), sticky="ew")

        if finding.quarantinable and finding.local_path:
            q_btn = ctk.CTkButton(
                card,
                text="Quarantine",
                width=96,
                height=26,
                corner_radius=8,
                border_width=BORDER_WIDTH,
                border_color=COLOR_BORDER,
                fg_color="transparent",
                hover_color=COLOR_PILL_HOVER,
                text_color=COLOR_WARNING,
                font=font_small(bold=True),
            )
            q_btn.configure(command=lambda f=finding, b=q_btn: self._on_quarantine_finding(f, b))
            q_btn.grid(row=0, column=2, padx=12, pady=(10, 4), sticky="ne")
        elif finding.url:
            ctk.CTkButton(
                card,
                text="Open Link",
                width=96,
                height=26,
                corner_radius=8,
                border_width=BORDER_WIDTH,
                border_color=COLOR_BORDER,
                fg_color="transparent",
                hover_color=COLOR_PILL_HOVER,
                text_color=COLOR_ACCENT,
                font=font_small(bold=True),
                command=lambda u=finding.url: self._open_finding_url(u),
            ).grid(row=0, column=2, padx=12, pady=(10, 4), sticky="ne")

        detail_lines = [f"{finding.location}", f"Evidence: {finding.evidence}"]
        if finding.remediation:
            detail_lines.append(f"Action: {finding.remediation}")

        ctk.CTkLabel(
            card,
            text="\n".join(detail_lines),
            justify="left",
            anchor="w",
            wraplength=760,
            font=font_small(),
            text_color=COLOR_TEXT_MUTED,
        ).grid(row=1, column=1, columnspan=2, padx=(0, 12), pady=(0, 12), sticky="ew")

    def _open_finding_url(self, url: str) -> None:
        if not is_safe_web_url(url):
            messagebox.showwarning("Unsafe URL", f"Refusing to open non-HTTP URL: {url}")
            return
        webbrowser.open(url)

    def _on_quarantine_finding(self, finding: Finding, button: ctk.CTkButton) -> None:
        if not finding.local_path:
            return
        target = Path(finding.local_path)
        if not messagebox.askyesno(
            "Confirm Quarantine",
            f"Move flagged file to Quarantine?\n\n{target}",
        ):
            return

        try:
            self.app.services.quarantine_manager.quarantine_file(
                target,
                rule_id=finding.rule_id,
                campaign=finding.campaign,
            )
        except (OSError, QuarantineError) as exc:
            messagebox.showerror("Quarantine Failed", str(exc))
            return

        button.configure(text="Quarantined", state="disabled", text_color=COLOR_TEXT_MUTED)
        self.app.set_status(f"Quarantined {target.name}")
        self.refresh_quarantine()

    def refresh_quarantine(self) -> None:
        """Reload and render all entries from the Quarantine Vault."""
        for child in self.quarantine_scroll.winfo_children():
            child.destroy()

        try:
            entries = self.app.services.quarantine_manager.list_quarantined()
        except QuarantineError as exc:
            self.findings_summary_label.configure(text=f"Quarantine error: {exc}")
            return

        if self.results_switcher.get() == "Quarantine":
            self.findings_summary_label.configure(text=f"Quarantined items: {len(entries)}")

        if not entries:
            ctk.CTkLabel(
                self.quarantine_scroll,
                text="Quarantine vault is empty.",
                font=font_body(),
                text_color=COLOR_TEXT_MUTED,
            ).grid(row=0, column=0, padx=8, pady=24, sticky="w")
            return

        for idx, entry in enumerate(entries):
            self._render_quarantine_card(idx, entry)

    def _render_quarantine_card(self, row_idx: int, entry: QuarantineEntry) -> None:
        card = ctk.CTkFrame(
            self.quarantine_scroll,
            corner_radius=12,
            fg_color=COLOR_SURFACE_SUBTLE,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
        )
        card.grid(row=row_idx, column=0, padx=4, pady=4, sticky="ew")
        card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            card,
            text=f"[{entry.rule_id}] {entry.original_path}",
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
        ).grid(row=0, column=0, padx=12, pady=(10, 2), sticky="ew")

        ctk.CTkLabel(
            card,
            text=(
                f"{format_bytes(entry.size_bytes)} · SHA-256 {entry.sha256[:12]}… · "
                f"{entry.quarantined_at[:19]}"
            ),
            font=font_mono(),
            text_color=COLOR_TEXT_MUTED,
            anchor="w",
        ).grid(row=1, column=0, padx=12, pady=(0, 10), sticky="ew")

        btn_box = ctk.CTkFrame(card, fg_color="transparent")
        btn_box.grid(row=0, column=1, rowspan=2, padx=12, pady=10, sticky="e")

        ctk.CTkButton(
            btn_box,
            text="Restore",
            width=76,
            height=28,
            corner_radius=8,
            border_width=BORDER_WIDTH,
            border_color=COLOR_BORDER,
            fg_color="transparent",
            hover_color=COLOR_PILL_HOVER,
            text_color=COLOR_TEXT,
            font=font_small(bold=True),
            command=lambda e=entry: self._on_restore_entry(e),
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            btn_box,
            text="Delete",
            width=72,
            height=28,
            corner_radius=8,
            border_width=BORDER_WIDTH,
            border_color=COLOR_DANGER_BORDER,
            fg_color="transparent",
            hover_color=COLOR_DANGER_GHOST_HOVER,
            text_color=COLOR_DANGER,
            font=font_small(bold=True),
            command=lambda e=entry: self._on_delete_entry(e),
        ).pack(side="left")

    def _on_restore_entry(self, entry: QuarantineEntry) -> None:
        qm = self.app.services.quarantine_manager
        overwrite = False
        if Path(entry.original_path).exists():
            overwrite = messagebox.askyesno(
                "Destination Exists",
                f"File already exists at:\n{entry.original_path}\n\nOverwrite it?",
            )
            if not overwrite:
                return

        try:
            restored = qm.restore_file(entry.quarantine_id, overwrite=overwrite)
        except (OSError, QuarantineError) as exc:
            messagebox.showerror("Restore Failed", str(exc))
            return

        self.app.set_status(f"Restored {restored.name}")
        self.refresh_quarantine()

    def _on_delete_entry(self, entry: QuarantineEntry) -> None:
        if not messagebox.askyesno(
            "Confirm Permanent Delete",
            f"Permanently delete quarantined file?\n\n{entry.original_path}\n\n"
            "This cannot be undone.",
        ):
            return
        try:
            self.app.services.quarantine_manager.delete_permanently(entry.quarantine_id)
        except QuarantineError as exc:
            messagebox.showerror("Delete Failed", str(exc))
            return

        self.app.set_status("Deleted quarantined item permanently.")
        self.refresh_quarantine()

    def _on_empty_quarantine(self) -> None:
        if not messagebox.askyesno(
            "Confirm Empty Vault",
            "Permanently delete ALL quarantined files?\n\nThis cannot be undone.",
        ):
            return
        try:
            result = self.app.services.quarantine_manager.empty_quarantine()
        except QuarantineError as exc:
            messagebox.showerror("Empty Vault Failed", str(exc))
            return
        if result.failed:
            messagebox.showwarning(
                "Partial Cleanup",
                f"Deleted {result.deleted_count} item(s); "
                f"{len(result.failed)} locked item(s) could not be removed.",
            )
        else:
            self.app.set_status(f"Emptied vault ({result.deleted_count} item(s) deleted).")
        self.refresh_quarantine()
