"""Security Scanner tab: Local/GitHub scan controls, findings list, and Quarantine vault."""

from __future__ import annotations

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
from pywinguard.ui.app import SEVERITY_COLORS, format_bytes

if TYPE_CHECKING:
    from pywinguard.ui.app import PyWinGuardApp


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
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_scan_controls()
        self._build_results_tabs()
        self.refresh_quarantine()

    def _build_header(self) -> None:
        header_row = ctk.CTkFrame(self, fg_color="transparent")
        header_row.grid(row=0, column=0, padx=8, pady=(4, 8), sticky="ew")
        header_row.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header_row,
            text="Supply-Chain Security Scanner",
            font=ctk.CTkFont(size=22, weight="bold"),
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            header_row,
            text="Read-only by default • PolinRider • GhostAction • wfx",
            font=ctk.CTkFont(size=12),
            text_color=("gray40", "gray70"),
        ).grid(row=0, column=1, sticky="e")

    def _build_scan_controls(self) -> None:
        controls = ctk.CTkFrame(self, fg_color="transparent")
        controls.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="ew")
        controls.grid_columnconfigure((0, 1), weight=1)

        # Local scan card
        local_card = ctk.CTkFrame(controls, corner_radius=10)
        local_card.grid(row=0, column=0, padx=(0, 6), sticky="nsew")
        local_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            local_card,
            text="Local Folder & Persistence Scan",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, columnspan=2, padx=14, pady=(10, 6), sticky="w")

        self.folder_entry = ctk.CTkEntry(
            local_card,
            placeholder_text="Select local project or workspace folder...",
        )
        self.folder_entry.insert(0, str(Path.cwd()))
        self.folder_entry.grid(row=1, column=0, padx=(14, 6), pady=4, sticky="ew")

        ctk.CTkButton(
            local_card,
            text="Browse...",
            width=88,
            command=self._browse_folder,
        ).grid(row=1, column=1, padx=(0, 14), pady=4)

        self.persistence_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            local_card,
            text="Scan Windows Persistence & Self-Hosted Runners",
            variable=self.persistence_var,
        ).grid(row=2, column=0, columnspan=2, padx=14, pady=(6, 8), sticky="w")

        ctk.CTkButton(
            local_card,
            text="Start Local Scan",
            command=self._start_local_scan,
        ).grid(row=3, column=0, columnspan=2, padx=14, pady=(2, 12), sticky="ew")

        # GitHub remote scan card
        gh_card = ctk.CTkFrame(controls, corner_radius=10)
        gh_card.grid(row=0, column=1, padx=(6, 0), sticky="nsew")
        gh_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            gh_card,
            text="Remote GitHub Scan (Read-Only)",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(10, 6), sticky="w")

        self.pat_entry = ctk.CTkEntry(
            gh_card,
            show="*",
            placeholder_text="Optional fine-grained read-only PAT (in memory only)",
        )
        self.pat_entry.grid(row=1, column=0, padx=14, pady=4, sticky="ew")

        self.github_user_entry = ctk.CTkEntry(
            gh_card,
            placeholder_text="Or public GitHub username (when no PAT entered)",
        )
        self.github_user_entry.grid(row=2, column=0, padx=14, pady=(4, 8), sticky="ew")

        ctk.CTkButton(
            gh_card,
            text="Start GitHub Scan",
            command=self._start_github_scan,
        ).grid(row=3, column=0, padx=14, pady=(2, 12), sticky="ew")

    def _build_results_tabs(self) -> None:
        self.tabview = ctk.CTkTabview(self)
        self.tabview.grid(row=2, column=0, padx=8, pady=(0, 8), sticky="nsew")

        findings_tab = self.tabview.add("Scan Findings")
        findings_tab.grid_columnconfigure(0, weight=1)
        findings_tab.grid_rowconfigure(1, weight=1)

        self.findings_summary_label = ctk.CTkLabel(
            findings_tab,
            text="Run a local or GitHub scan to inspect repositories and persistence points.",
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
        )
        self.findings_summary_label.grid(row=0, column=0, padx=8, pady=(4, 6), sticky="ew")

        self.findings_scroll = ctk.CTkScrollableFrame(findings_tab)
        self.findings_scroll.grid(row=1, column=0, padx=4, pady=(0, 4), sticky="nsew")
        self.findings_scroll.grid_columnconfigure(0, weight=1)

        quarantine_tab = self.tabview.add("Quarantine Vault")
        quarantine_tab.grid_columnconfigure(0, weight=1)
        quarantine_tab.grid_rowconfigure(1, weight=1)

        q_toolbar = ctk.CTkFrame(quarantine_tab, fg_color="transparent")
        q_toolbar.grid(row=0, column=0, padx=8, pady=(4, 6), sticky="ew")
        q_toolbar.grid_columnconfigure(0, weight=1)

        self.quarantine_summary_label = ctk.CTkLabel(
            q_toolbar,
            text="Quarantined items: 0",
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
        )
        self.quarantine_summary_label.grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            q_toolbar,
            text="Refresh",
            width=90,
            command=self.refresh_quarantine,
        ).grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            q_toolbar,
            text="Empty Quarantine",
            width=140,
            fg_color="#DC2626",
            hover_color="#B91C1C",
            command=self._on_empty_quarantine,
        ).grid(row=0, column=2)

        self.quarantine_scroll = ctk.CTkScrollableFrame(quarantine_tab)
        self.quarantine_scroll.grid(row=1, column=0, padx=4, pady=(0, 4), sticky="nsew")
        self.quarantine_scroll.grid_columnconfigure(0, weight=1)

    def _browse_folder(self) -> None:
        selected = filedialog.askdirectory(
            initialdir=self.folder_entry.get().strip() or str(Path.cwd()),
            title="Select Folder or Repository to Scan",
        )
        if selected:
            self.folder_entry.delete(0, "end")
            self.folder_entry.insert(0, selected)

    def _start_local_scan(self) -> None:
        folder = self.folder_entry.get().strip()
        if not folder or not Path(folder).is_dir():
            messagebox.showwarning("Invalid Folder", "Please select an existing folder to scan.")
            return

        include_persistence = bool(self.persistence_var.get())

        def _done(result: LocalScanResult, cancelled: bool) -> None:
            label = f"Local Scan ({result.scanned_files} files, {result.scanned_repos} repos)" + (
                " [Cancelled]" if cancelled else ""
            )
            self.display_findings(result.findings, source_label=label, errors=result.errors)

        self.app.run_background_task(
            "Local Security Scan",
            self.app.services.local_scanner.scan_directories,
            [folder],
            include_git_history=True,
            include_persistence=include_persistence,
            on_complete=_done,
        )

    def _start_github_scan(self) -> None:
        # Read PAT directly from Entry memory without persisting anywhere.
        token = self.pat_entry.get().strip() or None
        username = self.github_user_entry.get().strip() or None
        if token is None and username is None:
            messagebox.showwarning(
                "GitHub Credentials Needed",
                "Enter a fine-grained read-only PAT or a public GitHub username.",
            )
            return

        def _done(result: GitHubScanResult, cancelled: bool) -> None:
            label = f"GitHub Scan ({result.username or 'user'}, {result.scanned_repos} repos)" + (
                " [Cancelled]" if cancelled else ""
            )
            self.display_findings(result.findings, source_label=label, errors=result.errors)

        self.app.run_background_task(
            "GitHub Security Scan",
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
    ) -> None:
        """Render scan findings into the Findings list."""
        self._findings = list(findings)
        for child in self.findings_scroll.winfo_children():
            child.destroy()

        summary_text = f"{source_label}: {summarize_findings(self._findings)}"
        if errors:
            summary_text += f" ({len(errors)} warning(s))"
        self.findings_summary_label.configure(text=summary_text)
        self.tabview.set("Scan Findings")

        if not self._findings:
            ctk.CTkLabel(
                self.findings_scroll,
                text="Clean — no PolinRider, GhostAction, or wfx indicators matched.",
                text_color="#16A34A",
                font=ctk.CTkFont(size=14, weight="bold"),
            ).grid(row=0, column=0, padx=12, pady=24, sticky="w")
            return

        for idx, finding in enumerate(self._findings):
            self._render_finding_card(idx, finding)

    def _render_finding_card(self, row_idx: int, finding: Finding) -> None:
        card = ctk.CTkFrame(self.findings_scroll, corner_radius=8)
        card.grid(row=row_idx, column=0, padx=6, pady=5, sticky="ew")
        card.grid_columnconfigure(1, weight=1)

        sev_color = SEVERITY_COLORS.get(finding.severity.lower(), "#4B5563")
        badge = ctk.CTkLabel(
            card,
            text=finding.severity.upper(),
            fg_color=sev_color,
            text_color="white",
            corner_radius=6,
            width=82,
            height=24,
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        badge.grid(row=0, column=0, padx=(10, 8), pady=(10, 4), sticky="nw")

        title = f"[{finding.rule_id}] {finding.rule_name} ({finding.campaign})"
        ctk.CTkLabel(
            card,
            text=title,
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
        ).grid(row=0, column=1, padx=(0, 8), pady=(10, 4), sticky="ew")

        action_btn: ctk.CTkButton | None = None
        if finding.quarantinable and finding.local_path:
            action_btn = ctk.CTkButton(
                card,
                text="Quarantine",
                width=115,
                height=28,
                fg_color="#D97706",
                hover_color="#B45309",
            )
            action_btn.configure(
                command=lambda f=finding, b=action_btn: self._on_quarantine_finding(f, b)
            )
            action_btn.grid(row=0, column=2, padx=10, pady=(10, 4), sticky="ne")
        elif finding.url:
            action_btn = ctk.CTkButton(
                card,
                text="Open in Browser",
                width=125,
                height=28,
                command=lambda u=finding.url: self._open_finding_url(u),
            )
            action_btn.grid(row=0, column=2, padx=10, pady=(10, 4), sticky="ne")

        detail_lines = [
            f"Location: {finding.location}",
            f"Evidence: {finding.evidence}",
        ]
        if finding.remediation:
            detail_lines.append(f"Remediation: {finding.remediation}")

        ctk.CTkLabel(
            card,
            text="\n".join(detail_lines),
            justify="left",
            anchor="w",
            wraplength=760,
            font=ctk.CTkFont(size=12),
            text_color=("gray25", "gray80"),
        ).grid(row=1, column=1, columnspan=2, padx=(0, 10), pady=(0, 10), sticky="ew")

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
            f"Move flagged file to Quarantine?\n\n{target}\n\n"
            "You can restore or permanently delete it from the Quarantine Vault tab.",
        ):
            return

        try:
            self.app.services.quarantine_manager.quarantine_file(
                target,
                rule_id=finding.rule_id,
                campaign=finding.campaign,
            )
        except (FileNotFoundError, QuarantineError) as exc:
            messagebox.showerror("Quarantine Failed", str(exc))
            return

        button.configure(text="Quarantined", state="disabled", fg_color=("gray70", "gray30"))
        self.app.set_status(f"Quarantined {target.name}")
        self.refresh_quarantine()

    def refresh_quarantine(self) -> None:
        """Reload and render all entries from the Quarantine Vault."""
        for child in self.quarantine_scroll.winfo_children():
            child.destroy()

        try:
            entries = self.app.services.quarantine_manager.list_quarantined()
        except QuarantineError as exc:
            self.quarantine_summary_label.configure(text=f"Error reading quarantine: {exc}")
            return

        self.quarantine_summary_label.configure(text=f"Quarantined items: {len(entries)}")
        if not entries:
            ctk.CTkLabel(
                self.quarantine_scroll,
                text="Quarantine Vault is empty.",
                text_color=("gray40", "gray70"),
            ).grid(row=0, column=0, padx=12, pady=20, sticky="w")
            return

        for idx, entry in enumerate(entries):
            self._render_quarantine_card(idx, entry)

    def _render_quarantine_card(self, row_idx: int, entry: QuarantineEntry) -> None:
        card = ctk.CTkFrame(self.quarantine_scroll, corner_radius=8)
        card.grid(row=row_idx, column=0, padx=6, pady=4, sticky="ew")
        card.grid_columnconfigure(0, weight=1)

        info_text = (
            f"[{entry.rule_id}] {entry.original_path}\n"
            f"Size: {format_bytes(entry.size_bytes)} • SHA-256: {entry.sha256[:16]}... • "
            f"Quarantined: {entry.quarantined_at}"
        )
        ctk.CTkLabel(
            card,
            text=info_text,
            justify="left",
            anchor="w",
            wraplength=640,
            font=ctk.CTkFont(size=12),
        ).grid(row=0, column=0, padx=12, pady=10, sticky="ew")

        btn_box = ctk.CTkFrame(card, fg_color="transparent")
        btn_box.grid(row=0, column=1, padx=10, pady=8, sticky="e")

        ctk.CTkButton(
            btn_box,
            text="Restore",
            width=84,
            height=28,
            command=lambda e=entry: self._on_restore_entry(e),
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            btn_box,
            text="Delete",
            width=84,
            height=28,
            fg_color="#DC2626",
            hover_color="#B91C1C",
            command=lambda e=entry: self._on_delete_entry(e),
        ).pack(side="left")

    def _on_restore_entry(self, entry: QuarantineEntry) -> None:
        qm = self.app.services.quarantine_manager
        overwrite = False
        if Path(entry.original_path).exists():
            overwrite = messagebox.askyesno(
                "Destination Exists",
                f"A file already exists at:\n{entry.original_path}\n\nOverwrite it?",
            )
            if not overwrite:
                return

        try:
            restored = qm.restore_file(entry.quarantine_id, overwrite=overwrite)
        except QuarantineError as exc:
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

        self.app.set_status("Deleted quarantined file permanently.")
        self.refresh_quarantine()

    def _on_empty_quarantine(self) -> None:
        if not messagebox.askyesno(
            "Confirm Empty Quarantine",
            "Permanently delete ALL files currently inside Quarantine?\n\nThis cannot be undone.",
        ):
            return
        result = self.app.services.quarantine_manager.empty_quarantine()
        if result.failed:
            messagebox.showwarning(
                "Partial Cleanup",
                f"Deleted {result.deleted_count} item(s), "
                f"but {len(result.failed)} locked item(s) could not be removed.",
            )
        else:
            self.app.set_status(f"Emptied quarantine ({result.deleted_count} item(s) deleted).")
        self.refresh_quarantine()
