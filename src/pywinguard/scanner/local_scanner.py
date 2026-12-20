"""Read-only local repository, git history, and Windows persistence scanner."""

from __future__ import annotations

import csv
import io
import os
import subprocess
import sys
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from pywinguard.core.config import DEFAULT_MAX_FONT_BYTES, DEFAULT_MAX_TEXT_BYTES
from pywinguard.scanner.rule_engine import Finding, RuleEngine

SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".next",
        ".nuxt",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "target",
        "venv",
    }
)

_STARTUP_SCRIPT_SUFFIXES: frozenset[str] = frozenset(
    {".bat", ".cjs", ".cmd", ".js", ".mjs", ".ps1", ".vbs"}
)

_RUN_KEY_LOCATIONS: tuple[tuple[str, str], ...] = (
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
)


@dataclass(frozen=True, slots=True)
class ScanProgress:
    """Progress snapshot emitted to UI background workers."""

    phase: str
    message: str
    current: int
    total: int


ProgressCallback = Callable[[ScanProgress], None]


@dataclass(slots=True)
class LocalScanResult:
    """Aggregated result of a read-only local repository and/or persistence scan."""

    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    scanned_repos: int = 0
    cancelled: bool = False
    errors: list[str] = field(default_factory=list)


def _emit_progress(
    callback: ProgressCallback | None,
    phase: str,
    message: str,
    current: int,
    total: int,
) -> None:
    if callback is not None:
        callback(ScanProgress(phase=phase, message=message, current=current, total=total))


def _is_cancelled(cancel_event: threading.Event | None) -> bool:
    return cancel_event is not None and cancel_event.is_set()


def _is_workflow_file(rel_posix: str) -> bool:
    lowered = rel_posix.lower()
    in_workflows = lowered.startswith(".github/workflows/") or "/.github/workflows/" in lowered
    return in_workflows and (lowered.endswith(".yml") or lowered.endswith(".yaml"))


def _dedupe_findings(findings: Sequence[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for item in findings:
        key = (item.rule_id, item.location, item.local_path or "")
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


class LocalScanner:
    """Strictly read-only scanner for local project folders and Windows persistence."""

    def __init__(
        self,
        rule_engine: RuleEngine | None = None,
        *,
        max_text_bytes: int = DEFAULT_MAX_TEXT_BYTES,
        max_font_bytes: int = DEFAULT_MAX_FONT_BYTES,
        max_git_commits: int = 200,
    ) -> None:
        self.rule_engine = rule_engine if rule_engine is not None else RuleEngine()
        self.max_text_bytes = max_text_bytes
        self.max_font_bytes = max_font_bytes
        self.max_git_commits = max_git_commits

    def scan_directories(
        self,
        directories: Sequence[Path | str],
        *,
        include_git_history: bool = True,
        include_persistence: bool = False,
        progress_callback: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> LocalScanResult:
        """Scan one or more local directories and optionally Windows persistence."""
        result = LocalScanResult()
        total_steps = len(directories) + (1 if include_persistence else 0)

        for idx, raw_dir in enumerate(directories, start=1):
            if _is_cancelled(cancel_event):
                result.cancelled = True
                break

            root = Path(raw_dir)
            _emit_progress(
                progress_callback,
                "local_files",
                f"Scanning folder: {root}",
                idx - 1,
                max(total_steps, 1),
            )
            dir_result = self.scan_repository(
                root,
                include_git_history=include_git_history,
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )
            result.findings.extend(dir_result.findings)
            result.scanned_files += dir_result.scanned_files
            result.scanned_repos += dir_result.scanned_repos
            result.errors.extend(dir_result.errors)
            if dir_result.cancelled:
                result.cancelled = True
                break

        if include_persistence and not result.cancelled:
            if _is_cancelled(cancel_event):
                result.cancelled = True
            else:
                _emit_progress(
                    progress_callback,
                    "persistence",
                    "Scanning Windows persistence and active runners...",
                    len(directories),
                    max(total_steps, 1),
                )
                persistence_findings, persistence_errors = self._scan_persistence_with_errors(
                    progress_callback=progress_callback,
                    cancel_event=cancel_event,
                )
                result.findings.extend(persistence_findings)
                result.errors.extend(persistence_errors)
                if _is_cancelled(cancel_event):
                    result.cancelled = True

        result.findings = _dedupe_findings(result.findings)
        _emit_progress(
            progress_callback,
            "complete",
            "Local scan cancelled." if result.cancelled else "Local scan complete.",
            total_steps,
            max(total_steps, 1),
        )
        return result

    def scan_repository(
        self,
        root_dir: Path | str,
        *,
        include_git_history: bool = True,
        progress_callback: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> LocalScanResult:
        """Scan a local folder or repository tree without modifying any files."""
        result = LocalScanResult()
        root = Path(root_dir).resolve()
        if not root.is_dir():
            result.errors.append(f"Directory not found or not a folder: {root}")
            return result

        git_repos: list[Path] = []
        file_content_rules = self.rule_engine.rules_for_target("file_content")

        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            if _is_cancelled(cancel_event):
                result.cancelled = True
                return result

            current_dir = Path(dirpath)
            if ".git" in dirnames or (current_dir / ".git").is_file():
                git_repos.append(current_dir)

            dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIR_NAMES)

            for filename in sorted(filenames):
                if _is_cancelled(cancel_event):
                    result.cancelled = True
                    return result

                file_path = current_dir / filename
                result.scanned_files += 1
                self._scan_single_file(
                    file_path,
                    root=root,
                    has_file_content_rules=bool(file_content_rules),
                    result=result,
                )
                if result.scanned_files % 100 == 0:
                    _emit_progress(
                        progress_callback,
                        "local_files",
                        f"Scanned {result.scanned_files} files in {root.name}...",
                        result.scanned_files,
                        0,
                    )

        if include_git_history and not result.cancelled:
            for repo_dir in git_repos:
                if _is_cancelled(cancel_event):
                    result.cancelled = True
                    break
                result.scanned_repos += 1
                _emit_progress(
                    progress_callback,
                    "git_history",
                    f"Inspecting git log and branches in {repo_dir.name}...",
                    result.scanned_repos,
                    len(git_repos),
                )
                self._scan_git_repo(repo_dir, result)

        result.findings = _dedupe_findings(result.findings)
        return result

    def _scan_single_file(
        self,
        file_path: Path,
        *,
        root: Path,
        has_file_content_rules: bool,
        result: LocalScanResult,
    ) -> None:
        rel_posix = file_path.relative_to(root).as_posix()
        resolved_str = str(file_path.resolve())

        # Path-only and local-artifact rules never require opening the file.
        result.findings.extend(
            self.rule_engine.evaluate_text(
                "file_path",
                rel_posix,
                location=resolved_str,
                rel_path=rel_posix,
                local_path=resolved_str,
                quarantinable=True,
            )
        )
        result.findings.extend(
            self.rule_engine.evaluate_text(
                "local_artifact",
                resolved_str,
                location=resolved_str,
                rel_path=rel_posix,
                local_path=resolved_str,
                quarantinable=True,
            )
        )

        is_workflow = _is_workflow_file(rel_posix)
        matching_content_rules = (
            self.rule_engine.matching_rules_for_path("file_content", rel_posix)
            if has_file_content_rules
            else ()
        )

        if not is_workflow and not matching_content_rules:
            return

        try:
            size = file_path.stat().st_size
        except OSError as exc:
            result.errors.append(f"Unable to stat {resolved_str}: {exc}")
            return

        has_binary_rule = any(rule.is_binary_header_rule for rule in matching_content_rules)
        has_explicit_glob = any(bool(rule.file_globs) for rule in matching_content_rules)
        size_limit = self.max_font_bytes if has_binary_rule else self.max_text_bytes
        if size > size_limit:
            return

        try:
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            result.errors.append(f"Unable to read {resolved_str}: {exc}")
            return

        if is_workflow:
            result.findings.extend(
                self.rule_engine.evaluate_text(
                    "workflow_filename",
                    file_path.name,
                    location=resolved_str,
                    rel_path=file_path.name,
                    local_path=resolved_str,
                    quarantinable=True,
                )
            )
            workflow_text = raw_bytes.decode("utf-8", errors="ignore")
            result.findings.extend(
                self.rule_engine.evaluate_text(
                    "workflow_content",
                    workflow_text,
                    location=resolved_str,
                    rel_path=rel_posix,
                    local_path=resolved_str,
                    quarantinable=True,
                )
            )

        if matching_content_rules:
            # Skip binary blobs unless an explicit file_glob or binary header rule targets them.
            if not has_binary_rule and not has_explicit_glob and b"\x00" in raw_bytes[:4096]:
                return
            result.findings.extend(
                self.rule_engine.evaluate_bytes(
                    "file_content",
                    raw_bytes,
                    location=resolved_str,
                    rel_path=rel_posix,
                    local_path=resolved_str,
                    quarantinable=True,
                )
            )

    def _scan_git_repo(self, repo_dir: Path, result: LocalScanResult) -> None:
        log_cmd = [
            "git",
            "-C",
            str(repo_dir),
            "log",
            f"-n{self.max_git_commits}",
            "--format=%H%x09%s",
        ]
        try:
            proc = subprocess.run(
                log_cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                shell=False,
                check=False,
            )
        except FileNotFoundError:
            result.errors.append("git executable not found; skipped local git history scan.")
            return
        except (subprocess.TimeoutExpired, OSError) as exc:
            result.errors.append(f"git log failed in {repo_dir}: {exc}")
            return

        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if not line.strip():
                    continue
                sha, _, subject = line.partition("\t")
                location = f"{repo_dir} (commit {sha[:8]})"
                result.findings.extend(
                    self.rule_engine.evaluate_text(
                        "git_commit_message",
                        subject,
                        location=location,
                    )
                )
        elif "does not have any commits yet" not in proc.stderr.lower():
            stderr_msg = proc.stderr.strip() or f"exit code {proc.returncode}"
            result.errors.append(f"git log error in {repo_dir}: {stderr_msg}")

        branch_cmd = ["git", "-C", str(repo_dir), "branch", "-a", "--format=%(refname:short)"]
        try:
            branch_proc = subprocess.run(
                branch_cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                shell=False,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            result.errors.append(f"git branch check failed in {repo_dir}: {exc}")
            return

        if branch_proc.returncode == 0:
            for branch_name in branch_proc.stdout.splitlines():
                cleaned = branch_name.strip()
                if not cleaned:
                    continue
                result.findings.extend(
                    self.rule_engine.evaluate_text(
                        "git_branch_or_pr",
                        cleaned,
                        location=f"{repo_dir} (branch {cleaned})",
                    )
                )

    def scan_persistence(
        self,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> list[Finding]:
        """Scan Windows persistence points, active runners, and local stealer artifacts."""
        findings, _ = self._scan_persistence_with_errors(
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )
        return findings

    def _scan_persistence_with_errors(
        self,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[Finding], list[str]]:
        findings: list[Finding] = []
        errors: list[str] = []

        checks: tuple[tuple[str, Callable[[list[Finding], list[str]], None]], ...] = (
            ("Checking Windows Run registry keys...", self._scan_registry_run_keys),
            ("Checking Startup folders...", self._scan_startup_folders),
            ("Checking Scheduled Tasks...", self._scan_scheduled_tasks),
            ("Checking running processes and services...", self._scan_processes_and_services),
            ("Checking local stealer staging artifacts...", self._scan_local_stealer_artifacts),
        )

        for idx, (label, fn) in enumerate(checks, start=1):
            if _is_cancelled(cancel_event):
                break
            _emit_progress(progress_callback, "persistence", label, idx - 1, len(checks))
            fn(findings, errors)

        return _dedupe_findings(findings), errors

    def _evaluate_persistence_text(
        self,
        findings: list[Finding],
        raw_value: str,
        *,
        location: str,
        local_path: str | None = None,
        quarantinable: bool = False,
    ) -> None:
        findings.extend(
            self.rule_engine.evaluate_text(
                "windows_persistence",
                raw_value,
                location=location,
                local_path=local_path,
                quarantinable=quarantinable,
            )
        )
        expanded = os.path.expandvars(raw_value)
        if expanded != raw_value:
            findings.extend(
                self.rule_engine.evaluate_text(
                    "windows_persistence",
                    expanded,
                    location=location,
                    local_path=local_path,
                    quarantinable=quarantinable,
                )
            )

    def _scan_registry_run_keys(
        self,
        findings: list[Finding],
        errors: list[str],
    ) -> None:
        if sys.platform != "win32":
            return
        try:
            import winreg
        except ImportError:
            return

        hive_map = {
            "HKCU": winreg.HKEY_CURRENT_USER,
            "HKLM": winreg.HKEY_LOCAL_MACHINE,
        }

        for hive_name, subkey in _RUN_KEY_LOCATIONS:
            hive_handle = hive_map[hive_name]
            try:
                with winreg.OpenKey(hive_handle, subkey, 0, winreg.KEY_READ) as key:
                    index = 0
                    while True:
                        try:
                            val_name, val_data, _ = winreg.EnumValue(key, index)
                        except OSError:
                            break
                        index += 1
                        command = str(val_data)
                        location = f"{hive_name}\\{subkey}\\{val_name}"
                        self._evaluate_persistence_text(
                            findings,
                            f"{val_name}: {command}",
                            location=location,
                        )
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                errors.append(f"Permission denied reading {hive_name}\\{subkey}: {exc}")
            except OSError as exc:
                errors.append(f"Unable to read {hive_name}\\{subkey}: {exc}")

    def _scan_startup_folders(
        self,
        findings: list[Finding],
        errors: list[str],
    ) -> None:
        startup_dirs: list[Path] = []
        appdata = os.environ.get("APPDATA", "").strip()
        programdata = os.environ.get("PROGRAMDATA", "").strip()
        if appdata:
            startup_dirs.append(
                Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            )
        if programdata:
            startup_dirs.append(
                Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            )

        for folder in startup_dirs:
            if not folder.is_dir():
                continue
            try:
                entries = sorted(folder.iterdir())
            except OSError as exc:
                errors.append(f"Unable to list startup folder {folder}: {exc}")
                continue

            for entry in entries:
                if not entry.is_file():
                    continue
                resolved = str(entry.resolve())
                self._evaluate_persistence_text(
                    findings,
                    resolved,
                    location=resolved,
                    local_path=resolved,
                    quarantinable=True,
                )
                findings.extend(
                    self.rule_engine.evaluate_text(
                        "local_artifact",
                        resolved,
                        location=resolved,
                        local_path=resolved,
                        quarantinable=True,
                    )
                )
                if entry.suffix.lower() in _STARTUP_SCRIPT_SUFFIXES:
                    try:
                        if entry.stat().st_size <= self.max_text_bytes:
                            text = entry.read_text(encoding="utf-8", errors="ignore")
                            self._evaluate_persistence_text(
                                findings,
                                text,
                                location=resolved,
                                local_path=resolved,
                                quarantinable=True,
                            )
                    except OSError as exc:
                        errors.append(f"Unable to read startup script {resolved}: {exc}")

    def _scan_scheduled_tasks(
        self,
        findings: list[Finding],
        errors: list[str],
    ) -> None:
        if sys.platform != "win32":
            return

        try:
            proc = subprocess.run(
                ["schtasks", "/query", "/fo", "CSV", "/v"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                shell=False,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            errors.append(f"Scheduled task query skipped: {exc}")
            return

        if proc.returncode != 0 or not proc.stdout.strip():
            return

        reader = csv.DictReader(io.StringIO(proc.stdout))
        for row in reader:
            task_name = (row.get("TaskName") or "").strip()
            task_cmd = (row.get("Task To Run") or "").strip()
            if not task_name and not task_cmd:
                continue
            combined = f"{task_name} | {task_cmd}"
            self._evaluate_persistence_text(
                findings,
                combined,
                location=f"Scheduled Task: {task_name or '<unnamed>'}",
            )

    def _scan_processes_and_services(
        self,
        findings: list[Finding],
        errors: list[str],
    ) -> None:
        try:
            for proc in psutil.process_iter(["pid", "name", "cmdline", "exe"]):
                try:
                    info = proc.info
                    name = info.get("name") or ""
                    cmdline = " ".join(info.get("cmdline") or ())
                    exe = info.get("exe") or ""
                    pid = info.get("pid")
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue

                combined = " ".join(part for part in (name, exe, cmdline) if part)
                if combined:
                    self._evaluate_persistence_text(
                        findings,
                        combined,
                        location=f"Process {name} (PID {pid})",
                    )
        except OSError as exc:
            errors.append(f"Process scan error: {exc}")

        win_service_iter = getattr(psutil, "win_service_iter", None)
        if win_service_iter is None or sys.platform != "win32":
            return

        try:
            for service in win_service_iter():
                try:
                    svc_name = service.name()
                    display_name = service.display_name()
                    binpath = service.binpath() or ""
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    continue

                combined = f"{svc_name} | {display_name} | {binpath}"
                self._evaluate_persistence_text(
                    findings,
                    combined,
                    location=f"Windows Service: {svc_name}",
                )
        except (OSError, Exception) as exc:
            errors.append(f"Windows service scan error: {exc}")

    def _scan_local_stealer_artifacts(
        self,
        findings: list[Finding],
        errors: list[str],
    ) -> None:
        appdata = os.environ.get("APPDATA", "").strip()
        localappdata = os.environ.get("LOCALAPPDATA", "").strip()
        temp_dir = os.environ.get("TEMP", "").strip()

        if appdata:
            global_tasks = Path(appdata) / "Code" / "User" / "tasks.json"
            if global_tasks.is_file():
                try:
                    if global_tasks.stat().st_size <= self.max_text_bytes:
                        raw_bytes = global_tasks.read_bytes()
                        resolved = str(global_tasks.resolve())
                        findings.extend(
                            self.rule_engine.evaluate_bytes(
                                "file_content",
                                raw_bytes,
                                location=resolved,
                                rel_path=".vscode/tasks.json",
                                local_path=resolved,
                                quarantinable=True,
                            )
                        )
                except OSError as exc:
                    errors.append(f"Unable to read global VS Code tasks.json: {exc}")

        candidate_dirs: list[Path] = [Path.home()]
        for env_dir in (appdata, localappdata, temp_dir):
            if env_dir:
                candidate_dirs.append(Path(env_dir))

        seen_dirs: set[Path] = set()
        for base in candidate_dirs:
            resolved_dir = base.resolve()
            if resolved_dir in seen_dirs or not resolved_dir.is_dir():
                continue
            seen_dirs.add(resolved_dir)

            try:
                children = list(resolved_dir.iterdir())
            except OSError as exc:
                errors.append(f"Unable to inspect artifact folder {resolved_dir}: {exc}")
                continue

            for child in children:
                child_str = str(child.resolve())
                # Append trailing slash for directory artifacts so directory regexes match cleanly.
                eval_str = f"{child_str}{os.sep}" if child.is_dir() else child_str
                findings.extend(
                    self.rule_engine.evaluate_text(
                        "local_artifact",
                        eval_str,
                        location=child_str,
                        local_path=child_str if child.is_file() else None,
                        quarantinable=child.is_file(),
                    )
                )
