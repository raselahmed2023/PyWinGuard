"""Read-only local repository, git history, and Windows persistence scanner."""

from __future__ import annotations

import csv
import io
import os
import stat
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

import psutil

from pywinguard.core.config import DEFAULT_MAX_FONT_BYTES, DEFAULT_MAX_TEXT_BYTES
from pywinguard.core.system import find_git, is_link_like, is_link_stat, run_tool, system_tool
from pywinguard.scanner.git_safety import find_unsafe_git_metadata
from pywinguard.scanner.rule_engine import Finding, RuleEngine, decode_text
from pywinguard.scanner.shell_link import shortcut_command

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
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
)

# A scanned repository controls its own .git/config, and git runs programs named there: for
# example, log.showSignature makes "git log" launch gpg.program. Override those settings.
_GIT_SAFE_OPTIONS: tuple[str, ...] = (
    "--no-pager",
    "--no-replace-objects",
    "-c",
    "log.showSignature=false",
    "-c",
    "core.fsmonitor=false",
    "-c",
    f"core.hooksPath={os.devnull}",
)

# Column positions in "schtasks /query /fo CSV /v". Header names are translated by Windows.
# Developer tools often run scripts from Temp, so this rule means less for a running process.
_HIDDEN_LAUNCH_RULE = "PR-010"
_TASK_NAME_COLUMN = 1
_TASK_COMMAND_COLUMN = 8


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


def _git_environment() -> dict[str, str]:
    """Return an environment that stops git from prompting, locking, or using the network."""
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(
        {
            "GIT_ALLOW_PROTOCOL": "none",  # A partial clone must not fetch missing objects.
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def _rule_base(root: Path) -> Path:
    """Return the folder that rule paths are relative to.

    Rules name paths such as ``.github/workflows``, which must also match when the user picks
    that folder itself.
    """
    if root.name.lower() == "workflows" and root.parent.name.lower() == ".github":
        return root.parent.parent
    return root.parent if root.name.lower() in {".github", ".vscode"} else root


@dataclass(frozen=True, slots=True)
class _Folder:
    path: Path
    filenames: list[str]
    is_git_repo: bool


def _walk_folders(root: Path, errors: list[str]) -> Iterator[_Folder]:
    """Walk ``root`` without touching link targets, recording folders that cannot be opened.

    ``os.walk`` skips unreadable folders silently and asks Windows about the target of every
    link, which contacts the server when a link points at a network share.
    """
    pending = [root]
    while pending:
        current = pending.pop()
        try:
            with os.scandir(current) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as exc:
            errors.append(f"Folder could not be opened: {current} ({exc.strerror or exc})")
            continue

        subfolders: list[Path] = []
        filenames: list[str] = []
        is_git_repo = False
        for entry in entries:
            is_git_repo = is_git_repo or entry.name == ".git"
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                errors.append(f"Unable to inspect {entry.path}: {exc}")
                continue
            attributes = getattr(info, "st_file_attributes", 0)
            if stat.S_ISDIR(info.st_mode) or attributes & stat.FILE_ATTRIBUTE_DIRECTORY:
                if entry.name not in SKIP_DIR_NAMES and not is_link_stat(info):
                    subfolders.append(Path(entry.path))
            else:
                filenames.append(entry.name)
        pending.extend(reversed(subfolders))
        yield _Folder(current, filenames, is_git_repo)


def _read_capped(file_path: Path, size: int, limit: int) -> bytes:
    """Read a whole file, or its first and last parts when it is larger than ``limit``."""
    if size <= limit:
        return file_path.read_bytes()
    half = limit // 2
    with file_path.open("rb") as handle:
        head = handle.read(half)
        handle.seek(size - half)
        return head + handle.read(half)


def _link_stays_inside(link: Path, root: Path) -> bool:
    """Check a symlink's target textually, without opening it.

    Opening a link that points at a network share would send the user's credentials there.
    """
    try:
        target = os.path.normpath(os.path.join(link.parent, os.readlink(link)))
    except OSError:
        return False
    target = target.removeprefix("\\\\?\\")
    return Path(target).is_relative_to(root) and not is_link_like(target)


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
        max_git_commits: int = 1000,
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

        for folder in _walk_folders(root, result.errors):
            if _is_cancelled(cancel_event):
                result.cancelled = True
                return result

            if folder.is_git_repo:
                git_repos.append(folder.path)

            for filename in folder.filenames:
                if _is_cancelled(cancel_event):
                    result.cancelled = True
                    return result

                file_path = folder.path / filename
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
        rel_posix = file_path.relative_to(_rule_base(root)).as_posix()
        # Links are reported in place: moving one to quarantine would move its target instead.
        is_link = is_link_like(file_path)
        resolved_str = str(file_path)

        # Path-only and local-artifact rules never require opening the file.
        result.findings.extend(
            self.rule_engine.evaluate_text(
                "file_path",
                rel_posix,
                location=resolved_str,
                rel_path=rel_posix,
                local_path=resolved_str,
                quarantinable=not is_link,
            )
        )
        result.findings.extend(
            self.rule_engine.evaluate_text(
                "local_artifact",
                resolved_str,
                location=resolved_str,
                rel_path=rel_posix,
                local_path=resolved_str,
                quarantinable=not is_link,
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
        if is_link and not _link_stays_inside(file_path, root):
            result.errors.append(f"Not followed, link leads outside the folder: {resolved_str}")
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
            result.errors.append(
                f"Only the start and end of this large file were checked: {resolved_str}"
            )

        try:
            raw_bytes = _read_capped(file_path, size, size_limit)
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
                    quarantinable=not is_link,
                )
            )
            workflow_text = decode_text(raw_bytes)
            result.findings.extend(
                self.rule_engine.evaluate_text(
                    "workflow_content",
                    workflow_text,
                    location=resolved_str,
                    rel_path=rel_posix,
                    local_path=resolved_str,
                    quarantinable=not is_link,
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
                    quarantinable=not is_link,
                )
            )

    def _scan_git_repo(self, repo_dir: Path, result: LocalScanResult) -> None:
        git = find_git()
        if git is None:
            message = "git executable not found; skipped local git history scan."
            if message not in result.errors:
                result.errors.append(message)
            return

        base_cmd = [git, *_GIT_SAFE_OPTIONS, "-C", str(repo_dir)]
        env = _git_environment()
        try:
            unsafe = find_unsafe_git_metadata(git, repo_dir, env)
        except (subprocess.TimeoutExpired, OSError) as exc:
            unsafe = f"its git settings could not be checked ({exc})"
        if unsafe is not None:
            result.errors.append(f"Git history not checked in {repo_dir}: {unsafe}.")
            return

        log_cmd = [
            *base_cmd,
            "log",
            "--all",
            "--encoding=UTF-8",
            "--no-show-signature",
            f"-n{self.max_git_commits}",
            "--format=%H%x09%s",
        ]
        try:
            proc = run_tool(log_cmd, timeout=30, env=env)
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

        branch_cmd = [
            *base_cmd,
            "for-each-ref",
            "--format=%(refname:short)",
            "refs/heads",
            "refs/remotes",
        ]
        try:
            branch_proc = run_tool(branch_cmd, timeout=30, env=env)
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
        else:
            detail = branch_proc.stderr.strip() or f"exit code {branch_proc.returncode}"
            result.errors.append(f"git branch error in {repo_dir}: {detail}")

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
                try:
                    if not entry.is_file():
                        continue
                    resolved = str(entry.resolve())
                except OSError as exc:
                    errors.append(f"Unable to inspect startup item {entry}: {exc}")
                    continue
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
                suffix = entry.suffix.lower()
                if suffix != ".lnk" and suffix not in _STARTUP_SCRIPT_SUFFIXES:
                    continue
                try:
                    raw = _read_capped(entry, entry.stat().st_size, self.max_text_bytes)
                except OSError as exc:
                    errors.append(f"Unable to read startup item {resolved}: {exc}")
                    continue
                self._evaluate_persistence_text(
                    findings,
                    shortcut_command(raw) if suffix == ".lnk" else decode_text(raw),
                    location=resolved,
                    local_path=resolved,
                    quarantinable=True,
                )

    def _scan_scheduled_tasks(
        self,
        findings: list[Finding],
        errors: list[str],
    ) -> None:
        if sys.platform != "win32":
            return

        try:
            proc = run_tool(
                [system_tool("schtasks.exe"), "/query", "/fo", "CSV", "/v"],
                timeout=60,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            errors.append(f"Scheduled task query skipped: {exc}")
            return

        # schtasks can fail on one damaged task and still list all the others.
        if proc.returncode != 0:
            detail = proc.stderr.strip() or f"exit code {proc.returncode}"
            errors.append(f"Scheduled task list may be incomplete: {detail}")

        header: list[str] | None = None
        for row in csv.reader(io.StringIO(proc.stdout)):
            if header is None:
                header = row
                continue
            if row == header or len(row) <= _TASK_COMMAND_COLUMN:
                continue
            task_name = row[_TASK_NAME_COLUMN].strip()
            task_cmd = row[_TASK_COMMAND_COLUMN].strip()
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
                    matches: list[Finding] = []
                    self._evaluate_persistence_text(
                        matches,
                        combined,
                        location=f"Process {name} (PID {pid})",
                    )
                    findings.extend(
                        replace(match, severity="medium")
                        if match.rule_id == _HIDDEN_LAUNCH_RULE
                        else match
                        for match in matches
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
        except Exception as exc:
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
                child_str = str(child)
                try:
                    is_directory = child.is_dir()
                    can_quarantine = child.is_file() and not is_link_like(child)
                except OSError as exc:
                    errors.append(f"Unable to inspect {child_str}: {exc}")
                    is_directory = can_quarantine = False
                # Append trailing slash for directory artifacts so directory regexes match cleanly.
                eval_str = f"{child_str}{os.sep}" if is_directory else child_str
                findings.extend(
                    self.rule_engine.evaluate_text(
                        "local_artifact",
                        eval_str,
                        location=child_str,
                        local_path=child_str if can_quarantine else None,
                        quarantinable=can_quarantine,
                    )
                )
