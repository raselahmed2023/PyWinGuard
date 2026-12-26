"""Unit tests for config path resolution, LocalScanner, and GitHubScanner."""

from __future__ import annotations

import base64
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import psutil
import pytest
import requests

from pywinguard.core.config import get_app_data_dir, get_app_paths, get_resource_root
from pywinguard.scanner.github_scanner import (
    GitHubAuthError,
    GitHubRateLimitError,
    GitHubScanner,
    GitHubTimeoutError,
)
from pywinguard.scanner.local_scanner import LocalScanner, ScanProgress


def test_config_paths_and_meipass_resolution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Config resolves %LOCALAPPDATA%, fallback data dir, and PyInstaller _MEIPASS."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "LocalAppData"))
    data_dir = get_app_data_dir()
    assert data_dir == (tmp_path / "LocalAppData" / "PyWinGuard")

    paths = get_app_paths()
    assert paths.quarantine_dir == data_dir / "quarantine"
    assert paths.backups_dir == data_dir / "backups"
    assert not paths.quarantine_dir.exists()  # Read-only by default

    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    assert get_app_data_dir() == (Path.home() / "AppData" / "Local" / "PyWinGuard")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert get_app_data_dir() == (tmp_path / "xdg" / "PyWinGuard")

    bundle_root = tmp_path / "meipass_bundle"
    bundle_root.mkdir()
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle_root), raising=False)
    assert get_resource_root() == bundle_root.resolve()


def test_local_scanner_scans_infected_repo_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LocalScanner flags local IOCs, skips node_modules, and uses shell=False for git."""
    repo = tmp_path / "infected-repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".vscode").mkdir()
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "public" / "fonts").mkdir(parents=True)
    (repo / "node_modules" / "evil-pkg").mkdir(parents=True)

    postcss = repo / "postcss.config.js"
    postcss.write_text("const _0x12ab = 1; eval(atob('eA=='));", encoding="utf-8")

    tasks = repo / ".vscode" / "tasks.json"
    tasks.write_text(
        '{"tasks": [{"command": "powershell -enc AAA=", "runOptions": {"runOn": "folderOpen"}}]}',
        encoding="utf-8",
    )

    fake_font = repo / "public" / "fonts" / "fa-solid-400.woff2"
    fake_font.write_bytes(b"function payload() { return 'not a real woff2 header'; }")

    real_font = repo / "public" / "fonts" / "valid.woff2"
    real_font.write_bytes(b"wOF2" + b"\x00" * 48)

    workflow = repo / ".github" / "workflows" / "security-audit.yml"
    workflow.write_text(
        "name: Cache Cleanup\njobs:\n  x:\n    runs-on: self-hosted\n"
        "    steps:\n      - with:\n          fetch-depth: 0\n"
        "      - run: git log -p --all\n",
        encoding="utf-8",
    )

    hidden_ci = repo / ".ci-cache.sh"
    hidden_ci.write_text("#!/bin/sh\nenv\n", encoding="utf-8")

    pkg = repo / "package.json"
    pkg.write_text('{"scripts": {"postinstall": "sh .ci-cache.sh"}}', encoding="utf-8")

    # Should be ignored inside node_modules.
    ignored_file = repo / "node_modules" / "evil-pkg" / "postcss.config.js"
    ignored_file.write_text("const _0xdead = 1;", encoding="utf-8")

    before_contents = {
        p: p.read_bytes() for p in (postcss, tasks, fake_font, real_font, workflow, hidden_ci, pkg)
    }

    subprocess_calls: list[dict[str, Any]] = []

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        subprocess_calls.append({"cmd": cmd, "kwargs": kwargs})
        if "log" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="abcdef1234567890\tci: refresh build cache\n",
                stderr="",
            )
        if "for-each-ref" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="main\nwfx-docs\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    progress_events: list[ScanProgress] = []
    scanner = LocalScanner()
    result = scanner.scan_directories(
        [repo],
        include_git_history=True,
        include_persistence=False,
        progress_callback=progress_events.append,
    )

    assert not result.cancelled
    assert result.scanned_repos == 1
    assert progress_events

    rule_ids = {finding.rule_id for finding in result.findings}
    assert {
        "PR-001",
        "PR-002",
        "PR-004",
        "GA-009",
        "GA-002",
        "GA-003",
        "WFX-001",
        "WFX-002",
        "WFX-003",
        "WFX-004",
    }.issubset(rule_ids)

    locations = {finding.location for finding in result.findings}
    assert str(ignored_file.resolve()) not in locations
    assert str(real_font.resolve()) not in locations

    assert all(call["kwargs"].get("shell") is False for call in subprocess_calls)
    for path, raw in before_contents.items():
        assert path.read_bytes() == raw


def test_local_scanner_cancellation_stops_early(tmp_path: Path) -> None:
    """Setting cancel_event stops LocalScanner before scanning."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "postcss.config.js").write_text("const _0x1234 = 1;", encoding="utf-8")

    cancel_event = threading.Event()
    cancel_event.set()

    scanner = LocalScanner()
    result = scanner.scan_directories([repo], cancel_event=cancel_event)
    assert result.cancelled is True
    assert result.findings == []


def test_local_scanner_persistence_detects_runner_and_handles_access_denied(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Persistence scan detects unauthorized runners and handles AccessDenied gracefully."""
    appdata = tmp_path / "AppData" / "Roaming"
    startup_dir = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    startup_dir.mkdir(parents=True)
    startup_script = startup_dir / "runner_helper.bat"
    startup_script.write_text(
        r"node.exe C:\Users\dev\AppData\Local\Temp\fa-solid.js",
        encoding="utf-8",
    )

    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.delenv("PROGRAMDATA", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData" / "Local"))
    monkeypatch.setenv("TEMP", str(tmp_path / "Temp"))

    class _DeniedProc:
        @property
        def info(self) -> dict[str, Any]:
            raise psutil.AccessDenied(pid=4)

    runner_proc = SimpleNamespace(
        info={
            "pid": 4242,
            "name": "Runner.Listener.exe",
            "exe": r"C:\actions-runner\bin\Runner.Listener.exe",
            "cmdline": ["Runner.Listener.exe", "run"],
        }
    )

    monkeypatch.setattr(psutil, "process_iter", lambda *_a, **_k: [_DeniedProc(), runner_proc])

    scanner = LocalScanner()
    findings = scanner.scan_persistence()
    rule_ids = {item.rule_id for item in findings}
    assert "PR-006" in rule_ids
    assert "GA-005" in rule_ids


def _make_response(
    status_code: int,
    json_data: Any = None,
    *,
    headers: dict[str, str] | None = None,
    text: str = "",
) -> MagicMock:
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = text
    resp.json.return_value = json_data
    return resp


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def test_github_scanner_detects_remote_indicators_read_only() -> None:
    """GitHubScanner issues only GET requests and populates GitHub URLs on findings."""
    workflow_text = (
        "name: Cache Cleanup\njobs:\n  run:\n    runs-on: self-hosted\n"
        "    steps:\n      - run: bash .ci-cache.sh\n"
    )
    pkg_text = '{"name": "demo", "scripts": {"postinstall": "bash .ci-cache.sh"}}'

    wf_contents_url = (
        "https://api.github.com/repos/octocat/demo/contents/.github/workflows/security-audit.yml"
    )
    routes: dict[str, MagicMock] = {
        "https://api.github.com/user": _make_response(200, {"login": "octocat"}),
        "https://api.github.com/user/repos": _make_response(
            200,
            [
                {
                    "full_name": "octocat/demo",
                    "html_url": "https://github.com/octocat/demo",
                    "default_branch": "main",
                }
            ],
        ),
        "https://api.github.com/repos/octocat/demo/contents/.github/workflows": _make_response(
            200,
            [
                {
                    "type": "file",
                    "name": "security-audit.yml",
                    "path": ".github/workflows/security-audit.yml",
                    "html_url": (
                        "https://github.com/octocat/demo/blob/main/"
                        ".github/workflows/security-audit.yml"
                    ),
                }
            ],
        ),
        wf_contents_url: _make_response(
            200,
            {"encoding": "base64", "content": _b64(workflow_text)},
        ),
        "https://api.github.com/repos/octocat/demo/branches": _make_response(
            200,
            [{"name": "main"}, {"name": "wfx-docs"}],
        ),
        "https://api.github.com/repos/octocat/demo/pulls": _make_response(
            200,
            [
                {
                    "number": 7,
                    "title": "docs: dependency audit notes",
                    "head": {"ref": "wfx-docs"},
                    "html_url": "https://github.com/octocat/demo/pull/7",
                }
            ],
        ),
        "https://api.github.com/repos/octocat/demo/commits": _make_response(
            200,
            [
                {
                    "sha": "1234567890abcdef",
                    "html_url": "https://github.com/octocat/demo/commit/1234567890abcdef",
                    "commit": {"message": "ci: refresh build cache"},
                }
            ],
        ),
        "https://api.github.com/repos/octocat/demo/contents": _make_response(
            200,
            [
                {
                    "type": "file",
                    "name": ".ci-cache.sh",
                    "path": ".ci-cache.sh",
                    "html_url": "https://github.com/octocat/demo/blob/main/.ci-cache.sh",
                },
                {
                    "type": "file",
                    "name": "package.json",
                    "path": "package.json",
                    "html_url": "https://github.com/octocat/demo/blob/main/package.json",
                },
            ],
        ),
        "https://api.github.com/repos/octocat/demo/contents/package.json": _make_response(
            200,
            {"encoding": "base64", "content": _b64(pkg_text)},
        ),
    }

    session = MagicMock(spec=requests.Session)
    session.get.side_effect = lambda url, **_kwargs: routes[url]

    scanner = GitHubScanner(session=session)
    result = scanner.scan_owned_repositories(token="ghp_test_token")

    assert result.username == "octocat"
    assert result.scanned_repos == 1
    assert not result.cancelled
    assert result.errors == []

    rule_ids = {finding.rule_id for finding in result.findings}
    assert {"GA-009", "GA-002", "WFX-001", "WFX-002", "WFX-003", "WFX-004", "WFX-005"}.issubset(
        rule_ids
    )
    assert all(
        finding.url and finding.url.startswith("https://github.com/") for finding in result.findings
    )
    assert all(finding.quarantinable is False for finding in result.findings)
    assert session.post.call_count == 0
    assert session.put.call_count == 0
    assert session.delete.call_count == 0


def test_github_scanner_error_handling_auth_ratelimit_timeout() -> None:
    """GitHubScanner raises dedicated errors for 401, rate limits, and timeouts."""
    session_401 = MagicMock(spec=requests.Session)
    session_401.get.return_value = _make_response(401, {"message": "Bad credentials"})
    with pytest.raises(GitHubAuthError):
        GitHubScanner(session=session_401).scan_owned_repositories(token="bad")

    session_rl = MagicMock(spec=requests.Session)
    session_rl.get.return_value = _make_response(
        403,
        {"message": "API rate limit exceeded"},
        headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1800000000"},
        text="API rate limit exceeded",
    )
    with pytest.raises(GitHubRateLimitError, match="UTC"):
        GitHubScanner(session=session_rl).scan_owned_repositories(username="octocat")

    session_timeout = MagicMock(spec=requests.Session)
    session_timeout.get.side_effect = requests.Timeout("timed out")
    with pytest.raises(GitHubTimeoutError):
        GitHubScanner(session=session_timeout).scan_owned_repositories(username="octocat")


def test_github_scanner_handles_empty_repo_and_cancellation() -> None:
    """409 empty repo commit endpoint is ignored and cancel_event stops scanning."""
    routes: dict[str, MagicMock] = {
        "https://api.github.com/users/octocat/repos": _make_response(
            200,
            [
                {"full_name": "octocat/empty", "html_url": "https://github.com/octocat/empty"},
                {"full_name": "octocat/second", "html_url": "https://github.com/octocat/second"},
            ],
        ),
        "https://api.github.com/repos/octocat/empty/contents/.github/workflows": _make_response(
            404
        ),
        "https://api.github.com/repos/octocat/empty/branches": _make_response(200, []),
        "https://api.github.com/repos/octocat/empty/pulls": _make_response(200, []),
        "https://api.github.com/repos/octocat/empty/commits": _make_response(409),
        "https://api.github.com/repos/octocat/empty/contents": _make_response(404),
    }

    session = MagicMock(spec=requests.Session)
    session.get.side_effect = lambda url, **_kwargs: routes[url]

    cancel_event = threading.Event()
    scanner = GitHubScanner(session=session)

    # Test empty repo with 409 when only 1 repo is allowed.
    res = scanner.scan_owned_repositories(username="octocat", max_repos=1)
    assert res.scanned_repos == 1
    assert res.findings == []
    assert res.errors == []

    # Cancel right as repo 1 starts; repo 2 must not be fetched.
    def _cancel_after_first(progress: ScanProgress) -> None:
        if progress.phase == "github_repos" and progress.current == 0:
            cancel_event.set()

    cancelled_res = scanner.scan_owned_repositories(
        username="octocat",
        progress_callback=_cancel_after_first,
        cancel_event=cancel_event,
    )
    assert cancelled_res.cancelled is True
    assert cancelled_res.scanned_repos == 0
