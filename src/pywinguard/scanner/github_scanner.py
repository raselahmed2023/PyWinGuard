"""Strictly read-only GitHub REST API scanner for supply-chain IOCs."""

from __future__ import annotations

import base64
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import requests

from pywinguard.scanner.local_scanner import ProgressCallback, ScanProgress
from pywinguard.scanner.rule_engine import Finding, RuleEngine

GITHUB_API_BASE = "https://api.github.com"


class GitHubAPIError(Exception):
    """Base error raised for GitHub REST API failures or timeouts."""


class GitHubAuthError(GitHubAPIError):
    """Raised when GitHub authentication fails or token permissions are insufficient."""


class GitHubRateLimitError(GitHubAPIError):
    """Raised when GitHub REST API rate limits are exhausted."""


class GitHubTimeoutError(GitHubAPIError):
    """Raised when a GitHub API request times out."""


@dataclass(slots=True)
class GitHubScanResult:
    """Aggregated result of a read-only GitHub repository scan."""

    findings: list[Finding] = field(default_factory=list)
    scanned_repos: int = 0
    username: str = ""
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


def _format_rate_limit_message(response: requests.Response) -> str:
    reset_header = response.headers.get("X-RateLimit-Reset", "").strip()
    if reset_header.isdigit():
        reset_dt = datetime.fromtimestamp(int(reset_header), tz=UTC)
        return (
            "GitHub API rate limit exceeded. "
            f"Limit resets at {reset_dt.strftime('%Y-%m-%d %H:%M:%S UTC')}."
        )
    return "GitHub API rate limit exceeded. Wait before retrying or provide a PAT."


def _is_rate_limit_response(response: requests.Response) -> bool:
    if response.status_code == 429:
        return True
    if response.status_code != 403:
        return False
    remaining = response.headers.get("X-RateLimit-Remaining", "").strip()
    if remaining == "0":
        return True
    return "rate limit" in response.text.lower()


def _decode_github_content(payload: dict[str, Any]) -> bytes:
    raw_content = payload.get("content", "")
    if not isinstance(raw_content, str):
        return b""
    encoding = str(payload.get("encoding", "base64")).lower()
    if encoding == "base64":
        try:
            return base64.b64decode(raw_content, validate=False)
        except ValueError:
            return b""
    return raw_content.encode("utf-8", errors="ignore")


def _dedupe_remote_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for item in findings:
        key = (item.rule_id, item.location, item.url or "")
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


class GitHubScanner:
    """Strictly read-only scanner for GitHub repositories via REST API v3."""

    def __init__(
        self,
        rule_engine: RuleEngine | None = None,
        *,
        api_base: str = GITHUB_API_BASE,
        timeout: float = 15.0,
        session: requests.Session | None = None,
    ) -> None:
        self.rule_engine = rule_engine if rule_engine is not None else RuleEngine()
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout
        self._session = session if session is not None else requests.Session()

    def _build_headers(self, token: str | None) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "PyWinGuard-Scanner/0.1.0",
        }
        cleaned = (token or "").strip()
        if cleaned:
            headers["Authorization"] = f"Bearer {cleaned}"
        return headers

    def _get_json(
        self,
        path_or_url: str,
        *,
        headers: dict[str, str],
        params: dict[str, Any] | None = None,
        allow_statuses: frozenset[int] = frozenset(),
    ) -> tuple[int, Any]:
        url = (
            path_or_url
            if path_or_url.startswith("http://") or path_or_url.startswith("https://")
            else f"{self.api_base}{path_or_url}"
        )
        try:
            response = self._session.get(
                url,
                headers=headers,
                params=params,
                timeout=self.timeout,
            )
        except requests.Timeout as exc:
            raise GitHubTimeoutError(f"GitHub API request timed out after {self.timeout}s") from exc
        except requests.RequestException as exc:
            raise GitHubAPIError(f"GitHub API network error: {exc}") from exc

        if response.status_code == 401:
            raise GitHubAuthError("GitHub authentication failed (HTTP 401). Verify your token.")

        if _is_rate_limit_response(response):
            raise GitHubRateLimitError(_format_rate_limit_message(response))

        if response.status_code in allow_statuses:
            return response.status_code, None

        if response.status_code == 403:
            raise GitHubAuthError(
                "GitHub API access forbidden (HTTP 403). Verify read-only token scopes."
            )

        if response.status_code >= 400:
            raise GitHubAPIError(
                f"GitHub API returned HTTP {response.status_code} for {path_or_url}"
            )

        try:
            return response.status_code, response.json()
        except ValueError as exc:
            raise GitHubAPIError(f"Invalid JSON payload returned by GitHub API: {exc}") from exc

    def _list_owned_repos(
        self,
        *,
        token: str | None,
        username: str | None,
        headers: dict[str, str],
        max_repos: int,
        cancel_event: threading.Event | None,
    ) -> tuple[str, list[dict[str, Any]]]:
        cleaned_token = (token or "").strip()
        if cleaned_token:
            _, user_data = self._get_json("/user", headers=headers)
            resolved_user = str(user_data.get("login", "") or username or "")
            endpoint = "/user/repos"
            base_params: dict[str, Any] = {
                "affiliation": "owner",
                "sort": "pushed",
                "per_page": 100,
            }
        elif username and username.strip():
            resolved_user = username.strip()
            endpoint = f"/users/{quote(resolved_user, safe='')}/repos"
            base_params = {"type": "owner", "sort": "pushed", "per_page": 100}
        else:
            raise GitHubAuthError(
                "Provide a read-only GitHub Personal Access Token or a public GitHub username."
            )

        repos: list[dict[str, Any]] = []
        page = 1
        while len(repos) < max_repos:
            if _is_cancelled(cancel_event):
                break
            params = {**base_params, "page": page}
            _, page_items = self._get_json(endpoint, headers=headers, params=params)
            if not isinstance(page_items, list) or not page_items:
                break
            for item in page_items:
                if isinstance(item, dict):
                    repos.append(item)
                    if len(repos) >= max_repos:
                        break
            if len(page_items) < 100:
                break
            page += 1

        return resolved_user, repos

    def scan_owned_repositories(
        self,
        token: str | None = None,
        *,
        username: str | None = None,
        max_repos: int = 100,
        max_commits_per_repo: int = 30,
        max_pulls_per_repo: int = 30,
        progress_callback: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> GitHubScanResult:
        """Scan repositories owned by the authenticated user (or public user) read-only."""
        headers = self._build_headers(token)
        resolved_user, repos = self._list_owned_repos(
            token=token,
            username=username,
            headers=headers,
            max_repos=max_repos,
            cancel_event=cancel_event,
        )

        result = GitHubScanResult(username=resolved_user)
        if _is_cancelled(cancel_event):
            result.cancelled = True
            return result

        total_repos = len(repos)
        for idx, repo in enumerate(repos, start=1):
            if _is_cancelled(cancel_event):
                result.cancelled = True
                break

            full_name = str(repo.get("full_name", "")).strip()
            if not full_name:
                continue

            repo_html_url = str(repo.get("html_url") or f"https://github.com/{full_name}").rstrip(
                "/"
            )
            default_branch = str(repo.get("default_branch") or "main")

            _emit_progress(
                progress_callback,
                "github_repos",
                f"Scanning {full_name} ({idx}/{total_repos})...",
                idx - 1,
                max(total_repos, 1),
            )
            if _is_cancelled(cancel_event):
                result.cancelled = True
                break

            repo_findings, repo_errors = self._scan_single_repository(
                full_name=full_name,
                repo_html_url=repo_html_url,
                default_branch=default_branch,
                headers=headers,
                max_commits=max_commits_per_repo,
                max_pulls=max_pulls_per_repo,
                cancel_event=cancel_event,
            )
            result.findings.extend(repo_findings)
            result.errors.extend(repo_errors)
            if _is_cancelled(cancel_event):
                result.cancelled = True
                break
            result.scanned_repos += 1

        result.findings = _dedupe_remote_findings(result.findings)
        _emit_progress(
            progress_callback,
            "complete",
            "GitHub scan cancelled." if result.cancelled else "GitHub scan complete.",
            result.scanned_repos,
            max(total_repos, 1),
        )
        return result

    def _scan_single_repository(
        self,
        *,
        full_name: str,
        repo_html_url: str,
        default_branch: str,
        headers: dict[str, str],
        max_commits: int,
        max_pulls: int,
        cancel_event: threading.Event | None,
    ) -> tuple[list[Finding], list[str]]:
        findings: list[Finding] = []
        errors: list[str] = []

        if _is_cancelled(cancel_event):
            return findings, errors

        self._scan_repo_workflows(
            full_name=full_name,
            repo_html_url=repo_html_url,
            default_branch=default_branch,
            headers=headers,
            findings=findings,
        )
        if _is_cancelled(cancel_event):
            return findings, errors

        self._scan_repo_branches(
            full_name=full_name,
            repo_html_url=repo_html_url,
            headers=headers,
            findings=findings,
        )
        if _is_cancelled(cancel_event):
            return findings, errors

        self._scan_repo_pulls(
            full_name=full_name,
            repo_html_url=repo_html_url,
            headers=headers,
            max_pulls=max_pulls,
            findings=findings,
            errors=errors,
        )
        if _is_cancelled(cancel_event):
            return findings, errors

        self._scan_repo_commits(
            full_name=full_name,
            repo_html_url=repo_html_url,
            headers=headers,
            max_commits=max_commits,
            findings=findings,
        )
        if _is_cancelled(cancel_event):
            return findings, errors

        self._scan_repo_root_files(
            full_name=full_name,
            repo_html_url=repo_html_url,
            default_branch=default_branch,
            headers=headers,
            findings=findings,
        )
        return findings, errors

    def _scan_repo_workflows(
        self,
        *,
        full_name: str,
        repo_html_url: str,
        default_branch: str,
        headers: dict[str, str],
        findings: list[Finding],
    ) -> None:
        status, items = self._get_json(
            f"/repos/{full_name}/contents/.github/workflows",
            headers=headers,
            allow_statuses=frozenset({404}),
        )
        if status == 404 or not isinstance(items, list):
            return

        for item in items:
            if not isinstance(item, dict) or item.get("type") != "file":
                continue
            name = str(item.get("name", ""))
            lowered = name.lower()
            if not (lowered.endswith(".yml") or lowered.endswith(".yaml")):
                continue

            item_path = str(item.get("path") or f".github/workflows/{name}")
            item_url = str(
                item.get("html_url")
                or f"{repo_html_url}/blob/{quote(default_branch, safe='')}/{item_path}"
            )
            location = f"{full_name}:{item_path}"

            findings.extend(
                self.rule_engine.evaluate_text(
                    "workflow_filename",
                    name,
                    location=location,
                    rel_path=name,
                    url=item_url,
                )
            )

            file_status, file_payload = self._get_json(
                f"/repos/{full_name}/contents/{quote(item_path, safe='/')}",
                headers=headers,
                allow_statuses=frozenset({404}),
            )
            if file_status == 404 or not isinstance(file_payload, dict):
                continue

            content_bytes = _decode_github_content(file_payload)
            if content_bytes:
                findings.extend(
                    self.rule_engine.evaluate_text(
                        "workflow_content",
                        content_bytes.decode("utf-8", errors="ignore"),
                        location=location,
                        rel_path=item_path,
                        url=item_url,
                    )
                )

    def _scan_repo_branches(
        self,
        *,
        full_name: str,
        repo_html_url: str,
        headers: dict[str, str],
        findings: list[Finding],
    ) -> None:
        status, branches = self._get_json(
            f"/repos/{full_name}/branches",
            headers=headers,
            params={"per_page": 100},
            allow_statuses=frozenset({404}),
        )
        if status == 404 or not isinstance(branches, list):
            return

        for branch in branches:
            if not isinstance(branch, dict):
                continue
            name = str(branch.get("name", ""))
            if not name:
                continue
            branch_url = f"{repo_html_url}/tree/{quote(name, safe='')}"
            findings.extend(
                self.rule_engine.evaluate_text(
                    "git_branch_or_pr",
                    name,
                    location=f"{full_name} (branch {name})",
                    url=branch_url,
                )
            )

    def _scan_repo_pulls(
        self,
        *,
        full_name: str,
        repo_html_url: str,
        headers: dict[str, str],
        max_pulls: int,
        findings: list[Finding],
        errors: list[str],
    ) -> None:
        try:
            status, pulls = self._get_json(
                f"/repos/{full_name}/pulls",
                headers=headers,
                params={"state": "all", "per_page": min(max_pulls, 100)},
                allow_statuses=frozenset({404}),
            )
        except GitHubAuthError as exc:
            # Fine-grained PATs might lack Pull requests: Read on specific repos;
            # keep scanning other artifacts while recording the warning.
            errors.append(f"{full_name}: unable to read pull requests ({exc})")
            return

        if status == 404 or not isinstance(pulls, list):
            return

        for pr in pulls:
            if not isinstance(pr, dict):
                continue
            number = pr.get("number")
            title = str(pr.get("title", ""))
            head_ref = str((pr.get("head") or {}).get("ref", ""))
            pr_url = str(pr.get("html_url") or f"{repo_html_url}/pull/{number}")
            location = f"{full_name} PR #{number}"

            for text in (head_ref, title):
                if text:
                    findings.extend(
                        self.rule_engine.evaluate_text(
                            "git_branch_or_pr",
                            text,
                            location=location,
                            url=pr_url,
                        )
                    )

    def _scan_repo_commits(
        self,
        *,
        full_name: str,
        repo_html_url: str,
        headers: dict[str, str],
        max_commits: int,
        findings: list[Finding],
    ) -> None:
        # 409 Conflict indicates an empty Git repository with zero commits.
        status, commits = self._get_json(
            f"/repos/{full_name}/commits",
            headers=headers,
            params={"per_page": min(max_commits, 100)},
            allow_statuses=frozenset({404, 409}),
        )
        if status in (404, 409) or not isinstance(commits, list):
            return

        for commit in commits:
            if not isinstance(commit, dict):
                continue
            sha = str(commit.get("sha", ""))
            message = str((commit.get("commit") or {}).get("message", ""))
            if not message:
                continue
            commit_url = str(commit.get("html_url") or f"{repo_html_url}/commit/{sha}")
            findings.extend(
                self.rule_engine.evaluate_text(
                    "git_commit_message",
                    message,
                    location=f"{full_name} commit {sha[:8]}",
                    url=commit_url,
                )
            )

    def _scan_repo_root_files(
        self,
        *,
        full_name: str,
        repo_html_url: str,
        default_branch: str,
        headers: dict[str, str],
        findings: list[Finding],
    ) -> None:
        status, root_items = self._get_json(
            f"/repos/{full_name}/contents",
            headers=headers,
            allow_statuses=frozenset({404}),
        )
        if status == 404 or not isinstance(root_items, list):
            return

        has_vscode_dir = False
        for item in root_items:
            if not isinstance(item, dict):
                continue
            item_type = item.get("type")
            item_path = str(item.get("path") or item.get("name") or "")
            if not item_path:
                continue
            if item_type == "dir" and item_path == ".vscode":
                has_vscode_dir = True
                continue
            if item_type != "file":
                continue

            self._evaluate_remote_file_item(
                full_name=full_name,
                repo_html_url=repo_html_url,
                default_branch=default_branch,
                item=item,
                item_path=item_path,
                headers=headers,
                findings=findings,
            )

        if has_vscode_dir:
            vs_status, vs_items = self._get_json(
                f"/repos/{full_name}/contents/.vscode",
                headers=headers,
                allow_statuses=frozenset({404}),
            )
            if vs_status != 404 and isinstance(vs_items, list):
                for item in vs_items:
                    if not isinstance(item, dict) or item.get("type") != "file":
                        continue
                    item_path = str(item.get("path") or "")
                    if item_path:
                        self._evaluate_remote_file_item(
                            full_name=full_name,
                            repo_html_url=repo_html_url,
                            default_branch=default_branch,
                            item=item,
                            item_path=item_path,
                            headers=headers,
                            findings=findings,
                        )

    def _evaluate_remote_file_item(
        self,
        *,
        full_name: str,
        repo_html_url: str,
        default_branch: str,
        item: dict[str, Any],
        item_path: str,
        headers: dict[str, str],
        findings: list[Finding],
    ) -> None:
        item_url = str(
            item.get("html_url")
            or f"{repo_html_url}/blob/{quote(default_branch, safe='')}/{item_path}"
        )
        location = f"{full_name}:{item_path}"

        findings.extend(
            self.rule_engine.evaluate_text(
                "file_path",
                item_path,
                location=location,
                rel_path=item_path,
                url=item_url,
            )
        )

        # Only fetch remote file contents for explicitly glob-targeted rules.
        targeted_rules = [
            rule
            for rule in self.rule_engine.matching_rules_for_path("file_content", item_path)
            if rule.file_globs
        ]
        if not targeted_rules:
            return

        file_status, file_payload = self._get_json(
            f"/repos/{full_name}/contents/{quote(item_path, safe='/')}",
            headers=headers,
            allow_statuses=frozenset({404}),
        )
        if file_status == 404 or not isinstance(file_payload, dict):
            return

        content_bytes = _decode_github_content(file_payload)
        if content_bytes:
            findings.extend(
                self.rule_engine.evaluate_bytes(
                    "file_content",
                    content_bytes,
                    location=location,
                    rel_path=item_path,
                    url=item_url,
                )
            )
