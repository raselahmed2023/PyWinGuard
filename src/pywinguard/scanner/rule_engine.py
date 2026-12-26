"""Data-driven threat rule loader and matcher for external rules/*.json files."""

from __future__ import annotations

import codecs
import fnmatch
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema

from pywinguard.core.config import get_app_paths

VALID_TARGETS: frozenset[str] = frozenset(
    {
        "workflow_filename",
        "workflow_content",
        "file_path",
        "file_content",
        "git_commit_message",
        "git_branch_or_pr",
        "windows_persistence",
        "local_artifact",
    }
)


_LFS_POINTER_RE = re.compile(
    rb"version https://git-lfs\.github\.com/spec/v1\r?\n"
    rb"(?:ext-\d-[^\r\n]{1,200}\r?\n)*oid sha256:[0-9a-f]{64}\r?\nsize \d{1,20}\r?\n?"
)


class RuleLoadError(Exception):
    """Raised when rule JSON files fail to parse or fail schema validation."""


@dataclass(frozen=True, slots=True)
class ThreatRule:
    """Single compiled threat detection rule loaded from JSON."""

    id: str
    name: str
    campaign: str
    severity: str
    target: str
    description: str
    remediation: str
    patterns: tuple[str, ...] = ()
    all_of: tuple[str, ...] = ()
    any_of: tuple[str, ...] = ()
    regex_patterns: tuple[str, ...] = ()
    compiled_regexes: tuple[re.Pattern[str], ...] = ()
    exclude_patterns: tuple[str, ...] = ()
    not_starts_with_hex: tuple[str, ...] = ()
    min_size_bytes: int = 1
    file_globs: tuple[str, ...] = ()
    case_sensitive: bool = True
    tags: tuple[str, ...] = ()

    @property
    def is_binary_header_rule(self) -> bool:
        """Return True if this rule inspects leading binary magic bytes."""
        return bool(self.not_starts_with_hex)

    @property
    def has_text_matchers(self) -> bool:
        """Return True if this rule evaluates text patterns or regexes."""
        return bool(self.patterns or self.all_of or self.any_of or self.compiled_regexes)


@dataclass(frozen=True, slots=True)
class Finding:
    """Structured security finding emitted by the rule engine and scanners."""

    rule_id: str
    rule_name: str
    campaign: str
    severity: str
    target: str
    location: str
    evidence: str
    description: str
    remediation: str
    url: str | None = None
    quarantinable: bool = False
    local_path: str | None = None


def decode_text(raw: bytes) -> str:
    """Decode file bytes for matching, honouring the UTF-16 BOM common in Windows scripts."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", errors="ignore")
    return raw.decode("utf-8-sig", errors="ignore")


def is_git_lfs_pointer(content: bytes) -> bool:
    """Return True for the small text stub git leaves when a large file was not downloaded."""
    return _LFS_POINTER_RE.fullmatch(content) is not None


def _normalize_posix(path_str: str) -> str:
    cleaned = path_str.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def match_file_globs(
    rel_path: str,
    file_globs: tuple[str, ...],
    *,
    case_sensitive: bool = False,
) -> bool:
    """Return True if ``rel_path`` matches any glob pattern in ``file_globs``."""
    if not file_globs:
        return True

    norm_path = _normalize_posix(rel_path)
    basename = PurePosixPath(norm_path).name

    for raw_glob in file_globs:
        norm_glob = _normalize_posix(raw_glob)
        candidate_path = norm_path if case_sensitive else norm_path.lower()
        candidate_name = basename if case_sensitive else basename.lower()
        pattern = norm_glob if case_sensitive else norm_glob.lower()

        if "/" not in pattern:
            if fnmatch.fnmatchcase(candidate_name, pattern):
                return True
            continue

        if fnmatch.fnmatchcase(candidate_path, pattern):
            return True

        if pattern.startswith("**/"):
            tail = pattern[3:]
            if "/" not in tail:
                if fnmatch.fnmatchcase(candidate_name, tail):
                    return True
            elif fnmatch.fnmatchcase(candidate_path, tail):
                return True

    return False


def _find_literal(haystack: str, needle: str, *, case_sensitive: bool) -> int:
    if case_sensitive:
        return haystack.find(needle)
    return haystack.lower().find(needle.lower())


def _extract_snippet(text: str, start: int, end: int, *, max_len: int = 160) -> str:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)

    line = " ".join(text[line_start:line_end].split())
    if len(line) <= max_len:
        return line

    match_offset = max(0, start - line_start)
    half = max_len // 2
    slice_start = max(0, match_offset - half)
    slice_end = min(len(line), slice_start + max_len)
    if slice_end - slice_start < max_len:
        slice_start = max(0, slice_end - max_len)

    snippet = line[slice_start:slice_end]
    if slice_start > 0:
        snippet = "..." + snippet[3:]
    if slice_end < len(line):
        snippet = snippet[:-3] + "..."
    return snippet


def _parse_rule_entry(
    raw: dict[str, Any],
    *,
    campaign: str,
) -> ThreatRule:
    case_sensitive = bool(raw.get("case_sensitive", True))
    regex_flags = 0 if case_sensitive else re.IGNORECASE
    regex_patterns = tuple(str(item) for item in raw.get("regex_patterns", ()))
    try:
        compiled = tuple(re.compile(pat, regex_flags) for pat in regex_patterns)
    except re.error as exc:
        raise RuleLoadError(f"Invalid regex in rule {raw.get('id', '<unknown>')}: {exc}") from exc

    target = str(raw["target"])
    if target not in VALID_TARGETS:
        raise RuleLoadError(f"Unsupported target in rule {raw['id']}: {target!r}")
    hex_headers = tuple(str(item).upper() for item in raw.get("not_starts_with_hex", ()))
    for header in hex_headers:
        bytes.fromhex(header)

    return ThreatRule(
        id=str(raw["id"]),
        name=str(raw["name"]),
        campaign=campaign,
        severity=str(raw["severity"]),
        target=target,
        description=str(raw["description"]),
        remediation=str(raw.get("remediation", "")),
        patterns=tuple(str(item) for item in raw.get("patterns", ())),
        all_of=tuple(str(item) for item in raw.get("all_of", ())),
        any_of=tuple(str(item) for item in raw.get("any_of", ())),
        regex_patterns=regex_patterns,
        compiled_regexes=compiled,
        exclude_patterns=tuple(str(item) for item in raw.get("exclude_patterns", ())),
        not_starts_with_hex=hex_headers,
        min_size_bytes=int(raw.get("min_size_bytes", 1)),
        file_globs=tuple(str(item) for item in raw.get("file_globs", ())),
        case_sensitive=case_sensitive,
        tags=tuple(str(item) for item in raw.get("tags", ())),
    )


class RuleEngine:
    """Loads external ``rules/*.json`` files and evaluates target inputs against them."""

    def __init__(
        self,
        rules_dir: Path | str | None = None,
        *,
        validate_schema: bool = False,
        schema_path: Path | str | None = None,
    ) -> None:
        paths = get_app_paths()
        self.rules_dir = Path(rules_dir).resolve() if rules_dir is not None else paths.rules_dir
        self.schema_path = (
            Path(schema_path).resolve()
            if schema_path is not None
            else paths.schemas_dir / "threat_rule.schema.json"
        )
        self._rules: list[ThreatRule] = []
        self._by_target: dict[str, list[ThreatRule]] = {}
        self.load_rules(validate_schema=validate_schema)

    @property
    def rules(self) -> tuple[ThreatRule, ...]:
        """Return all loaded threat rules in deterministic load order."""
        return tuple(self._rules)

    def load_rules(self, *, validate_schema: bool = False) -> None:
        """Load (or reload) all JSON rule packs from :attr:`rules_dir`."""
        if not self.rules_dir.is_dir():
            raise RuleLoadError(f"Rules directory does not exist: {self.rules_dir}")

        schema: dict[str, Any] | None = None
        if validate_schema:
            try:
                schema = json.loads(self.schema_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RuleLoadError(f"Unable to load threat rule schema: {exc}") from exc

        loaded: list[ThreatRule] = []
        by_target: dict[str, list[ThreatRule]] = {}

        for rule_file in sorted(self.rules_dir.glob("*.json")):
            try:
                data = json.loads(rule_file.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RuleLoadError(f"Failed to parse {rule_file.name}: {exc}") from exc

            if schema is not None:
                try:
                    jsonschema.validate(instance=data, schema=schema)
                except jsonschema.ValidationError as exc:
                    raise RuleLoadError(
                        f"Schema validation failed for {rule_file.name}: {exc.message}"
                    ) from exc

            if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
                raise RuleLoadError(f"{rule_file.name} must be an object with a 'rules' list")

            campaign = str(data.get("campaign", rule_file.stem))
            for raw_rule in data["rules"]:
                try:
                    rule = _parse_rule_entry(raw_rule, campaign=campaign)
                except (KeyError, TypeError, ValueError, AttributeError) as exc:
                    raise RuleLoadError(f"Malformed rule in {rule_file.name}: {exc!r}") from exc
                loaded.append(rule)
                by_target.setdefault(rule.target, []).append(rule)

        if not loaded:
            # An empty rule set would report every scan as clean.
            raise RuleLoadError(f"No threat rules found in {self.rules_dir}")

        self._rules = loaded
        self._by_target = by_target

    def rules_for_target(self, target: str) -> tuple[ThreatRule, ...]:
        """Return all rules configured for ``target``."""
        if target not in VALID_TARGETS:
            raise ValueError(f"Unsupported rule target: {target!r}")
        return tuple(self._by_target.get(target, ()))

    def matching_rules_for_path(self, target: str, rel_path: str) -> tuple[ThreatRule, ...]:
        """Return rules for ``target`` whose ``file_globs`` match ``rel_path``."""
        return tuple(
            rule
            for rule in self.rules_for_target(target)
            if match_file_globs(rel_path, rule.file_globs, case_sensitive=False)
        )

    def _evaluate_text_rule(
        self,
        rule: ThreatRule,
        text: str,
        *,
        location: str,
        url: str | None,
        local_path: str | None,
        quarantinable: bool,
    ) -> Finding | None:
        if not rule.has_text_matchers:
            return None

        for excluded in rule.exclude_patterns:
            if _find_literal(text, excluded, case_sensitive=rule.case_sensitive) != -1:
                return None

        evidence_span: tuple[int, int] | None = None
        fallback_evidence = ""

        if rule.all_of:
            for required in rule.all_of:
                idx = _find_literal(text, required, case_sensitive=rule.case_sensitive)
                if idx == -1:
                    return None
                if evidence_span is None:
                    evidence_span = (idx, idx + len(required))
            fallback_evidence = ", ".join(rule.all_of)

        if rule.any_of:
            matched_any = False
            for candidate in rule.any_of:
                idx = _find_literal(text, candidate, case_sensitive=rule.case_sensitive)
                if idx != -1:
                    matched_any = True
                    evidence_span = (idx, idx + len(candidate))
                    fallback_evidence = candidate
                    break
            if not matched_any:
                return None

        if rule.patterns or rule.compiled_regexes:
            matched_or = False
            for literal in rule.patterns:
                idx = _find_literal(text, literal, case_sensitive=rule.case_sensitive)
                if idx != -1:
                    matched_or = True
                    evidence_span = (idx, idx + len(literal))
                    fallback_evidence = literal
                    break

            if not matched_or:
                for compiled in rule.compiled_regexes:
                    match = compiled.search(text)
                    if match is not None:
                        matched_or = True
                        evidence_span = (match.start(), match.end())
                        fallback_evidence = match.group(0)
                        break

            if not matched_or:
                return None

        evidence = (
            _extract_snippet(text, evidence_span[0], evidence_span[1])
            if evidence_span is not None
            else fallback_evidence
        )

        return Finding(
            rule_id=rule.id,
            rule_name=rule.name,
            campaign=rule.campaign,
            severity=rule.severity,
            target=rule.target,
            location=location,
            evidence=evidence or fallback_evidence,
            description=rule.description,
            remediation=rule.remediation,
            url=url,
            quarantinable=quarantinable,
            local_path=local_path,
        )

    def evaluate_text(
        self,
        target: str,
        text: str,
        *,
        location: str,
        rel_path: str | None = None,
        url: str | None = None,
        local_path: str | None = None,
        quarantinable: bool = False,
    ) -> list[Finding]:
        """Evaluate ``text`` against all rules targeting ``target``."""
        findings: list[Finding] = []
        path_for_glob = rel_path if rel_path is not None else location

        for rule in self.rules_for_target(target):
            if rule.file_globs and not match_file_globs(
                path_for_glob, rule.file_globs, case_sensitive=False
            ):
                continue

            finding = self._evaluate_text_rule(
                rule,
                text,
                location=location,
                url=url,
                local_path=local_path,
                quarantinable=quarantinable,
            )
            if finding is not None:
                findings.append(finding)

        return findings

    def evaluate_bytes(
        self,
        target: str,
        content: bytes,
        *,
        location: str,
        rel_path: str | None = None,
        url: str | None = None,
        local_path: str | None = None,
        quarantinable: bool = False,
    ) -> list[Finding]:
        """Evaluate raw ``content`` bytes for binary header rules and matching text rules."""
        path_for_glob = rel_path if rel_path is not None else location
        matching_rules = [
            rule
            for rule in self.rules_for_target(target)
            if not rule.file_globs
            or match_file_globs(path_for_glob, rule.file_globs, case_sensitive=False)
        ]
        if not matching_rules:
            return []

        findings: list[Finding] = []
        decoded_text: str | None = None
        check_headers = not is_git_lfs_pointer(content)

        for rule in matching_rules:
            if check_headers and rule.is_binary_header_rule and len(content) >= rule.min_size_bytes:
                allowed_prefixes = tuple(bytes.fromhex(h) for h in rule.not_starts_with_hex)
                if not any(content.startswith(prefix) for prefix in allowed_prefixes):
                    header_preview = content[:8].hex().upper()
                    expected = ", ".join(rule.not_starts_with_hex)
                    findings.append(
                        Finding(
                            rule_id=rule.id,
                            rule_name=rule.name,
                            campaign=rule.campaign,
                            severity=rule.severity,
                            target=rule.target,
                            location=location,
                            evidence=(
                                f"Leading bytes {header_preview} do not match allowed "
                                f"magic headers ({expected})"
                            ),
                            description=rule.description,
                            remediation=rule.remediation,
                            url=url,
                            quarantinable=quarantinable,
                            local_path=local_path,
                        )
                    )

            if rule.has_text_matchers:
                if decoded_text is None:
                    decoded_text = decode_text(content)
                finding = self._evaluate_text_rule(
                    rule,
                    decoded_text,
                    location=location,
                    url=url,
                    local_path=local_path,
                    quarantinable=quarantinable,
                )
                if finding is not None:
                    findings.append(finding)

        return findings
