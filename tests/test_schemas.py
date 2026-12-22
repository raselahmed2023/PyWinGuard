"""Schema and semantic validation tests for PyWinGuard external rules and presets."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from jsonschema import Draft202012Validator

import pywinguard

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas"
RULES_DIR = REPO_ROOT / "rules"
PRESETS_DIR = REPO_ROOT / "presets"

THREAT_RULE_SCHEMA_PATH = SCHEMAS_DIR / "threat_rule.schema.json"
PRESET_SCHEMA_PATH = SCHEMAS_DIR / "preset.schema.json"


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _rule_files() -> list[Path]:
    return sorted(RULES_DIR.glob("*.json"))


def _preset_files() -> list[Path]:
    return sorted(PRESETS_DIR.glob("*.json"))


def test_package_imports_cleanly() -> None:
    """Ensure the scaffolded pywinguard package is importable and exposes a version."""
    assert isinstance(pywinguard.__version__, str)
    assert pywinguard.__version__


def test_schemas_are_valid_draft_2020_12() -> None:
    """Ensure both schema documents themselves conform to JSON Schema Draft 2020-12."""
    for schema_path in (THREAT_RULE_SCHEMA_PATH, PRESET_SCHEMA_PATH):
        schema = _load_json(schema_path)
        Draft202012Validator.check_schema(schema)


def test_required_rule_and_preset_files_exist() -> None:
    """Ensure Phase 1 baseline rule and preset files are present."""
    expected_rules = {"polinrider.json", "ghostaction.json", "wfx.json"}
    expected_presets = {"telemetry.json", "bloatware.json"}

    actual_rules = {path.name for path in _rule_files()}
    actual_presets = {path.name for path in _preset_files()}

    assert expected_rules.issubset(actual_rules)
    assert expected_presets.issubset(actual_presets)


@pytest.mark.parametrize("rule_path", _rule_files(), ids=lambda p: p.name)
def test_rule_file_matches_schema(rule_path: Path) -> None:
    """Validate every JSON file in rules/ against schemas/threat_rule.schema.json."""
    schema = _load_json(THREAT_RULE_SCHEMA_PATH)
    data = _load_json(rule_path)
    jsonschema.validate(instance=data, schema=schema)


def test_rule_ids_are_globally_unique() -> None:
    """Ensure no duplicate rule IDs exist across rules/*.json."""
    seen_ids: dict[str, Path] = {}
    for rule_path in _rule_files():
        data = _load_json(rule_path)
        for rule in data["rules"]:
            rule_id = rule["id"]
            assert rule_id not in seen_ids, (
                f"Duplicate rule ID '{rule_id}' found in {rule_path.name} "
                f"(already defined in {seen_ids[rule_id].name})"
            )
            seen_ids[rule_id] = rule_path


@pytest.mark.parametrize("rule_path", _rule_files(), ids=lambda p: p.name)
def test_rule_regex_and_hex_patterns_are_valid(rule_path: Path) -> None:
    """Compile all regex_patterns and validate even-length hex headers."""
    data = _load_json(rule_path)
    for rule in data["rules"]:
        for pattern in rule.get("regex_patterns", []):
            re.compile(pattern)

        for hex_prefix in rule.get("not_starts_with_hex", []):
            assert len(hex_prefix) % 2 == 0, (
                f"Rule {rule['id']} has odd-length hex prefix '{hex_prefix}'"
            )


@pytest.mark.parametrize("preset_path", _preset_files(), ids=lambda p: p.name)
def test_preset_file_matches_schema(preset_path: Path) -> None:
    """Validate every JSON file in presets/ against schemas/preset.schema.json."""
    schema = _load_json(PRESET_SCHEMA_PATH)
    data = _load_json(preset_path)
    jsonschema.validate(instance=data, schema=schema)


def test_preset_ids_are_globally_unique() -> None:
    """Ensure no duplicate item IDs exist across presets/*.json."""
    seen_ids: dict[str, Path] = {}
    for preset_path in _preset_files():
        data = _load_json(preset_path)
        for item in data["items"]:
            item_id = item["id"]
            assert item_id not in seen_ids, (
                f"Duplicate preset item ID '{item_id}' in {preset_path.name} "
                f"(already defined in {seen_ids[item_id].name})"
            )
            seen_ids[item_id] = preset_path


def test_telemetry_registry_values_are_reversible_and_consistent() -> None:
    """Verify telemetry tweaks have valid reversible values and expected presets."""
    data = _load_json(PRESETS_DIR / "telemetry.json")
    presets_present = {item["preset"] for item in data["items"]}
    assert {"minimal", "standard"}.issubset(presets_present)

    for item in data["items"]:
        reg = item["registry"]
        apply_val = reg["apply_value"]
        revert_val = reg["revert_value"]
        assert apply_val != revert_val, f"Tweak {item['id']} apply_value equals revert_value"

        if reg["type"] in {"REG_DWORD", "REG_QWORD"}:
            assert isinstance(apply_val, int) and not isinstance(apply_val, bool)
            if revert_val is not None:
                assert isinstance(revert_val, int) and not isinstance(revert_val, bool)
        else:
            assert isinstance(apply_val, str)
            if revert_val is not None:
                assert isinstance(revert_val, str)

        if "requires_admin" in item:
            # Windows denies standard users write access to HKCU Software/Policies as well.
            is_policy = reg["path"].lower().startswith("software\\policies\\")
            expected_admin = reg["hive"] == "HKLM" or is_policy
            assert item["requires_admin"] is expected_admin, (
                f"Tweak {item['id']} requires_admin mismatch for hive {reg['hive']}"
            )


def test_bloatware_standard_preset_is_low_risk_and_excludes_core_apps() -> None:
    """Ensure standard bloatware removal only includes low-risk non-core UWP apps."""
    data = _load_json(PRESETS_DIR / "bloatware.json")
    protected_prefixes = (
        "Microsoft.WindowsStore",
        "Microsoft.WindowsTerminal",
        "Microsoft.WindowsNotepad",
        "Microsoft.WindowsCalculator",
        "Microsoft.Windows.Photos",
        "Microsoft.SecHealthUI",
    )
    for app in data["items"]:
        assert not app["package_name"].startswith(protected_prefixes)
        if app["preset"] == "standard":
            assert app["risk"] == "low", f"Standard bloatware item '{app['id']}' must be low risk"


def test_threat_rule_schema_rejects_invalid_rules() -> None:
    """Negative tests ensuring threat_rule.schema.json rejects malformed rule PRs."""
    schema = _load_json(THREAT_RULE_SCHEMA_PATH)

    missing_criteria = {
        "campaign": "Test",
        "version": "2026.12.1",
        "rules": [
            {
                "id": "TST-001",
                "name": "Rule Without Patterns",
                "severity": "high",
                "target": "workflow_filename",
                "description": "Missing any matching criteria should fail validation.",
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=missing_criteria, schema=schema)

    unknown_field = {
        "campaign": "Test",
        "version": "2026.12.1",
        "rules": [
            {
                "id": "TST-002",
                "name": "Rule With Typo Key",
                "severity": "high",
                "target": "workflow_filename",
                "patterns": ["bad.yml"],
                "description": "Extra unknown key should fail validation.",
                "unexpected_key": True,
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=unknown_field, schema=schema)


def test_preset_schema_rejects_invalid_presets() -> None:
    """Negative tests ensuring preset.schema.json rejects unsafe or malformed presets."""
    schema = _load_json(PRESET_SCHEMA_PATH)

    invalid_dword = {
        "kind": "telemetry",
        "version": "2026.12.1",
        "items": [
            {
                "id": "bad-tweak",
                "name": "Bad Telemetry Tweak",
                "preset": "minimal",
                "risk": "low",
                "registry": {
                    "hive": "HKCU",
                    "path": "Software\\Test",
                    "name": "Value",
                    "type": "REG_DWORD",
                    "apply_value": "not-an-int",
                    "revert_value": 1,
                },
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=invalid_dword, schema=schema)

    unsafe_package = {
        "kind": "bloatware",
        "version": "2026.12.1",
        "items": [
            {
                "id": "unsafe-app",
                "name": "Injected App",
                "package_name": "Microsoft.Test; Remove-Item C:\\*",
                "preset": "standard",
                "risk": "low",
                "description": "Unsafe package string must be rejected by regex.",
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=unsafe_package, schema=schema)
