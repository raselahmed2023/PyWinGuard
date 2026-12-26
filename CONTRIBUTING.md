# Contributing to PyWinGuard

Thank you for helping keep developer workstations safer and cleaner! PyWinGuard is designed so threat signatures (`rules/*.json`) and Windows tweaks (`presets/*.json`) can be reviewed, updated, and tested cleanly without modifying Python source code.

---

## Development Setup

```powershell
git clone https://github.com/raselahmed2023/PyWinGuard.git
cd PyWinGuard
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Before opening a Pull Request, verify all checks pass locally:

```powershell
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\ruff.exe format --check .
.\.venv\Scripts\pytest.exe
```

---

## Contributing Threat Rules (`rules/*.json`)

Every rule file in `rules/` is validated against [`schemas/threat_rule.schema.json`](schemas/threat_rule.schema.json) during `pytest` (`tests/test_schemas.py`).

### Required Structure
```json
{
  "$schema": "../schemas/threat_rule.schema.json",
  "campaign": "ExampleCampaign",
  "version": "2026.12.1",
  "rules": [
    {
      "id": "EX-001",
      "name": "Short Descriptive Rule Name",
      "severity": "high",
      "target": "workflow_content",
      "all_of": ["runs-on: self-hosted", "suspicious-step"],
      "description": "Concise explanation of the threat behavior.",
      "remediation": "Clear remediation steps for developers."
    }
  ]
}
```

### Supported Targets & Matchers
- **Targets:** `workflow_filename`, `workflow_content`, `file_path`, `file_content`, `git_commit_message`, `git_branch_or_pr`, `windows_persistence`, `local_artifact`.
- **Matchers (at least one required):** `patterns`, `all_of`, `any_of`, `regex_patterns`, `not_starts_with_hex`.
- **Scoping & False-Positive Control:** `file_globs`, `exclude_patterns`, `case_sensitive`, `min_size_bytes`.

### Guidelines for Rule PRs
1. **Unique Rule ID:** Pick a prefix matching the campaign (`^[A-Z]{2,8}-\d{3,4}$`) and confirm no duplicate IDs exist across `rules/*.json`.
2. **Minimize False Positives:** Scope `file_content` rules with `file_globs` and pair broad keywords using `all_of` + `any_of` or `exclude_patterns`.
3. **Match Severity to Certainty:** Use `critical` or `high` only for signs specific to an attack. If honest projects do it too, use `medium` and say so in the description.
4. **Bound Your Regexes:** Prefer `.{0,300}` over `.*`; scanned files are untrusted and can be crafted to make a pattern very slow.
5. **Cite a Source and Add Tests:** Link the public report in your pull request, then add a matching case and an ordinary look-alike to `tests/test_scan_coverage.py`.

---

## Contributing Presets (`presets/*.json`)

Both `presets/telemetry.json` and `presets/bloatware.json` are validated against [`schemas/preset.schema.json`](schemas/preset.schema.json).

### Telemetry Registry Tweaks (`presets/telemetry.json`)
- Every tweak **must** specify `hive` (`HKCU` or `HKLM`), `path`, `name`, `type` (`REG_DWORD`, `REG_QWORD`, `REG_SZ`, `REG_EXPAND_SZ`), `apply_value`, and `revert_value`.
- `apply_value` must differ from `revert_value` and match the registry value type (`int` for DWORD/QWORD, `str` for SZ/EXPAND_SZ).
- Keep `minimal` tweaks strictly non-destructive (`low` risk) and set `requires_admin` consistently (`true` for `HKLM` and for `HKCU` paths under `Software\Policies`, which Windows also locks for standard users; `false` otherwise).

### UWP Bloatware Entries (`presets/bloatware.json`)
- `package_name` must match `^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$` (no spaces, wildcards, or PowerShell metacharacters).
- `standard` preset entries must be `risk: "low"`.
- Never propose core Windows packages (Microsoft Store, Terminal, Defender, Calculator, Notepad, Photos, WebView2, or App Installer).

---

## Code Contribution Guidelines
- Keep scans strictly read-only and destructive file/registry operations reversible.
- Never execute shell commands with `shell=True`. Launch external tools through `pywinguard.core.system.run_tool`, using an absolute path.
- Treat scanned repositories as hostile: do not follow links out of them, and do not run anything they configure.
- Add `pytest` unit tests for new behavior (mocking `winreg`, `subprocess`, `psutil`, and `requests` so CI stays safe and offline).
