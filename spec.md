# PyWinGuard — Technical Specification (`SPEC.md`)

**Version:** 1.0.1  
**License:** MIT  
**Target OS:** Windows 10 / Windows 11 (64-bit)  
**Tech Stack:** Python 3.11+, `CustomTkinter`, `psutil`, `requests`, `ctypes`, `PyInstaller`, `pytest`

---

## 1. Overview & Purpose

**PyWinGuard** is a free, open-source, data-driven Windows desktop utility built specifically for developers. It combines two core workflows in one lightweight desktop app:

1. **Developer Supply-Chain Security Scanner:** Detects the PolinRider fake-font implant, GhostAction GitHub Actions workflows (including self-hosted runner backdoors), and `wfx` CI secret-stealer footprints across local repositories, local PC persistence points, and (optionally) remote GitHub repositories.
2. **Windows PC Optimizer & Debloater:** Provides one-click safe temp/dev-cache cleanup, safe RAM working-set cleanup, a live CPU/RAM monitor, a Startup Manager, and reversible Telemetry/Bloatware removal presets.

All threat signatures and debloat presets live in **external JSON files** (`rules/`, `presets/`) so the open-source community can review, update, and contribute new rules via Pull Requests without modifying Python code.

---

## 2. Core Features (v1.0 Scope)

### 2.1 Security Scanner (Hybrid Mode)
- **Local Folder & PC Scan (No Token Required):**
  - Scans selected local project directories for PolinRider fake-font implant indicators (e.g., obfuscated `postcss.config.*`, malicious `.vscode/tasks.json` auto-run triggers, fake font/asset payloads).
  - Scans `.github/workflows/*.yml` and local `git log` history for GhostAction and `wfx` patterns.
  - Checks local Windows persistence locations (Startup folders, Run registry keys, Scheduled Tasks) and active services for unauthorized GitHub self-hosted runners or stealer artifacts.
- **Remote GitHub Scan (Optional Read-Only PAT):**
  - Uses a fine-grained **read-only** Personal Access Token (`Contents: Read`, `Actions: Read`, `Pull requests: Read`) via GitHub REST API.
  - Scans all public/private repositories owned by the user for:
    - Suspicious workflow files (`security-audit.yml`, `github_actions_security.yml`, `Cache Cleanup` with `runs-on: self-hosted`).
    - Secret-mining patterns (`fetch-depth: 0` paired with `git log -p --all`).
    - `wfx` indicators: open/leftover `wfx-docs` branches or probe PRs, "sandwich commits" (`ci: refresh build cache` followed by `ci: restore` / `ci: cleanup`), and hidden `.ci-*.sh` scripts with `package.json` `postinstall` hooks.
- **Read-Only Default + Safe Quarantine / Delete:**
  - All scans are strictly **read-only** by default.
  - Local flagged files support **Two-Step Delete**: move to `%LOCALAPPDATA%\PyWinGuard\quarantine\` (typically a few KB) with metadata for 1-click Restore, or Permanent Delete (plus an **Empty Quarantine** button).
  - Remote GitHub findings display direct links to the offending commit/workflow/PR with step-by-step remediation guidance (no destructive remote auto-deletes).

### 2.2 PC Optimizer & Memory Cleanup
- **One-Click Safe Cleanup (Direct Delete, Zero Backup Overhead):**
  - Clears Windows Temp (`%TEMP%`, `C:\Windows\Temp`; files from the last 24 hours are kept), browser caches (optional checkboxes), and developer caches (`npm`, `pnpm`, `yarn`, `pip`).
- **Safe Memory Cleanup:**
  - Uses Windows API (`EmptyWorkingSet` / `SetProcessWorkingSetSize` via `ctypes`) to safely release unused working-set RAM without crashing active applications.
- **Live System Monitor:**
  - Displays real-time CPU%, RAM usage (GB / %), and top 10 memory-consuming processes with a safe End Process option (protected against killing critical Windows processes).
- **Startup Manager:**
  - Lists Windows Startup apps (Registry `Run` keys + Startup folder) with 1-click Enable/Disable toggles.

### 2.3 Telemetry & Bloatware Presets (Reversible)
- **Presets (`presets/*.json`):**
  - `Minimal`: Safe telemetry/ad reductions only; keeps Store, Xbox, and core apps intact.
  - `Standard`: Disables common telemetry, lock-screen/Start ads, Copilot/Recall toggles, and removes commonly unwanted pre-installed UWP bloatware.
  - `Custom`: Individual checkboxes per tweak/app.
- **Lightweight Safety Backup:**
  - **Default (< 100 KB):** Saves original Registry key values to `%LOCALAPPDATA%\PyWinGuard\backups\reg_backup_<timestamp>.json` before any change, enabling 1-click **Undo / Revert**.
  - **Optional Checkbox (Unchecked by Default):** "Create Windows System Restore Point before applying" (0 MB used when unchecked; ~300 MB–2 GB managed by Windows when checked).

---

## 3. System Architecture

### 3.1 Design Principles
- **Data-Driven:** Detection patterns (`rules/`) and Windows tweaks (`presets/`) are JSON files validated by JSON Schemas (`schemas/`) in CI.
- **Non-Blocking UI:** All scanning, GitHub API calls, cleanup, and debloat tasks run in background worker threads (`concurrent.futures` / `threading` + `queue.Queue`) with real-time progress bars and a **Cancel** button so the `CustomTkinter` UI never freezes.
- **Least-Privilege Elevation:** Runs as a standard user for local/GitHub scanning and basic temp cleanup; prompts for UAC Administrator elevation only when executing system-wide registry tweaks, UWP debloat, or Restore Point creation.
- **Zero Telemetry:** PyWinGuard collects zero user analytics.

### 3.2 Repository Folder Structure

```text
PyWinGuard/
├── .github/
│   └── workflows/
│       ├── ci.yml                 # pytest + JSON schema validation + ruff lint
│       └── build.yml              # Transparent PyInstaller Windows .exe build on release tags
├── src/
│   └── pywinguard/
│       ├── __init__.py
│       ├── main.py                # App entry point & UAC helper
│       ├── core/
│       │   ├── config.py          # App paths, settings, rule loader
│       │   ├── quarantine.py      # Quarantine, restore, and permanent delete manager
│       │   ├── backup.py          # Lightweight JSON registry backup & optional Restore Point
│       │   ├── system.py          # Hardened external tool launcher & link detection
│       │   └── task_runner.py     # Background worker queue & cancellation
│       ├── scanner/
│       │   ├── local_scanner.py   # Repo files, local git log, PC persistence/runners
│       │   ├── github_scanner.py  # Optional GitHub REST API remote repo & commit scanner
│       │   └── rule_engine.py     # Loads & evaluates rules/*.json
│       ├── optimizer/
│       │   ├── cleaner.py         # Safe temp & dev cache cleaner
│       │   ├── memory.py          # RAM working-set trim & system monitor
│       │   ├── process_table.py   # Fast single-call Windows process list
│       │   └── startup.py         # Windows Startup manager
│       ├── debloat/
│       │   ├── telemetry.py       # Registry tweak applier & reverter
│       │   └── apps.py            # PowerShell AppxPackage removal wrapper
│       └── ui/
│           ├── app.py             # Main CustomTkinter window & sidebar navigation
│           ├── tab_dashboard.py   # Live CPU/RAM monitor + Quick Scan/Clean
│           ├── tab_scanner.py     # Local/GitHub scan UI + Quarantine/Delete table
│           ├── tab_optimizer.py   # Safe Cleanup + Memory Trim + Startup Manager
│           └── tab_debloat.py     # Minimal/Standard/Custom presets + Undo button
├── rules/
│   ├── polinrider.json            # PolinRider fake-font & VS Code task indicators
│   ├── ghostaction.json           # GhostAction & self-hosted runner workflow signatures
│   └── wfx.json                   # wfx probe PR, sandwich commits, postinstall hooks
├── presets/
│   ├── telemetry.json             # Reversible registry tweaks (Minimal / Standard)
│   └── bloatware.json             # Removable UWP app list with safety ratings
├── schemas/
│   ├── threat_rule.schema.json    # Validates community PRs to rules/*.json
│   └── preset.schema.json         # Validates community PRs to presets/*.json
├── tests/
│   ├── test_rule_engine.py
│   ├── test_quarantine.py
│   └── test_schemas.py
├── SPEC.md
├── README.md
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                        # MIT License
└── pyproject.toml
```

---

## 4. External JSON Schemas (Community Contributions)

### 4.1 Threat Rule Example (`rules/ghostaction.json`)
```json
{
  "campaign": "GhostAction",
  "version": "2026.12.1",
  "rules": [
    {
      "id": "GA-001",
      "name": "Suspicious Security Audit Workflow",
      "severity": "high",
      "target": "workflow_filename",
      "patterns": ["security-audit.yml", "github_actions_security.yml"],
      "description": "Workflow filename commonly abused by GhostAction to exfiltrate CI secrets."
    },
    {
      "id": "GA-002",
      "name": "Self-Hosted Runner Cache Cleanup Backdoor",
      "severity": "critical",
      "target": "workflow_content",
      "all_of": ["runs-on: self-hosted", "Cache Cleanup"],
      "description": "Disguised workflow targeting self-hosted runners to harvest host credentials."
    },
    {
      "id": "GA-003",
      "name": "Full Git History Secret Mining",
      "severity": "high",
      "target": "workflow_content",
      "all_of": ["fetch-depth: 0", "git log -p --all"],
      "description": "Clones full repository history inside CI to scrape historical secrets."
    }
  ]
}
```

### 4.2 Telemetry / Debloat Preset Example (`presets/telemetry.json`)
```json
{
  "id": "disable-advertising-id",
  "name": "Disable Windows Advertising ID",
  "preset": "minimal",
  "risk": "low",
  "registry": {
    "hive": "HKCU",
    "path": "Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo",
    "name": "Enabled",
    "type": "REG_DWORD",
    "apply_value": 0,
    "revert_value": 1
  }
}
```

---

## 5. Transparent Build & Open-Source Trust

1. **Automated CI (`ci.yml`):** Runs `ruff` linting, `pytest` unit tests, and JSON Schema validation on every Pull Request to ensure community-submitted rules cannot break the app.
2. **Transparent Release Builds (`build.yml`):** Triggered on version tags (`v*`). Builds the standalone Windows `.exe` via `PyInstaller` directly on GitHub's hosted Windows runners, generates a `SHA256SUMS.txt` checksum file, and publishes both to GitHub Releases.

---

## 6. v1.0 Implementation Roadmap

- **Phase 1 — Foundation & Rules:** Initialize repo, `pyproject.toml`, MIT `LICENSE`, JSON schemas, and initial `rules/` + `presets/` files.
- **Phase 2 — Security Scanner Engine:** Build `rule_engine.py`, `local_scanner.py`, `github_scanner.py`, and `quarantine.py` with unit tests.
- **Phase 3 — Optimizer & Debloat Engine:** Build `cleaner.py`, `memory.py`, `startup.py`, `backup.py`, `telemetry.py`, and `apps.py`.
- **Phase 4 — Desktop GUI:** Build the 4-tab `CustomTkinter` interface (`Dashboard`, `Scanner`, `Optimizer`, `Debloat`) wired to `task_runner.py`.
- **Phase 5 — Packaging & Open-Source Release:** Add `ci.yml`, `build.yml`, `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and publish `v1.0.0`.
