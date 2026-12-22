# PyWinGuard

[![CI](https://github.com/raselahmed2023/PyWinGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/raselahmed2023/PyWinGuard/actions/workflows/ci.yml)
[![Release Build](https://github.com/raselahmed2023/PyWinGuard/actions/workflows/build.yml/badge.svg)](https://github.com/raselahmed2023/PyWinGuard/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-2D6A4F.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](pyproject.toml)
[![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-lightgrey.svg)](#quick-start)

**PyWinGuard** is a free, open-source, data-driven desktop utility for Windows 10/11 developers. It combines a read-only **Supply-Chain Security Scanner** (for local repositories, Windows persistence, and optional GitHub audits) with a calm, reversible **Windows PC Optimizer & Debloater**.

> **Screenshot Placeholder:** A preview of PyWinGuard's cozy Light/Dark Overview, Scanner, Optimizer, and Debloat views will be added in a later release.

---

## Core Features

### 1. Developer Supply-Chain Security Scanner
- **Local Folder & Git Scan (Offline, Read-Only):**
  - Detects **PolinRider** indicators: obfuscated `postcss.config.*` / build scripts, malicious `.vscode/tasks.json` (`runOn: folderOpen`) triggers, and fake `.woff`/`.woff2`/`.orc` font implants.
  - Detects **GhostAction** indicators: suspicious workflows (`security-audit.yml`, `github_actions_security.yml`), `Cache Cleanup` + `runs-on: self-hosted` backdoors, `fetch-depth: 0` + `git log -p --all` secret scraping, and unauthorized Windows self-hosted runners.
  - Detects **wfx** (`wfx-loot`) footprints: `wfx-docs` branches, sandwich commits (`ci: refresh build cache`, `ci: restore`, `ci: cleanup`), hidden `.ci-*.sh` scripts, and suspicious `package.json` install hooks.
  - Inspects Windows Startup folders, `Run` keys, Scheduled Tasks, running processes, and services.
- **Remote GitHub Audit (Optional Read-Only PAT or Public Username):**
  - Uses strictly `GET` requests against GitHub REST API v3; tokens remain in memory only and are never written to disk.
  - Links directly to matching commits, branches, pull requests, and workflows in your browser.
- **Two-Step Safe Quarantine:**
  - Flagged local files are never hard-deleted on scan. You can move them to `%LOCALAPPDATA%\PyWinGuard\quarantine\` (`.qbin` payload + SHA-256 manifest) with 1-click **Restore**, **Delete**, or **Empty Vault**.

### 2. Windows PC Optimizer & Reversible Debloater
- **Overview Dashboard:** Real-time CPU%, Free RAM, Disk Free, quick-action cards, and top memory processes with a strict protected-process denylist (`System`, `csrss.exe`, `lsass.exe`, `memcompression`, `msmpeng.exe`, `svchost.exe`, `explorer.exe`, etc.).
- **Safe Direct Cleanup:** Preview and clean `%TEMP%` (files from the last 24 hours are kept), optional browser caches (Chrome, Edge, Firefox — unchecked by default), and developer caches (`npm`, `pnpm`, `yarn`, `pip`).
- **Memory Working-Set Trim:** Calls Windows `EmptyWorkingSet` / `SetProcessWorkingSetSize` via `ctypes` to release idle RAM safely.
- **Startup Manager:** Enable/disable `HKCU`/`HKLM` `Run` keys and Startup folder items through `StartupApproved`, the same switch Task Manager uses.
- **Reversible Telemetry & UWP Bloatware Presets:**
  - `Minimal`: Safe privacy/ad-ID reductions (`HKCU` only, no elevation; keeps Store, Xbox, and all apps intact).
  - `Standard`: Disables common telemetry, lock-screen/Start ads, Bing Start suggestions, Copilot, and Recall snapshots, and removes low-risk consumer UWP bloatware while protecting core apps (Store, Terminal, Defender, Calculator, Notepad, Photos).
  - `Custom`: Individual checkboxes per tweak and app.

---

## Safety Guarantees

1. **Read-Only Scans by Default:** Scanning never modifies repositories, git history, registry keys, or remote GitHub resources.
2. **Automatic Lightweight Registry Backups (`< 100 KB`):** Every telemetry apply operation saves original values (`existed`, `type`, `value`) to `%LOCALAPPDATA%\PyWinGuard\backups\reg_backup_<timestamp>.json` for 1-click **Revert Backup**.
3. **Opt-In System Restore Point:** `"Create System Restore Point"` is **unchecked by default** and runs only when explicitly selected.
4. **Least-Privilege Execution:** Launches as a standard user; prompts for UAC elevation only when applying `HKLM` or policy tweaks, creating a Restore Point, or removing provisioned UWP packages.
5. **Zero Telemetry:** PyWinGuard collects zero analytics or usage data.

---

## Data-Driven Rules & Presets

All detection signatures and Windows tweaks live in external JSON files validated by JSON Schemas:

| Directory | Purpose | Schema |
| --- | --- | --- |
| [`rules/`](rules) | Threat signatures (`polinrider.json`, `ghostaction.json`, `wfx.json`) | [`schemas/threat_rule.schema.json`](schemas/threat_rule.schema.json) |
| [`presets/`](presets) | Telemetry registry tweaks (`telemetry.json`) & UWP apps (`bloatware.json`) | [`schemas/preset.schema.json`](schemas/preset.schema.json) |

Community contributors can add new IOCs or reversible tweaks via Pull Requests without touching Python code. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Quick Start

### Option A — Standalone Windows `.exe` (Recommended for Users)
1. Download `PyWinGuard.exe` and `SHA256SUMS.txt` from the [GitHub Releases](https://github.com/raselahmed2023/PyWinGuard/releases) page.
2. Verify the SHA-256 checksum in PowerShell (see [SECURITY.md](SECURITY.md)).
3. Run `PyWinGuard.exe` directly — no Python installation required.

### Option B — Run From Source (Developers)
Requires **Python 3.11+** on Windows 10/11 (with **Tcl/Tk** included):

```powershell
git clone https://github.com/raselahmed2023/PyWinGuard.git
cd PyWinGuard
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Launch the desktop UI
.\.venv\Scripts\pywinguard.exe
# or: .\.venv\Scripts\python.exe -m pywinguard
```

### Run Tests & Lint Checks Locally
```powershell
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\ruff.exe format --check .
.\.venv\Scripts\pytest.exe
```

### Build Standalone `.exe` Locally
```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev,build]"
.\.venv\Scripts\pyinstaller.exe --clean --noconfirm pywinguard.spec
```

---

## License

Released under the [MIT License](LICENSE).
