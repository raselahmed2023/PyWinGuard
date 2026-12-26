# PyWinGuard

**Find out whether a repo is booby-trapped before you open it, and clean up your Windows PC with the same tool.**

[![CI](https://github.com/raselahmed2023/PyWinGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/raselahmed2023/PyWinGuard/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/raselahmed2023/PyWinGuard?color=2D6A4F)](https://github.com/raselahmed2023/PyWinGuard/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-2D6A4F.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](pyproject.toml)
[![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-lightgrey.svg)](#quick-start)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-2D6A4F.svg)](#contribute)

In November 2026, attackers using stolen GitHub accounts sent probe pull requests to [more than 61,000 repositories](https://labs.cloudsecurityalliance.org/research/csa-research-note-wfx-github-ci-secret-stealer-20261112-csa/), looking for CI secrets to steal. Other campaigns hide code in a VS Code task that runs [when you open the folder](https://socket.dev/blog/polinrider-github-packagist), or in a "font" that is really a script.

PyWinGuard is a free, open-source Windows app that looks for the known signs of these attacks in your folders, your git history, your GitHub repositories and your Windows startup items. Scans never change anything.

![Scanner tab listing critical and high findings in a demo repository](docs/images/scanner-dark.png)

**[Download PyWinGuard.exe](https://github.com/raselahmed2023/PyWinGuard/releases/latest)** · [Quick start](#quick-start) · [Contribute](#contribute)

> [!IMPORTANT]
> Still on v1.0.1 or older? Please upgrade to v1.0.2. In those versions, scanning a folder that contained a malicious Git repository could leak your Windows login hash (a scrambled form of your password) to a server chosen by that repository. In v1.0.0, it could also run a program chosen by the repository.

---

## What it detects

| Campaign | How the attack works | What PyWinGuard looks for |
| --- | --- | --- |
| **wfx** (`wfx-loot`) | Stolen GitHub accounts push a secret stealer into CI | `wfx-docs` and `ci-check-1234` branches, commits such as `ci: refresh build cache`, `build-audit-xxxxxx.yml` workflows, hidden `.ci-*.sh` scripts, suspicious `package.json` install hooks |
| **PolinRider** | Hidden code runs when a project is opened or built | Obfuscated or whitespace-hidden code in `*.config.js` style build files, `.vscode/tasks.json` tasks that run on folder open, fake `.woff` / `.woff2` fonts |
| **GhostAction** | A fake "security" workflow sends your secrets away ([3,325 stolen in 2025](https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/)) | Known workflow names, servers and commit messages, dumped CI secrets, git-history scraping, unexpected self-hosted runners |

It can scan:

- **Local folders and git history**, offline: files, plus the newest 1,000 commits across all branches. `node_modules`, virtual environments and build output folders are skipped.
- **Windows persistence:** Startup folders and shortcuts, `Run` keys, scheduled tasks, running processes and services.
- **GitHub repositories**, using a public username or a read-only token. It checks workflows, branches, the newest 100 commits and pull requests, and files in the top folder and `.vscode`. Only `GET` requests are sent, and the token stays in memory.

You can move a flagged file to a **quarantine** and restore it with one click. Nothing is moved or deleted unless you ask.

**Severity tells you how sure it is.** *Critical* and *high* match something specific to an attack. *Medium* means attackers use it, but so do honest projects, so take a look.

**Know the limits.** PyWinGuard matches known signs of specific campaigns. It is not an antivirus, and a clean result does not prove that a repository is safe.

---

## It also looks after your PC

| Overview | Debloat |
| --- | --- |
| ![Overview tab with free memory, quick actions and top processes](docs/images/overview-light.png) | ![Debloat tab with a list of privacy tweaks](docs/images/debloat-dark.png) |

- **Cleanup:** preview, then clear temp files and the `npm`, `pnpm`, `yarn`, `pip`, Chrome, Edge and Firefox caches. Temp files from the last 24 hours are kept, and browser caches are off by default.
- **Startup manager:** turn startup items on or off with the same switch Task Manager uses.
- **Memory:** see the top processes and release idle memory. Critical Windows processes are protected.
- **Privacy and debloat presets:** *Minimal* only reduces ads and tracking for your user account. *Standard* also turns off common telemetry, Copilot and Recall snapshots, and can remove preinstalled apps. *Custom* lets you pick each item.

*Screenshots use a demo repository and sample system data.*

---

## Safety

1. **Scans are read-only.** They never change your files, git history, registry or GitHub repositories.
2. **Registry tweaks can be undone.** Original values are saved to `%LOCALAPPDATA%\PyWinGuard\backups\` first, and **Revert Backup** puts them back.
3. **Some actions are permanent.** Cleaned files are deleted, and removed apps have to be reinstalled from the Microsoft Store. The app asks before both.
4. **No administrator rights by default.** Windows asks for them only when a specific change needs them.
5. **Protected items stay protected.** Core apps (Store, Terminal, Defender, Calculator, Notepad, Photos) and critical processes are on a fixed blocklist.
6. **No telemetry.** PyWinGuard collects no usage data.

See [SECURITY.md](SECURITY.md) for how hostile repositories are handled and how to report a vulnerability privately.

---

## Quick start

### Download the app

1. Get `PyWinGuard.exe` and `SHA256SUMS.txt` from the [latest release](https://github.com/raselahmed2023/PyWinGuard/releases/latest). Python is not required.
2. [Verify the checksum](SECURITY.md#verifying-official-release-binaries).
3. Run `PyWinGuard.exe`, open **Scanner**, choose a folder and select **Scan Folder**.

The executable is not code-signed yet, so Windows SmartScreen may warn you the first time. It is built from the tagged source by [GitHub Actions](.github/workflows/build.yml).

### Run from source

Requires Python 3.11+ (with Tcl/Tk) on Windows 10 or 11:

```powershell
git clone https://github.com/raselahmed2023/PyWinGuard.git
cd PyWinGuard
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\pywinguard.exe
```

---

## Contribute

**You can add a detection without writing any Python.** Attack signatures live in [`rules/`](rules) and Windows tweaks in [`presets/`](presets). Both are JSON files, checked against a [schema](schemas) by the test suite.

These are real gaps in the current version:

| Task | Where | Skill |
| --- | --- | --- |
| Detect the wfx servers and stealer inside `.sh` scripts, not only workflows | `rules/wfx.json` | JSON |
| Detect the PolinRider variant that hides in PHP files such as `index.php` | `rules/polinrider.json` | JSON, regex |
| Add a rule file for another campaign, such as the Shai-Hulud npm worm | `rules/` | JSON, regex |
| Clean Cargo, NuGet or Gradle caches | `src/pywinguard/optimizer/cleaner.py` | Python |
| Clean Brave or Opera caches | `src/pywinguard/optimizer/cleaner.py` | Python |
| Scan from the command line, for use in CI | `src/pywinguard/main.py` | Python |
| Try the debloat presets in a Windows 10 or 11 virtual machine and report what happens | [Open an issue](https://github.com/raselahmed2023/PyWinGuard/issues/new) | Testing |

To claim one, [open an issue](https://github.com/raselahmed2023/PyWinGuard/issues/new) saying which task you are taking. [CONTRIBUTING.md](CONTRIBUTING.md) covers the rule format and how to avoid false alarms. False alarms and missed attacks are both worth reporting.

Run the checks before you open a pull request:

```powershell
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\ruff.exe format --check .
.\.venv\Scripts\pytest.exe
```

To build the executable yourself:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[build]"
.\.venv\Scripts\pyinstaller.exe --clean --noconfirm pywinguard.spec
```

If PyWinGuard is useful to you, a star helps other developers find it.

---

## License

[MIT](LICENSE)
