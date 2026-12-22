# Security Policy

## Supported Versions

| Version / Branch | Security Updates |
| --- | --- |
| `main` / latest `v1.0.x` | Supported |
| Older pre-release snapshots | Not supported |

---

## Security & Safety Architecture

PyWinGuard is built for developers auditing potentially compromised workstations and repositories:

- **Read-Only Scanning:** Local repository scans, `git log` inspection, persistence checks, and GitHub REST API scans (`GET` only) never modify scanned files or remote repositories.
- **In-Memory GitHub Tokens:** Optional fine-grained Personal Access Tokens (`Contents: Read`, `Actions: Read`, `Pull requests: Read`) are read directly from the masked UI field in memory and are never written to disk or logs.
- **Two-Step Local Quarantine:** Flagged files are moved to `%LOCALAPPDATA%\PyWinGuard\quarantine\` as `.qbin` payloads with SHA-256 verification and traversal guards rather than immediately deleted.
- **Reversible Registry Tweaks:** Every telemetry change writes a JSON snapshot (`< 100 KB`) under `%LOCALAPPDATA%\PyWinGuard\backups\` before applying edits.
- **Protected Processes & Core Apps:** Critical Windows processes (`System`, `csrss.exe`, `lsass.exe`, `memcompression`, `msmpeng.exe`, `svchost.exe`, `explorer.exe`, etc.) and core UWP apps (Store, Terminal, Defender, Calculator, Notepad, Photos) are hardcoded on non-overridable blocklists.
- **Hostile Repositories:** `git` is run with repository-configured programs, hooks, and network access disabled, is never picked up from the scanned folder, and links leading out of a repository are reported but not followed.
- **No Shell Interpolation:** All `git`, `schtasks`, and PowerShell invocations run with `subprocess.run(..., shell=False)` and strict identifier validation.

---

## Verifying Official Release Binaries

Official `PyWinGuard.exe` binaries are built transparently on GitHub's hosted `windows-latest` runners via [`.github/workflows/build.yml`](.github/workflows/build.yml) directly from tagged source commits (`v*`). No opaque third-party packers or UPX compression are used.

After downloading `PyWinGuard.exe` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/raselahmed2023/PyWinGuard/releases), verify the checksum in PowerShell:

```powershell
Get-FileHash .\PyWinGuard.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

Confirm the lowercase SHA-256 digest printed by `Get-FileHash` matches the digest in `SHA256SUMS.txt` bit-for-bit before launching.

---

## Reporting a Vulnerability

If you discover a security issue (for example, a command-injection vector, path-traversal flaw in quarantine/backups, or bypass of protected process/app guardrails):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately using **GitHub Security Advisories** (`Security` tab -> `Report a vulnerability`) on `https://github.com/raselahmed2023/PyWinGuard/security/advisories`.
3. Include steps to reproduce, affected version/commit, and potential impact. We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
