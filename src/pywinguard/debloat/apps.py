"""Safe Windows UWP bloatware detection and PowerShell AppxPackage removal wrapper."""

from __future__ import annotations

import contextlib
import json
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from pywinguard.core.config import get_app_paths

SAFE_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")

PROTECTED_CORE_APPS: frozenset[str] = frozenset(
    {
        "microsoft.desktopappinstaller",
        "microsoft.net.native",
        "microsoft.sechealthui",
        "microsoft.storepurchaseapp",
        "microsoft.ui.xaml",
        "microsoft.vclibs",
        "microsoft.webview2runtime",
        "microsoft.windows.photos",
        "microsoft.windows.shellexperiencehost",
        "microsoft.windowscalculator",
        "microsoft.windowsdefender",
        "microsoft.windowsnotepad",
        "microsoft.windowsstore",
        "microsoft.windowsterminal",
    }
)


class BloatwareLoadError(Exception):
    """Raised when presets/bloatware.json cannot be loaded or contains unsafe definitions."""


@dataclass(frozen=True, slots=True)
class BloatwareApp:
    """Removable UWP app metadata loaded from ``presets/bloatware.json``."""

    id: str
    name: str
    package_name: str
    preset: str
    risk: str
    category: str
    description: str
    remove_provisioned: bool = True
    windows_versions: tuple[str, ...] = ("10", "11")
    reinstall_hint: str = ""
    installed: bool | None = None


@dataclass(slots=True)
class AppRemovalResult:
    """Outcome summary after removing selected UWP packages."""

    removed_ids: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)
    skipped_protected: list[str] = field(default_factory=list)


def validate_package_name(package_name: str) -> str:
    """Validate ``package_name`` against a strict allowlist regex to prevent injection."""
    cleaned = package_name.strip()
    if not SAFE_PACKAGE_NAME_RE.fullmatch(cleaned):
        raise ValueError(f"Unsafe or invalid Appx package identifier: {package_name!r}")
    return cleaned


def is_protected_app(package_name: str) -> bool:
    """Return True if ``package_name`` matches a protected core Windows application."""
    normalized = package_name.strip().lower()
    if not normalized:
        return True
    return any(
        normalized == protected or normalized.startswith(f"{protected}.")
        for protected in PROTECTED_CORE_APPS
    )


class BloatwareManager:
    """Loads ``presets/bloatware.json``, detects installed UWP apps, and removes them safely."""

    def __init__(self, *, presets_dir: Path | str | None = None) -> None:
        paths = get_app_paths()
        self.presets_dir = (
            Path(presets_dir).resolve() if presets_dir is not None else paths.presets_dir
        )

    def load_apps(self) -> list[BloatwareApp]:
        """Load and validate UWP bloatware definitions from ``presets/bloatware.json``."""
        preset_file = self.presets_dir / "bloatware.json"
        if not preset_file.is_file():
            raise BloatwareLoadError(f"Bloatware preset file not found: {preset_file}")

        try:
            raw = json.loads(preset_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BloatwareLoadError(f"Failed to parse {preset_file.name}: {exc}") from exc

        apps: list[BloatwareApp] = []
        for item in raw.get("items", ()):
            try:
                pkg = validate_package_name(str(item["package_name"]))
            except ValueError as exc:
                raise BloatwareLoadError(str(exc)) from exc

            apps.append(
                BloatwareApp(
                    id=str(item["id"]),
                    name=str(item["name"]),
                    package_name=pkg,
                    preset=str(item["preset"]),
                    risk=str(item["risk"]),
                    category=str(item.get("category", "utilities")),
                    description=str(item["description"]),
                    remove_provisioned=bool(item.get("remove_provisioned", True)),
                    windows_versions=tuple(
                        str(v) for v in item.get("windows_versions", ("10", "11"))
                    ),
                    reinstall_hint=str(item.get("reinstall_hint", "")),
                )
            )
        return apps

    def filter_apps(
        self,
        *,
        preset: str | None = None,
        app_ids: Sequence[str] | None = None,
    ) -> list[BloatwareApp]:
        """Filter bloatware apps by preset tier (``minimal`` returns empty) or explicit IDs."""
        all_apps = self.load_apps()
        if app_ids is not None:
            wanted = set(app_ids)
            return [app for app in all_apps if app.id in wanted]

        if preset == "minimal":
            return []
        if preset == "standard":
            return [app for app in all_apps if app.preset == "standard"]
        if preset in (None, "all", "custom"):
            return all_apps

        raise ValueError(f"Unknown bloatware preset tier: {preset!r}")

    def detect_installed_apps(
        self,
        apps: Sequence[BloatwareApp] | None = None,
        *,
        timeout: float = 20.0,
    ) -> list[BloatwareApp]:
        """Query installed Appx packages via PowerShell and populate ``installed`` status."""
        target_apps = list(apps) if apps is not None else self.load_apps()
        if sys.platform != "win32":
            return [replace(app, installed=None) for app in target_apps]

        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-AppxPackage | Select-Object -ExpandProperty Name",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                shell=False,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return [replace(app, installed=None) for app in target_apps]

        if proc.returncode != 0:
            return [replace(app, installed=None) for app in target_apps]

        installed_names = {
            line.strip().lower() for line in proc.stdout.splitlines() if line.strip()
        }
        return [
            replace(app, installed=(app.package_name.lower() in installed_names))
            for app in target_apps
        ]

    def remove_apps(
        self,
        apps: Sequence[BloatwareApp | str],
        *,
        remove_provisioned: bool = True,
        timeout: float = 30.0,
    ) -> AppRemovalResult:
        """Safely remove selected UWP apps after regex and protected-app validation."""
        result = AppRemovalResult()

        for entry in apps:
            app_id = entry.id if isinstance(entry, BloatwareApp) else entry
            raw_pkg = entry.package_name if isinstance(entry, BloatwareApp) else entry
            should_deprovision = (
                remove_provisioned and entry.remove_provisioned
                if isinstance(entry, BloatwareApp)
                else remove_provisioned
            )

            try:
                pkg = validate_package_name(raw_pkg)
            except ValueError as exc:
                result.failed[app_id] = str(exc)
                continue

            if is_protected_app(pkg):
                result.skipped_protected.append(app_id)
                result.failed[app_id] = (
                    f"Refusing to remove protected core Windows application '{pkg}'."
                )
                continue

            if sys.platform != "win32":
                result.failed[app_id] = "UWP package removal is only supported on Windows."
                continue

            ps_remove = f"Get-AppxPackage -Name '{pkg}' | Remove-AppxPackage -ErrorAction Stop"
            try:
                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_remove],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    shell=False,
                    check=False,
                )
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
                result.failed[app_id] = f"PowerShell invocation failed for '{pkg}': {exc}"
                continue

            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
                result.failed[app_id] = f"Failed to remove '{pkg}': {detail}"
                continue

            if should_deprovision:
                ps_deprovision = (
                    "Get-AppxProvisionedPackage -Online | "
                    f"Where-Object {{ $_.DisplayName -eq '{pkg}' }} | "
                    "Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue"
                )
                with contextlib.suppress(FileNotFoundError, subprocess.TimeoutExpired, OSError):
                    subprocess.run(
                        [
                            "powershell",
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            ps_deprovision,
                        ],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout,
                        shell=False,
                        check=False,
                    )

            result.removed_ids.append(app_id)

        return result
