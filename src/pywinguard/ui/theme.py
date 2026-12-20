"""Centralized design tokens, color palette, typography, and spacing for PyWinGuard."""

from __future__ import annotations

import customtkinter as ctk

ThemePair = tuple[str, str]  # (light_hex, dark_hex)

FONT_FAMILY = "Segoe UI"
FONT_MONO = "Consolas"

# Radii & border geometry
RADIUS_CARD = 14
RADIUS_CONTROL = 10
RADIUS_PILL = 10
BORDER_WIDTH = 1

# Spacing scale
PAD_PAGE = 22
PAD_CARD = 16
PAD_GAP = 12

# Light mode (default) & Dark mode tokens
COLOR_CANVAS: ThemePair = ("#FAF9F6", "#171A19")
COLOR_SURFACE: ThemePair = ("#FFFFFF", "#202422")
COLOR_SURFACE_SUBTLE: ThemePair = ("#F3F1EC", "#262B28")
COLOR_BORDER: ThemePair = ("#E6E2DA", "#2E3431")

COLOR_HERO_BG: ThemePair = ("#EBF3EE", "#1F2D26")
COLOR_HERO_ACCENT_SOFT: ThemePair = ("#D7E7DD", "#283D32")
COLOR_HERO_BORDER: ThemePair = ("#D4E4DA", "#2C4035")

COLOR_ACCENT: ThemePair = ("#2D6A4F", "#52B788")
COLOR_ACCENT_HOVER: ThemePair = ("#23533D", "#40916C")
COLOR_ACCENT_TEXT: ThemePair = ("#FFFFFF", "#171A19")

COLOR_TEXT: ThemePair = ("#1F2421", "#F1F3F2")
COLOR_TEXT_MUTED: ThemePair = ("#6B726E", "#9AA39E")

COLOR_PILL_TRACK: ThemePair = ("#EFECE6", "#252A28")
COLOR_PILL_HOVER: ThemePair = ("#E5E1D8", "#303633")

COLOR_DANGER: ThemePair = ("#C0392B", "#E06C60")
COLOR_DANGER_HOVER: ThemePair = ("#A93226", "#C0392B")
COLOR_DANGER_GHOST_HOVER: ThemePair = ("#FBEAE8", "#362220")
COLOR_DANGER_BORDER: ThemePair = ("#E5B9B3", "#5A332F")

COLOR_WARNING: ThemePair = ("#B7791F", "#D69E2E")
COLOR_WARNING_SOFT: ThemePair = ("#FEF6E6", "#332B1D")

COLOR_SUCCESS: ThemePair = ("#2D6A4F", "#52B788")
COLOR_INFO: ThemePair = ("#2B6CB0", "#63B3ED")

SEVERITY_COLORS: dict[str, ThemePair] = {
    "critical": ("#C0392B", "#E06C60"),
    "high": ("#C86428", "#E28743"),
    "medium": ("#B7791F", "#D69E2E"),
    "low": ("#2B6CB0", "#63B3ED"),
}

RISK_COLORS: dict[str, ThemePair] = {
    "high": ("#C0392B", "#E06C60"),
    "medium": ("#B7791F", "#D69E2E"),
    "low": ("#2D6A4F", "#52B788"),
}


def pick_color(pair: ThemePair, mode: str) -> str:
    """Resolve a ``(light, dark)`` token pair for raw Tkinter canvas drawing."""
    return pair[1] if mode.lower() == "dark" else pair[0]


def font_hero() -> ctk.CTkFont:
    """Large cozy metric headline font."""
    return ctk.CTkFont(family=FONT_FAMILY, size=28, weight="bold")


def font_title() -> ctk.CTkFont:
    """Page / section title font."""
    return ctk.CTkFont(family=FONT_FAMILY, size=20, weight="bold")


def font_heading() -> ctk.CTkFont:
    """Card heading font."""
    return ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold")


def font_body(*, bold: bool = False) -> ctk.CTkFont:
    """Standard body copy font."""
    return ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold" if bold else "normal")


def font_small(*, bold: bool = False) -> ctk.CTkFont:
    """Muted caption and badge font."""
    return ctk.CTkFont(family=FONT_FAMILY, size=11, weight="bold" if bold else "normal")


def font_mono() -> ctk.CTkFont:
    """Monospaced font for command lines and paths."""
    return ctk.CTkFont(family=FONT_MONO, size=11)
