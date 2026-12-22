"""Shared fixtures that keep the test suite away from the developer's real app data."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolated_app_data(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Point %LOCALAPPDATA% at a throwaway folder for every test."""
    local_app_data = tmp_path_factory.mktemp("localappdata")
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    return local_app_data
