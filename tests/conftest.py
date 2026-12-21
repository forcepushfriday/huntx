"""Shared test fixtures.

The project config now resolves against the global ``~/.config/huntx/
config.toml`` (the accounts live there). Without isolation a test would read
the operator's real global file - not hermetic, and it breaks in CI where that
file is absent. This autouse fixture points the global path at a per-test file
that does not exist, so the roster is empty unless a test sets HUNTX_CONFIG
itself (monkeypatch's later setenv wins)."""

import pytest


@pytest.fixture(autouse=True)
def _isolate_global_config(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTX_CONFIG", str(tmp_path / "_absent_global.toml"))
