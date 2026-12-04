"""Shared fixtures for SearchSploit tests."""

from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"
EXPLOITDB = FIXTURES / "exploitdb"


@pytest.fixture()
def fixture_root() -> Path:
    return EXPLOITDB


@pytest.fixture()
def rc_path(tmp_path: Path, fixture_root: Path) -> Path:
    template = (FIXTURES / ".searchsploit_rc").read_text(encoding="utf-8")
    content = template.replace("FIXTURE_ROOT", fixture_root.as_posix())
    path = tmp_path / ".searchsploit_rc"
    path.write_text(content, encoding="utf-8")
    return path


@pytest.fixture()
def databases(rc_path: Path):
    from searchsploit import config

    return config.load_databases(rc_path)
