"""Shared pytest fixtures providing isolated SQLite WAL databases and TestClient."""

import sys
from pathlib import Path
from typing import Generator

import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.backend.core.config import get_settings
from src.backend.database.init_db import initialize_database
from src.backend.database.session import configure_database, get_engine, get_session_factory
from src.backend.main import create_app


@pytest.fixture()
def isolated_env(tmp_path: Path) -> Generator[dict, None, None]:
    """Configure a fresh isolated SQLite WAL database per test function."""
    db_path = tmp_path / "test_voiceguard.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    engine = configure_database(db_url)
    initialize_database(seed_demo=False, session_factory=get_session_factory())
    yield {"db_path": db_path, "db_url": db_url, "engine": engine}
    get_engine().dispose()


@pytest.fixture()
def client(isolated_env: dict, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """FastAPI TestClient bound to an isolated clean SQLite database (no demo seed)."""
    monkeypatch.setenv("VOICEGUARD_DATABASE_URL", isolated_env["db_url"])
    monkeypatch.setenv("VOICEGUARD_SEED_DEMO_DATA_ON_STARTUP", "false")
    get_settings.cache_clear()

    app = create_app()
    with TestClient(app) as tc:
        yield tc

    get_settings.cache_clear()


@pytest.fixture()
def admin_headers() -> dict:
    return {"Authorization": f"Bearer {get_settings().demo_admin_token}"}


@pytest.fixture()
def reviewer_headers() -> dict:
    return {"Authorization": f"Bearer {get_settings().demo_reviewer_token}"}
