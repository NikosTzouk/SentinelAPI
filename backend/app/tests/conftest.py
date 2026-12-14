"""Pytest fixtures providing an isolated database, clean Redis/FakeRedis store, and FastAPI TestClient."""
from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

TEST_DB_PATH = Path("./test_sentinelapi_suite.db").resolve()
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["APP_ENV"] = "testing"
os.environ["REDIS_URL"] = "redis://127.0.0.1:6399/15"  # Forces deterministic embedded FakeRedis in tests
os.environ["REDIS_FALLBACK_ENABLED"] = "true"
os.environ["SEED_DEMO_DATA"] = "true"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.database import Base, SessionLocal, engine  # noqa: E402
from app.core.redis_client import redis_manager  # noqa: E402
from app.main import app  # noqa: E402
from app.services.seed_service import seed_demo_environment  # noqa: E402


@pytest.fixture(autouse=True)
def reset_state() -> Generator[None, None, None]:
    """Reset database schema, re-seed deterministic RBAC/DemoHealth fixtures, and flush Redis per test."""
    redis_manager.reset_for_testing()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_demo_environment(db)
    yield
    redis_manager.reset_for_testing()


@pytest.fixture()
def client() -> Generator[TestClient, None, None]:
    with TestClient(app) as c:
        yield c


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    engine.dispose()
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{TEST_DB_PATH}{suffix}")
        if candidate.exists():
            try:
                candidate.unlink()
            except OSError:
                pass
