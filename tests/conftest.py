"""
tests/conftest.py  --  shared pytest fixtures  [Member B: Auth, UI & Integration]

Every test runs against a TEMPORARY database and storage folder, never the
real app.db / storage/. The seeded world (alice, bob, carol, admin + 3
documents) is created once per test run because Argon2id is deliberately slow.
"""
from __future__ import annotations

import io
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import seed as seed_module  # noqa: E402
from app import create_app  # noqa: E402
from app.config import TestConfig  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import AuditLog  # noqa: E402

PASSWORD = seed_module.TEST_PASSWORD


def build_app(folder: Path, **overrides):
    """A fresh app whose database and blobs live in `folder`."""
    return create_app(
        TestConfig,
        SQLALCHEMY_DATABASE_URI="sqlite:///" + (folder / "test.db").as_posix(),
        STORAGE_DIR=str(folder / "storage"),
        **overrides,
    )


@pytest.fixture(scope="session")
def world(tmp_path_factory):
    folder = tmp_path_factory.mktemp("sdms")
    app = build_app(folder)
    ids = seed_module.seed(app, verbose=False)
    return SimpleNamespace(app=app, folder=folder, ids=ids)


@pytest.fixture
def app(world):
    return world.app


def login(app, username: str, password: str = PASSWORD):
    """Return a test client that is logged in as `username`."""
    client = app.test_client()
    response = client.post("/login", data={"username": username, "password": password})
    assert response.status_code == 302, f"login failed for {username}"
    return client


@pytest.fixture
def as_user(app):
    return lambda username, password=PASSWORD: login(app, username, password)


def upload(client, filename: str = "note_FAKE.txt", content: bytes = b"FAKE test content") -> str:
    """Upload a document and return its id."""
    response = client.post("/upload", data={"file": (io.BytesIO(content), filename)},
                           content_type="multipart/form-data")
    assert response.status_code == 302
    return response.headers["Location"].rstrip("/").rsplit("/", 1)[-1]


def share(client, doc_id: str, username: str, role: str = "viewer", expiry: str = "never"):
    return client.post(f"/documents/{doc_id}/share",
                       data={"username": username, "role": role, "expiry": expiry})


def audit_rows(app, action: str | None = None) -> list[AuditLog]:
    with app.app_context():
        query = db.session.query(AuditLog)
        if action:
            query = query.filter_by(action=action)
        rows = query.order_by(AuditLog.id).all()
        db.session.expunge_all()
        return rows
