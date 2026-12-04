"""Fixtures for the Notification and Alert Management test suite (Taha Ramadan, Sprint 2).

Every test gets a brand-new temporary SQLite database (never ``security_system.db``),
an app that serves only this service, the 4 seeded accounts (one per role) and
helpers to build tokens and sample records.
"""

import os
import shutil
import tempfile
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from werkzeug.security import generate_password_hash

from common.auth import create_token
from common.constants import AccountStatus
from config import TestConfig
from database import get_db, utc_now
from seed import SEED_PASSWORD, SEED_USERS
from services.users.models import UserRepository
from services.notifications.models import NotificationRepository
from services.notifications.run import create_service_app

#: Seeded user ids, in the order of seed.SEED_USERS.
ADMIN_ID, ANALYST_ID, EMPLOYEE_ID, AUDITOR_ID = 1, 2, 3, 4


@pytest.fixture(scope="session")
def password_hash():
    """Hash the seed password once per run (scrypt is slow on purpose)."""
    return generate_password_hash(SEED_PASSWORD)


@pytest.fixture
def db_path():
    """Path of a throwaway database, deleted after the test."""
    folder = tempfile.mkdtemp(prefix="notif-test-")
    yield os.path.join(folder, "test.db")
    shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def app(db_path, password_hash):
    """The Notification and Alert Management service alone, on the temporary database, with one user per role."""
    app = create_service_app(TestConfig, DATABASE=db_path)
    with app.app_context():
        users = UserRepository()
        for seed in SEED_USERS:
            users.insert({**seed, "password_hash": password_hash, "account_status": AccountStatus.ACTIVE,
                          "created_date": utc_now()})
    return app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def auth(app):
    """``auth("admin")`` -> headers with a valid bearer token for that seeded role."""

    def _auth(role):
        with app.app_context():
            user = get_db().execute("SELECT * FROM users WHERE role = ?", (role,)).fetchone()
            return {"Authorization": f"Bearer {create_token(dict(user))}"}

    return _auth


@pytest.fixture
def expired_token(app):
    """A correctly signed token whose expiry date is in the past."""
    past = datetime.now(timezone.utc) - timedelta(hours=3)
    token = jwt.encode({"sub": str(ADMIN_ID), "username": "admin", "role": "admin",
                        "iat": past, "exp": past + timedelta(minutes=5)},
                       app.config["SECRET_KEY"], algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(autouse=True)
def isolated_outbox(db_path, monkeypatch):
    """Mock providers write to an outbox folder next to the temporary database, and work by default."""
    monkeypatch.delenv("OUTBOX_DIR", raising=False)
    monkeypatch.setenv("MOCK_PROVIDER_MODE", "ok")
    monkeypatch.setattr("services.notifications.providers.BACKOFF_SECONDS", 0)
    return os.path.join(os.path.dirname(db_path), "outbox")


@pytest.fixture
def payload():
    """A valid body for ``POST /notifications`` addressed to the analyst."""
    return {"user_id": ANALYST_ID, "title": "Phishing campaign detected",
            "message": "Do not open emails from invoices@paypa1.com", "notification_type": "Security Alert",
            "severity_level": "Medium"}


@pytest.fixture
def make_notification(app):
    """``make_notification(user_id, status="Unread", severity="Low")`` inserts one directly."""

    def _make(user_id, status="Unread", severity="Low", notification_type="System Notification"):
        with app.app_context():
            return NotificationRepository().insert({
                "user_id": user_id, "title": f"Note for user {user_id}", "message": "Scheduled maintenance",
                "notification_type": notification_type, "severity_level": severity, "status": status,
                "creation_date": utc_now(), "read_date": utc_now() if status == "Read" else None})

    return _make


@pytest.fixture
def audit_actions(app):
    """``audit_actions()`` -> list of the audit-log action names written so far."""

    def _actions():
        with app.app_context():
            return [row[0] for row in get_db().execute("SELECT action FROM logs ORDER BY log_id")]

    return _actions
