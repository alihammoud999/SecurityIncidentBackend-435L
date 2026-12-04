"""Fixtures for the Security Audit Logging service test suite (Karim Zarzour).

Every test gets its own copy of a seeded temporary database (never
``security_system.db``) and an app that loads ONLY the Audit Logs service, exactly
as it runs in its own container.

Hashing a password is deliberately slow, so the 4 seeded accounts are created
once per test session in a template database that is copied for each test, and
tokens are created directly instead of logging in every time.
"""

import shutil
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app import create_app
from common.auth import TOKEN_ALGORITHM, create_token
from config import TestConfig
from database import get_db, utc_now
from seed import seed_users
from services.audit_logs.models import LogRepository
from services.users.models import UserRepository


def build_app(database, **overrides):
    """An app serving only the Audit Logs service, on the given database file."""
    return create_app(TestConfig, services=["audit_logs"], DATABASE=str(database), **overrides)


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    """A database with the schema and the 4 seeded accounts, built once per session."""
    path = tmp_path_factory.mktemp("audit-logs-template") / "template.db"
    app = build_app(path)
    with app.app_context():
        seed_users()
        get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")   # everything into the main file
    return path


@pytest.fixture
def db_path(template_db, tmp_path):
    path = tmp_path / "audit_logs.db"
    shutil.copyfile(template_db, path)
    return path


@pytest.fixture
def app(db_path):
    return build_app(db_path)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def seeded(app):
    """``seeded["admin"]`` -> the seeded account (admin, analyst, employee or auditor)."""
    with app.app_context():
        return {user["username"]: user for user in UserRepository().find_all()}


@pytest.fixture
def headers_for(app, seeded):
    """``headers_for("admin")`` -> ``{"Authorization": "Bearer <token>"}`` for that account."""

    def _headers(username):
        with app.app_context():
            return {"Authorization": f"Bearer {create_token(seeded[username])}"}

    return _headers


@pytest.fixture
def admin(headers_for):
    return headers_for("admin")


@pytest.fixture
def expired_headers(app, seeded):
    """A correctly signed token that expired an hour ago."""
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    payload = {"sub": str(seeded["admin"]["user_id"]), "username": "admin", "role": "admin",
               "iat": past, "exp": past + timedelta(hours=1)}
    token = jwt.encode(payload, app.config["SECRET_KEY"], algorithm=TOKEN_ALGORITHM)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def log_body(seeded):
    """A valid Create Log Record body (a fresh copy per test)."""
    return {"user_id": seeded["analyst"]["user_id"], "action": "MANUAL_REVIEW",
            "description": "Quarterly access review completed", "severity_level": "Information",
            "related_service": "users"}


@pytest.fixture
def make_log(app, seeded):
    """``make_log("LOGIN_FAILED", "analyst", timestamp)`` -> a stored log (dict)."""

    def _make(action="TEST_EVENT", username="admin", timestamp="2026-12-01T10:00:00Z",
              severity_level="Information", related_service="users", description="Test event"):
        user = seeded.get(username)
        with app.app_context():
            return LogRepository().insert({
                "user_id": user["user_id"] if user else None, "username": username, "action": action,
                "description": description, "timestamp": timestamp, "severity_level": severity_level,
                "related_service": related_service,
            })

    return _make


@pytest.fixture
def sample_logs(make_log):
    """Six logs on three days, from three users and four services."""
    return [
        make_log("LOGIN_SUCCESS", "admin", "2026-12-01T08:00:00Z"),
        make_log("LOGIN_FAILED", "analyst", "2026-12-01T09:30:00Z", "Warning"),
        make_log("THREAT_ADDED", "admin", "2026-12-02T11:00:00Z", related_service="threats"),
        make_log("LOGIN_FAILED", "analyst", "2026-12-02T23:59:59Z", "Warning"),
        make_log("PERMISSION_DENIED", "employee", "2026-12-03T00:00:00Z", "Warning", "assets"),
        make_log("LOG_DELETED", "admin", "2026-12-03T15:45:00Z", "Critical", "audit_logs"),
    ]


@pytest.fixture
def audit_actions(app):
    """``audit_actions()`` -> the actions written to the audit log so far, oldest first."""

    def _actions():
        with app.app_context():
            return [row[0] for row in get_db().execute("SELECT action FROM logs ORDER BY log_id")]

    return _actions


@pytest.fixture
def log_count(app):
    """``log_count()`` -> how many audit logs are stored."""

    def _count():
        with app.app_context():
            return get_db().execute("SELECT COUNT(*) FROM logs").fetchone()[0]

    return _count
