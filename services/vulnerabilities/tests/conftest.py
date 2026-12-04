"""Fixtures for the Vulnerability Management test suite (Taha Ramadan, Sprint 2).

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
from common.constants import AccountStatus, AssetStatus, AssetType, Severity
from config import TestConfig
from database import get_db, utc_now
from seed import SEED_PASSWORD, SEED_USERS
from services.assets.models import AssetRepository
from services.users.models import UserRepository
from services.vulnerabilities.models import VulnerabilityRepository
from services.vulnerabilities.run import create_service_app

#: Seeded user ids, in the order of seed.SEED_USERS.
ADMIN_ID, ANALYST_ID, EMPLOYEE_ID, AUDITOR_ID = 1, 2, 3, 4


@pytest.fixture(scope="session")
def password_hash():
    """Hash the seed password once per run (scrypt is slow on purpose)."""
    return generate_password_hash(SEED_PASSWORD)


@pytest.fixture
def db_path():
    """Path of a throwaway database, deleted after the test."""
    folder = tempfile.mkdtemp(prefix="vuln-test-")
    yield os.path.join(folder, "test.db")
    shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def app(db_path, password_hash):
    """The Vulnerability service alone, on the temporary database, with one user per role."""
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


@pytest.fixture
def asset(app):
    """An asset owned by the regular employee (id 1)."""
    with app.app_context():
        return AssetRepository().insert({
            "asset_name": "web-server-01", "asset_type": AssetType.SERVER, "ip_address": "10.0.0.15",
            "operating_system": "Ubuntu 24.04", "location": "Beirut DC", "department": "IT",
            "owner_id": EMPLOYEE_ID, "criticality_level": Severity.HIGH, "status": AssetStatus.ACTIVE,
            "created_date": utc_now(),
        })


@pytest.fixture
def payload(asset):
    """A valid body for ``POST /vulnerabilities`` (Medium, so no alert is sent)."""
    return {
        "title": "Outdated OpenSSL",
        "description": "OpenSSL 1.1.1 is end of life on the web server",
        "cve_identifier": "CVE-2023-0286",
        "cvss_score": 5.9,
        "severity_level": "Medium",
        "affected_asset_id": asset["asset_id"],
        "discovery_source": "Nessus scan",
    }


@pytest.fixture
def vulnerability(app, asset):
    """A stored Open vulnerability (inserted directly, no API call)."""
    with app.app_context():
        return VulnerabilityRepository().insert({
            "title": "SQL injection in login form", "description": "Unsanitised username parameter",
            "cve_identifier": "CVE-2024-11111", "cvss_score": 8.1, "severity_level": "High",
            "affected_asset_id": asset["asset_id"], "discovery_source": "Pentest", "status": "Open",
            "creation_date": utc_now(),
        })


@pytest.fixture
def sent_alerts(monkeypatch):
    """Replace the Notification service with a fake that records every alert it receives."""
    calls = []

    class FakeNotifications:
        def post(self, path, json=None):
            calls.append((path, json))
            return {"notification_id": len(calls), "user_id": json["user_id"]}

    monkeypatch.setattr("services.vulnerabilities.routes.notifications_client", lambda: FakeNotifications())
    return calls


@pytest.fixture
def audit_actions(app):
    """``audit_actions()`` -> list of the audit-log action names written so far."""

    def _actions():
        with app.app_context():
            return [row[0] for row in get_db().execute("SELECT action FROM logs ORDER BY log_id")]

    return _actions
