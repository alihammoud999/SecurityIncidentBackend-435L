"""Fixtures for the Asset Management service test suite.

Every test gets its own copy of a seeded temporary database (never
``security_system.db``) and an app that loads ONLY the Assets service, exactly
as it runs in its own container. The 4 seeded accounts are created once per
session (password hashing is slow) and tokens are created directly.
"""

import shutil

import pytest

from app import create_app
from common.auth import create_token
from config import TestConfig
from database import get_db, utc_now
from seed import seed_users
from services.assets.models import AssetRepository
from services.users.models import UserRepository


def build_app(database, **overrides):
    """An app serving only the Assets service, on the given database file."""
    return create_app(TestConfig, services=["assets"], DATABASE=str(database), **overrides)


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    """A database with the schema, the indexes and the 4 seeded accounts, built once per session."""
    path = tmp_path_factory.mktemp("assets-template") / "template.db"
    app = build_app(path)
    with app.app_context():
        seed_users()
        get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return path


@pytest.fixture
def db_path(template_db, tmp_path):
    path = tmp_path / "assets.db"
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
def asset_body(seeded):
    """A valid POST /assets body (a fresh copy per test)."""
    return {"asset_name": "Web Server 01", "asset_type": "Server", "ip_address": "10.0.0.15",
            "department": "IT", "owner_id": seeded["admin"]["user_id"], "criticality_level": "Critical",
            "operating_system": "Ubuntu 24.04", "location": "Data Center A"}


@pytest.fixture
def make_asset(app, seeded):
    """``make_asset(asset_type="Database", ...)`` -> a new asset inserted directly (dict)."""
    counter = {"n": 0}

    def _make(**fields):
        counter["n"] += 1
        values = {"asset_name": f"Asset {counter['n']}", "asset_type": "Server",
                  "ip_address": f"10.0.0.{counter['n']}", "operating_system": None,
                  "owner_id": seeded["admin"]["user_id"], "department": "IT", "location": None,
                  "criticality_level": "Medium", "status": "Active", "created_date": utc_now(), **fields}
        with app.app_context():
            return AssetRepository().insert(values)

    return _make


@pytest.fixture
def make_incident(app, seeded):
    """``make_incident(asset_id)`` -> the id of a new incident on that asset."""

    def _make(asset_id, title="Suspicious login", severity="High", status="Open"):
        with app.app_context():
            cursor = get_db().execute(
                "INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, status,"
                " creation_date) VALUES (?, 'Test incident', 'Unauthorized Access', ?, ?, ?, ?, ?)",
                (title, severity, seeded["employee"]["user_id"], asset_id, status, utc_now()))
            get_db().commit()
            return cursor.lastrowid

    return _make


@pytest.fixture
def make_vulnerability(app):
    """``make_vulnerability(asset_id)`` -> the id of a new vulnerability on that asset."""

    def _make(asset_id, title="Outdated OpenSSL", severity="Critical"):
        with app.app_context():
            cursor = get_db().execute(
                "INSERT INTO vulnerabilities (title, description, cve_identifier, cvss_score, severity_level,"
                " affected_asset_id, discovery_source, creation_date)"
                " VALUES (?, 'Test vulnerability', 'CVE-2024-12345', 9.8, ?, ?, 'Scanner', ?)",
                (title, severity, asset_id, utc_now()))
            get_db().commit()
            return cursor.lastrowid

    return _make


@pytest.fixture
def query(app):
    """``query("SELECT ...")`` -> rows as tuples, read with a fresh connection."""

    def _query(sql, params=()):
        with app.app_context():
            return [tuple(row) for row in get_db().execute(sql, params)]

    return _query


@pytest.fixture
def audit_actions(query):
    """``audit_actions()`` -> the actions written to the audit log so far, oldest first."""
    return lambda: [row[0] for row in query("SELECT action FROM logs ORDER BY log_id")]
