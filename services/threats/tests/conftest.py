"""Fixtures for the Threat Intelligence service test suite (Karim Zarzour).

Every test gets its own copy of a seeded temporary database (never
``security_system.db``) and an app that loads ONLY the Threats service, exactly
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
from services.threats.models import ThreatRepository
from services.users.models import UserRepository


def build_app(database, **overrides):
    """An app serving only the Threats service, on the given database file."""
    return create_app(TestConfig, services=["threats"], DATABASE=str(database), **overrides)


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    """A database with the schema and the 4 seeded accounts, built once per session."""
    path = tmp_path_factory.mktemp("threats-template") / "template.db"
    app = build_app(path)
    with app.app_context():
        seed_users()
        get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")   # everything into the main file
    return path


@pytest.fixture
def db_path(template_db, tmp_path):
    path = tmp_path / "threats.db"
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
def threat_body():
    """A valid Add Threat Indicator body (a fresh copy per test)."""
    return {"threat_type": "IP Address", "threat_value": "185.220.101.45",
            "description": "Tor exit node used in brute-force attempts", "severity_level": "High",
            "source": "AbuseIPDB"}


@pytest.fixture
def make_threat(app):
    """``make_threat(threat_type="Domain", threat_value="evil.com")`` -> a stored threat (dict)."""
    counter = {"n": 0}

    def _make(threat_type="IP Address", threat_value=None, severity_level="Medium",
              source="Internal SOC", description="Sample indicator"):
        counter["n"] += 1
        value = threat_value or f"10.0.{counter['n'] // 256}.{counter['n'] % 256}"
        with app.app_context():
            return ThreatRepository().insert({
                "threat_type": threat_type, "threat_value": value, "description": description,
                "severity_level": severity_level, "source": source, "date_added": utc_now(),
            })

    return _make


@pytest.fixture
def sample_threats(make_threat):
    """Five threats of different types, severities and sources."""
    return [
        make_threat("IP Address", "185.220.101.45", "High", "AbuseIPDB"),
        make_threat("Domain", "malicious-login-portal.com", "Critical", "PhishTank"),
        make_threat("Domain", "evil-updates.net", "Critical", "Internal SOC"),
        make_threat("File Hash", "44d88612fea8a8f36de82e1278abb02f", "Medium", "VirusTotal"),
        make_threat("Malware Signature", "Trojan.Emotet.Gen", "Low", "VirusTotal"),
    ]


@pytest.fixture
def audit_actions(app):
    """``audit_actions()`` -> the actions written to the audit log so far, oldest first."""

    def _actions():
        with app.app_context():
            return [row[0] for row in get_db().execute("SELECT action FROM logs ORDER BY log_id")]

    return _actions
