"""Fixtures for the Incident Management service test suite.

Every test gets its own copy of a seeded temporary database (never
``security_system.db``) and an app that loads ONLY the Incidents service, exactly
as it runs in its own container. The 4 seeded accounts are created once per
session (password hashing is slow) and tokens are created directly.

The Notification service is replaced by ``notifications`` (automatic, no network).
Tests that need real HTTP calls use ``http_notifications`` with ``notification_stub``.
"""

import shutil

import pytest

from app import create_app
from common.auth import create_token
from common.service_client import ServiceClient
from config import TestConfig
from database import get_db, utc_now
from seed import seed_users
from services.assets.models import AssetRepository
from services.incidents import routes
from services.incidents.circuit_breaker import breaker_for
from services.incidents.models import IncidentRepository, InvestigationNoteRepository
from services.users.models import UserRepository

#: The circuit breaker settings of the tests (the defaults), whatever the local .env says.
BREAKER_SETTINGS = {"CIRCUIT_FAILURE_THRESHOLD": 3, "CIRCUIT_RESET_SECONDS": 30, "NOTIFICATION_TIMEOUT_SECONDS": 3}
REAL_POST = ServiceClient.post


def build_app(database, **overrides):
    """An app serving only the Incidents service, on the given database file."""
    return create_app(TestConfig, services=["incidents"], DATABASE=str(database),
                      **{**BREAKER_SETTINGS, **overrides})


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    """A database with the schema, the indexes and the 4 seeded accounts, built once per session."""
    path = tmp_path_factory.mktemp("incidents-template") / "template.db"
    app = build_app(path)
    with app.app_context():
        seed_users()
        get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return path


@pytest.fixture
def db_path(template_db, tmp_path):
    path = tmp_path / "incidents.db"
    shutil.copyfile(template_db, path)
    return path


@pytest.fixture
def app(db_path):
    return build_app(db_path)


@pytest.fixture
def client(app):
    return app.test_client()


class FakeNotifications:
    """Stands in for the Notification service: records the calls, or fails with ``error``."""

    def __init__(self):
        self.sent = []
        self.timeouts = []
        #: Raised by every call while set, e.g. ``ServiceUnavailable("down")``.
        self.error = None

    @property
    def calls(self):
        """Number of calls that reached the "service" (sent or failed)."""
        return len(self.timeouts)


@pytest.fixture(autouse=True)
def notifications(monkeypatch):
    """No test reaches the network unless it asks for ``http_notifications``."""
    fake = FakeNotifications()

    def post(client, path, json=None):
        fake.timeouts.append(client.timeout)
        if fake.error is not None:
            raise fake.error
        fake.sent.append((path, json))
        return {"notification_id": len(fake.sent)}

    monkeypatch.setattr(ServiceClient, "post", post)
    return fake


@pytest.fixture
def http_notifications(app, monkeypatch):
    """``http_notifications(stub)``: send the notifications over real HTTP to that stub."""

    def _use(stub):
        monkeypatch.setattr(ServiceClient, "post", REAL_POST)
        app.config["SERVICE_URLS"] = {"notifications": stub.url}

    return _use


class FakeClock:
    """A clock the tests move forward by hand (``clock.now += 30``)."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def breaker(app, clock):
    """The app's Notification circuit breaker, on the fake clock."""
    instance = breaker_for(app, "Notification", on_change=routes._record_circuit_change)
    instance.clock = clock
    return instance


@pytest.fixture
def seeded(app):
    """``seeded["admin"]`` -> the seeded account (admin, analyst, employee or auditor)."""
    with app.app_context():
        return {user["username"]: user for user in UserRepository().find_all()}


@pytest.fixture
def headers_for(app, seeded):
    """``headers_for("admin")`` -> ``{"Authorization": "Bearer <token>"}`` for that account."""

    def _headers(user):
        user = seeded[user] if isinstance(user, str) else user
        with app.app_context():
            return {"Authorization": f"Bearer {create_token(user)}"}

    return _headers


@pytest.fixture
def admin(headers_for):
    return headers_for("admin")


@pytest.fixture
def make_user(app):
    """``make_user("analyst2", role="analyst", account_status="Suspended")`` -> a new user (dict)."""

    def _make(username, role="analyst", account_status="Active"):
        with app.app_context():
            return UserRepository().insert({
                "full_name": username.title(), "username": username, "email": f"{username}@example.com",
                "password_hash": "not-a-real-hash", "department": "IT", "role": role,
                "account_status": account_status, "created_date": utc_now()})

    return _make


@pytest.fixture
def make_asset(app, seeded):
    """``make_asset()`` -> a new asset inserted directly (dict)."""
    counter = {"n": 0}

    def _make(**fields):
        counter["n"] += 1
        values = {"asset_name": f"Server {counter['n']}", "asset_type": "Server",
                  "ip_address": f"10.0.0.{counter['n']}", "owner_id": seeded["admin"]["user_id"],
                  "department": "IT", "criticality_level": "High", "status": "Active", "created_date": utc_now(),
                  **fields}
        with app.app_context():
            return AssetRepository().insert(values)

    return _make


@pytest.fixture
def asset(make_asset):
    return make_asset(asset_name="Mail Server")


@pytest.fixture
def incident_body(asset):
    """A valid POST /incidents body (a fresh copy per test)."""
    return {"title": "Suspicious login from unknown IP",
            "description": "Multiple failed logins followed by a success from 203.0.113.7",
            "category": "Unauthorized Access", "severity": "High", "asset_id": asset["asset_id"]}


@pytest.fixture
def make_incident(app, seeded, asset):
    """``make_incident(status="Mitigated", assigned_analyst_id=2)`` -> a new incident inserted directly (dict).

    By default it was reported by the seeded employee, on the ``asset`` fixture, unassigned and Open.
    """
    counter = {"n": 0}

    def _make(**fields):
        counter["n"] += 1
        values = {"title": f"Incident {counter['n']}", "description": "Created by a test",
                  "category": "Malware Infection", "severity": "Medium",
                  "reporter_id": seeded["employee"]["user_id"], "asset_id": asset["asset_id"],
                  "assigned_analyst_id": None, "status": "Open", "creation_date": utc_now(), **fields}
        with app.app_context():
            return IncidentRepository().insert(values)

    return _make


@pytest.fixture
def make_note(app, seeded):
    """``make_note(incident_id, "text")`` -> a new investigation note inserted directly (dict)."""

    def _make(incident_id, content="Checked the logs", analyst_id=None):
        with app.app_context():
            return InvestigationNoteRepository().insert({
                "incident_id": incident_id, "analyst_id": analyst_id or seeded["analyst"]["user_id"],
                "note_content": content, "creation_timestamp": utc_now()})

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
