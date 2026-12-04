"""Fixtures for the Users service test suite.

Every test gets its own copy of a seeded temporary database (never
``security_system.db``) and an app that loads ONLY the Users service, exactly
as it runs in its own container.

Hashing a password (scrypt) is deliberately slow, so the 4 seeded accounts are
created once per test session in a template database that is copied for each
test, and tokens are created directly instead of logging in every time.
"""

import shutil

import pytest

from app import create_app
from common.auth import create_token, hash_password
from common.constants import AccountStatus, Role
from config import TestConfig
from database import get_db, utc_now
from seed import SEED_PASSWORD, seed_users
from services.users.models import UserRepository

#: Small, fixed rate-limit settings, so the tests do not depend on anyone's .env.
RATE_LIMIT_SETTINGS = {
    "LOGIN_RATE_LIMIT_ENABLED": 1,
    "LOGIN_MAX_FAILURES": 3,
    "LOGIN_FAILURE_WINDOW_SECONDS": 300,
    "LOGIN_MAX_ATTEMPTS_PER_IP": 10,
    "LOGIN_ATTEMPT_WINDOW_SECONDS": 60,
}

#: A valid password for accounts created by the tests.
TEST_PASSWORD = "Str0ng!Pass"


def build_app(database, **overrides):
    """An app serving only the Users service, on the given database file."""
    settings = {**RATE_LIMIT_SETTINGS, **overrides}
    return create_app(TestConfig, services=["users"], DATABASE=str(database), **settings)


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    """A database with the schema and the 4 seeded accounts, built once per session."""
    path = tmp_path_factory.mktemp("users-template") / "template.db"
    app = build_app(path)
    with app.app_context():
        seed_users()
        get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")   # everything into the main file
    return path


@pytest.fixture
def db_path(template_db, tmp_path):
    path = tmp_path / "users.db"
    shutil.copyfile(template_db, path)
    return path


@pytest.fixture
def app(db_path):
    return build_app(db_path)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture(scope="session")
def test_password_hash():
    """The hash of :data:`TEST_PASSWORD`, computed once."""
    return hash_password(TEST_PASSWORD)


@pytest.fixture
def seeded(app):
    """``seeded["admin"]`` -> the seeded admin account (any of admin, analyst, employee, auditor)."""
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
def make_user(app, test_password_hash):
    """``make_user("bob", role="analyst", account_status="Suspended")`` -> a new account (dict).

    Its password is :data:`TEST_PASSWORD`.
    """
    counter = {"n": 0}

    def _make(username=None, role=Role.EMPLOYEE, account_status=AccountStatus.ACTIVE, **fields):
        counter["n"] += 1
        username = username or f"user{counter['n']}"
        with app.app_context():
            return UserRepository().insert({
                "full_name": fields.get("full_name", f"Test User {counter['n']}"),
                "username": username,
                "email": fields.get("email", f"{username}@example.com"),
                "password_hash": test_password_hash,
                "department": fields.get("department", "Finance"),
                "role": role,
                "account_status": account_status,
                "created_date": utc_now(),
            })

    return _make


@pytest.fixture
def registration():
    """A valid registration body for a new Regular Employee (a fresh copy per test)."""
    return {"full_name": "New Person", "username": "nperson", "email": "nperson@example.com",
            "password": TEST_PASSWORD, "department": "Finance", "role": Role.EMPLOYEE}


@pytest.fixture
def audit_actions(app):
    """``audit_actions()`` -> the actions written to the audit log so far, oldest first."""

    def _actions():
        with app.app_context():
            return [row[0] for row in get_db().execute("SELECT action FROM logs ORDER BY log_id")]

    return _actions


@pytest.fixture
def login(client):
    """``login("admin")`` -> the response of POST /users/login with that account's seed password."""

    def _login(username, password=SEED_PASSWORD, ip="127.0.0.1"):
        return client.post("/users/login", json={"username": username, "password": password},
                           environ_base={"REMOTE_ADDR": ip})

    return _login


class FakeClock:
    """A clock the tests move forward by hand (for the rate limiter)."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()
