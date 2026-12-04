"""Tests for the Sprint II shared groundwork: running one service alone, routing
service-to-service calls, 503/500 error handling and configuration from .env."""

import os
import sqlite3

import pytest

from app import create_app
from common.errors import is_database_unavailable
from common.service_client import ServiceClient, service_for_path
from config import TestConfig, load_env_file
from services import SERVICE_NAMES, load_blueprint
from seed import SEED_PASSWORD, seed_users

NEW_EMPLOYEE = {"full_name": "Lock Test", "username": "locktest", "email": "locktest@example.com",
                "password": "Str0ng!Pass", "department": "Finance", "role": "employee"}


@pytest.fixture
def make_app(tmp_path):
    """``make_app(services=[...], **config)`` -> an app on a fresh test database."""

    def _make(**kwargs):
        kwargs.setdefault("DATABASE", str(tmp_path / "test.db"))
        return create_app(TestConfig, **kwargs)

    return _make


# --- One service per app ------------------------------------------------------

def test_single_service_app_serves_only_that_service(make_app):
    client = make_app(services=["assets"]).test_client()
    assert client.get("/").get_json()["data"]["services"] == ["assets"]
    assert client.get("/assets").status_code == 401        # route exists, needs a token
    assert client.get("/users").status_code == 404         # Users service is not loaded here


def test_all_services_load_by_default(make_app):
    assert make_app().test_client().get("/").get_json()["data"]["services"] == list(SERVICE_NAMES)


def test_services_setting_picks_the_services_when_none_are_given(make_app):
    """Inside a container SERVICE_NAME sets SERVICES, so `flask --app app seed-db` loads only that service."""
    client = make_app(SERVICES=["users"]).test_client()
    assert client.get("/").get_json()["data"]["services"] == ["users"]


def test_unknown_service_is_rejected():
    with pytest.raises(ValueError, match="Unknown service 'payments'"):
        load_blueprint("payments")


def test_token_from_users_service_is_accepted_by_assets_service(make_app):
    """Two separate apps (like two containers) share the database and the signing key."""
    users_app = make_app(services=["users"])
    with users_app.app_context():
        seed_users()
    token = users_app.test_client().post(
        "/users/login", json={"username": "admin", "password": SEED_PASSWORD}).get_json()["data"]["token"]

    assets_client = make_app(services=["assets"]).test_client()
    response = assets_client.get("/assets", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200


# --- Routing service-to-service calls ------------------------------------------

@pytest.mark.parametrize("path, service", [
    ("/notifications", "notifications"),
    ("/logs/search?severity_level=Warning", "audit_logs"),
    ("/actions/3/status", "playbooks"),
    ("/users/7", "users"),
    ("/unknown", None),
])
def test_service_for_path(path, service):
    assert service_for_path(path) == service


def test_calls_go_to_the_service_url_when_it_runs_alone(make_app):
    app = make_app(SERVICE_URLS={"notifications": "http://notifications:5008"},
                   SERVICE_BASE_URL="http://127.0.0.1:5000")
    with app.test_request_context():
        client = ServiceClient()
        assert client.url_for("/notifications") == "http://notifications:5008/notifications"
        assert client.url_for("/assets/1") == "http://127.0.0.1:5000/assets/1"   # no URL -> one app
        assert ServiceClient(base_url="http://x:1/").url_for("/users") == "http://x:1/users"


# --- 503 and 500 ---------------------------------------------------------------

def test_locked_database_returns_503(make_app, tmp_path):
    app = make_app(services=["users"], DATABASE_TIMEOUT=0.2)
    blocker = sqlite3.connect(str(tmp_path / "test.db"))
    blocker.execute("BEGIN EXCLUSIVE")          # another process is holding the write lock
    try:
        response = app.test_client().post("/users/register", json=NEW_EMPLOYEE)
    finally:
        blocker.rollback()
        blocker.close()
    assert response.status_code == 503
    assert response.get_json() == {"status": "error",
                                   "message": "The database is temporarily unavailable. Please try again later"}


@pytest.mark.parametrize("message, unavailable", [
    ("database is locked", True),
    ("attempt to write a readonly database", True),
    ("unable to open database file", True),
    ("disk I/O error", True),
    ("no such column: nme", False),            # a bug in a query is a 500, not a 503
    ('near "SELEC": syntax error', False),
])
def test_is_database_unavailable(message, unavailable):
    assert is_database_unavailable(sqlite3.OperationalError(message)) is unavailable


def test_query_bug_returns_500_not_503(make_app):
    app = make_app(services=["users"])

    @app.route("/raise-query-bug")
    def raise_query_bug():
        raise sqlite3.OperationalError("no such column: nme")

    response = app.test_client().get("/raise-query-bug")
    assert response.status_code == 500


def test_fault_demo_is_off_by_default(make_app):
    assert make_app(services=["users"]).test_client().get("/debug/fault").status_code == 404


def test_fault_demo_returns_500_without_internal_details(make_app):
    response = make_app(services=["users"], ENABLE_FAULT_DEMO=True).test_client().get("/debug/fault")
    body = response.get_json()
    assert response.status_code == 500
    assert body["status"] == "error" and body["message"] == "Internal server error"
    assert len(body["error_id"]) == 12
    text = response.get_data(as_text=True)
    assert "Simulated" not in text and "test.db" not in text and "Traceback" not in text


# --- Configuration from .env ---------------------------------------------------

def test_env_file_sets_missing_variables_only(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\n\nSPRINT2_A=from-file\nSPRINT2_B = 'quoted'\nnot a setting\n",
                        encoding="utf-8")
    monkeypatch.delenv("SPRINT2_A", raising=False)
    monkeypatch.setenv("SPRINT2_B", "already-set")

    loaded = load_env_file(str(env_file))
    assert loaded == ["SPRINT2_A"]
    assert os.environ["SPRINT2_A"] == "from-file"
    assert os.environ["SPRINT2_B"] == "already-set"
    monkeypatch.delenv("SPRINT2_A")


def test_missing_env_file_is_ignored(tmp_path):
    assert load_env_file(str(tmp_path / "missing.env")) == []
