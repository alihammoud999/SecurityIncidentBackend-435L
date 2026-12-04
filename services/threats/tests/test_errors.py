"""Error responses of the Threats service: 404, 405, 500 and 503 (400/401/403/409 are in the other files)."""

import sqlite3

import pytest

from services.threats.tests.conftest import build_app

BODY = {"threat_type": "Domain", "threat_value": "lock-test.com", "description": "d",
        "severity_level": "Low", "source": "s"}


def test_unknown_route_gives_json_404(client, admin):
    response = client.get("/threats/1/history", headers=admin)
    assert response.status_code == 404 and response.get_json()["status"] == "error"


def test_other_services_are_not_served_here(client, admin):
    """The Threats container only serves the Threats API."""
    assert client.get("/logs", headers=admin).status_code == 404
    assert client.get("/reports/summary", headers=admin).status_code == 404


def test_wrong_method_gives_405(client, admin):
    assert client.patch("/threats", json={}, headers=admin).status_code == 405


def test_unexpected_error_gives_500_without_details(db_path):
    client = build_app(db_path, ENABLE_FAULT_DEMO=True).test_client()
    response = client.get("/debug/fault")
    body = response.get_json()
    assert response.status_code == 500
    assert set(body) == {"status", "message", "error_id"} and body["message"] == "Internal server error"
    assert str(db_path) not in response.get_data(as_text=True)
    assert "Traceback" not in response.get_data(as_text=True)


def test_fault_demo_route_is_off_by_default(client):
    assert client.get("/debug/fault").status_code == 404


def test_bug_in_a_route_gives_500_and_hides_the_message(client, admin, monkeypatch):
    from services.threats import routes

    def broken():
        raise KeyError("internal column name")

    monkeypatch.setattr(routes.threats, "find_all", broken)
    response = client.get("/threats", headers=admin)
    assert response.status_code == 500 and "column" not in response.get_data(as_text=True)


@pytest.fixture
def locked_database(db_path):
    """Another process holds the write lock on the database file."""
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN EXCLUSIVE")
    yield
    blocker.rollback()
    blocker.close()


def test_locked_database_gives_503(db_path, locked_database, headers_for):
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    response = client.post("/threats", json=BODY, headers=headers_for("admin"))
    assert response.status_code == 503
    assert response.get_json()["message"] == "The database is temporarily unavailable. Please try again later"


def test_read_only_database_gives_503(db_path, headers_for, monkeypatch):
    client = build_app(db_path).test_client()
    headers = headers_for("admin")
    import database
    real_connect = sqlite3.connect
    monkeypatch.setattr(database.sqlite3, "connect",
                        lambda path, **kw: real_connect(f"file:{path}?mode=ro", uri=True, **kw))
    response = client.post("/threats", json=BODY, headers=headers)
    assert response.status_code == 503


def test_service_recovers_after_the_lock_is_released(db_path, headers_for):
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    headers = headers_for("admin")
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN EXCLUSIVE")
    assert client.post("/threats", json=BODY, headers=headers).status_code == 503
    blocker.rollback()
    blocker.close()
    assert client.post("/threats", json=BODY, headers=headers).status_code == 201
