"""The error responses of the Users service: 404, 405, 500 and 503 (400/401/403/429 are in the other files)."""

import sqlite3

import pytest

from services.users.tests.conftest import build_app

NEW_EMPLOYEE = {"full_name": "Lock Test", "username": "locktest", "email": "locktest@example.com",
                "password": "Str0ng!Pass", "department": "Finance", "role": "employee"}


def test_unknown_route_gives_json_404(client):
    response = client.get("/users/1/avatar")
    assert response.status_code == 404 and response.get_json()["status"] == "error"


def test_other_services_are_not_served_here(client, headers_for):
    """The Users container only serves the Users API."""
    assert client.get("/assets", headers=headers_for("admin")).status_code == 404


def test_wrong_method_gives_405(client):
    response = client.patch("/users/login", json={})
    assert response.status_code == 405 and response.get_json()["status"] == "error"


def test_unexpected_error_gives_500_without_details(db_path):
    client = build_app(db_path, ENABLE_FAULT_DEMO=True).test_client()
    response = client.get("/debug/fault")
    body = response.get_json()
    assert response.status_code == 500
    assert set(body) == {"status", "message", "error_id"} and body["message"] == "Internal server error"
    assert str(db_path) not in response.get_data(as_text=True)


@pytest.fixture
def locked_database(db_path):
    """Another process holds the write lock on the database file."""
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN EXCLUSIVE")
    yield
    blocker.rollback()
    blocker.close()


@pytest.mark.parametrize("path, body", [
    ("/users/register", NEW_EMPLOYEE),
    ("/users/login", {"username": "admin", "password": "Passw0rd!"}),
])
def test_locked_database_gives_503(db_path, locked_database, path, body):
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    response = client.post(path, json=body)
    assert response.status_code == 503
    assert response.get_json()["message"] == "The database is temporarily unavailable. Please try again later"


def test_service_recovers_after_the_lock_is_released(db_path):
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN EXCLUSIVE")
    assert client.post("/users/register", json=NEW_EMPLOYEE).status_code == 503
    blocker.rollback()
    blocker.close()
    assert client.post("/users/register", json=NEW_EMPLOYEE).status_code == 201


def test_service_starts_even_if_its_indexes_cannot_be_created(db_path, monkeypatch, caplog):
    import database

    def read_only_database():
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(database, "get_db", read_only_database)
    monkeypatch.setattr(database, "init_db", lambda: None)
    client = build_app(db_path).test_client()          # the service still starts
    assert "Could not create the indexes" in caplog.text
    monkeypatch.undo()
    assert client.get("/").status_code == 200
