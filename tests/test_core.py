"""Tests for the shared foundation: registration, login, RBAC, errors and audit logging."""

import sqlite3

import pytest

from common.constants import IncidentStatus
from common.errors import ValidationError
from common.validators import validate_threat_value, validate_transition
from database import get_db

NEW_USER = {
    "full_name": "Test Person",
    "username": "tperson",
    "email": "tperson@example.com",
    "password": "Str0ng!Pass",
    "department": "Finance",
    "role": "employee",
}


def test_health_check(client):
    response = client.get("/")
    assert response.status_code == 200
    assert len(response.get_json()["data"]["services"]) == 9


def test_register_employee_without_token(client):
    response = client.post("/users/register", json=NEW_USER)
    body = response.get_json()
    assert response.status_code == 201
    assert body["data"]["username"] == "tperson"
    assert "password_hash" not in body["data"]
    assert response.headers["X-Developed-By"] == "Ali Hammoud"


def test_password_is_hashed(client, app):
    client.post("/users/register", json=NEW_USER)
    with app.app_context():
        stored = get_db().execute("SELECT password_hash FROM users WHERE username = 'tperson'").fetchone()[0]
    assert stored != NEW_USER["password"]


def test_register_duplicate_username(client):
    client.post("/users/register", json=NEW_USER)
    response = client.post("/users/register", json={**NEW_USER, "email": "other@example.com"})
    assert response.status_code == 409
    assert response.get_json() == {"status": "error", "message": "Username 'tperson' is already taken"}


@pytest.mark.parametrize("changes, message_part", [
    ({"email": "not-an-email"}, "email"),
    ({"password": "weak"}, "Password"),
    ({"role": "superuser"}, "role"),
    ({"username": "1abc"}, "Username"),
    ({"extra": "field"}, "Unexpected"),
])
def test_register_validation(client, changes, message_part):
    response = client.post("/users/register", json={**NEW_USER, **changes})
    assert response.status_code == 400
    assert message_part in response.get_json()["message"]


def test_register_missing_fields_and_empty_body(client):
    assert "Missing required field" in client.post("/users/register", json={"username": "x"}).get_json()["message"]
    assert client.post("/users/register", data="not json").status_code == 400


def test_only_admin_can_create_privileged_roles(client, login):
    analyst = {**NEW_USER, "role": "analyst"}
    assert client.post("/users/register", json=analyst).status_code == 403
    assert client.post("/users/register", json=analyst, headers=login("employee")).status_code == 403
    assert client.post("/users/register", json=analyst, headers=login("admin")).status_code == 201


def test_login_success_and_failure(client):
    ok = client.post("/users/login", json={"username": "admin", "password": "Passw0rd!"})
    assert ok.status_code == 200 and ok.get_json()["data"]["token"]
    by_email = client.post("/users/login", json={"username": "admin@example.com", "password": "Passw0rd!"})
    assert by_email.status_code == 200
    bad = client.post("/users/login", json={"username": "admin", "password": "wrong"})
    assert bad.status_code == 401
    assert bad.get_json()["message"] == "Invalid username or password"


def test_suspended_user_cannot_log_in_or_use_token(client, app, login):
    headers = login("analyst")
    with app.app_context():
        get_db().execute("UPDATE users SET account_status = 'Suspended' WHERE username = 'analyst'")
        get_db().commit()
    assert client.post("/users/login", json={"username": "analyst", "password": "Passw0rd!"}).status_code == 401
    assert client.get("/assets/1", headers=headers).status_code == 401


def test_rbac(client, login):
    assert client.get("/users").status_code == 401                                  # no token
    assert client.get("/users", headers={"Authorization": "Bearer junk"}).status_code == 401
    assert client.delete("/assets/999", headers=login("analyst")).status_code == 403  # wrong role
    assert client.delete("/assets/999", headers=login("admin")).status_code == 404    # allowed, no such asset


def test_auditor_is_read_only(client, login):
    headers = login("auditor")
    for method, path in [("post", "/assets"), ("put", "/threats/1"), ("delete", "/logs/1"), ("post", "/playbooks")]:
        assert getattr(client, method)(path, headers=headers, json={"a": 1}).status_code == 403


def test_unknown_route_uses_error_format(client):
    response = client.get("/does-not-exist")
    assert response.status_code == 404
    assert response.get_json()["status"] == "error"


def test_security_events_are_logged(client, app, login):
    client.post("/users/login", json={"username": "admin", "password": "wrong"})
    client.delete("/assets/1", headers=login("employee"))
    client.post("/users/register", json=NEW_USER)
    with app.app_context():
        actions = [row[0] for row in get_db().execute("SELECT action FROM logs")]
    assert {"LOGIN_FAILED", "LOGIN_SUCCESS", "PERMISSION_DENIED", "USER_CREATED"} <= set(actions)


def test_audit_logs_are_immutable_but_survive_user_deletion(client, app, login):
    login("employee")
    with app.app_context():
        db = get_db()
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE logs SET action = 'TAMPERED'")
        db.rollback()
        db.execute("DELETE FROM users WHERE username = 'employee'")
        db.commit()
        row = db.execute("SELECT user_id, username FROM logs WHERE action = 'LOGIN_SUCCESS'").fetchone()
    assert row["user_id"] is None and row["username"] == "employee"


def test_validators():
    assert validate_threat_value("IP Address", " 10.0.0.1 ") == "10.0.0.1"
    with pytest.raises(ValidationError):
        validate_threat_value("Domain", "not a domain")
    with pytest.raises(ValidationError):
        validate_threat_value("File Hash", "xyz")
    lifecycle = IncidentStatus.LIFECYCLE
    assert validate_transition("Open", "Under Investigation", lifecycle) == "Under Investigation"
    with pytest.raises(ValidationError):
        validate_transition("Open", "Closed", lifecycle)
