"""POST /users/register."""

import pytest

from common.auth import verify_password
from database import get_db
from services.users.models import UserRepository

FIELDS = ("full_name", "username", "email", "password", "department", "role")


def test_self_registration_creates_an_employee(client, app, registration, audit_actions):
    response = client.post("/users/register", json=registration)
    body = response.get_json()

    assert response.status_code == 201
    assert body["status"] == "success"
    assert body["data"]["username"] == "nperson"
    assert body["data"]["role"] == "employee" and body["data"]["account_status"] == "Active"
    assert "password_hash" not in body["data"] and "password" not in body["data"]
    assert response.headers["X-Developed-By"] == "Ali Hammoud"
    assert "USER_CREATED" in audit_actions()


def test_password_is_stored_hashed(client, app, registration):
    client.post("/users/register", json=registration)
    with app.app_context():
        stored = UserRepository().find_by_username("nperson")["password_hash"]
    assert stored != registration["password"]
    assert verify_password(stored, registration["password"])


@pytest.mark.parametrize("field", FIELDS)
def test_every_field_is_required(client, registration, field):
    del registration[field]
    response = client.post("/users/register", json=registration)
    assert response.status_code == 400
    assert field in response.get_json()["message"]


@pytest.mark.parametrize("field", ["full_name", "username", "department"])
def test_blank_fields_are_rejected(client, registration, field):
    registration[field] = "   "
    assert client.post("/users/register", json=registration).status_code == 400


def test_unknown_fields_are_rejected(client, registration):
    response = client.post("/users/register", json={**registration, "account_status": "Active"})
    assert response.status_code == 400
    assert "account_status" in response.get_json()["message"]


@pytest.mark.parametrize("body, content_type", [
    ("not json", "application/json"),
    ("[1, 2]", "application/json"),
    ("{}", "application/json"),
    ("username=nperson", "application/x-www-form-urlencoded"),
])
def test_body_must_be_a_json_object(client, body, content_type):
    response = client.post("/users/register", data=body, content_type=content_type)
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


@pytest.mark.parametrize("length, status", [(100, 201), (101, 400)])
def test_full_name_length_boundary(client, registration, length, status):
    registration["full_name"] = "x" * length
    assert client.post("/users/register", json=registration).status_code == status


@pytest.mark.parametrize("changes, message", [
    ({"username": "ADMIN"}, "Username 'ADMIN' is already taken"),
    ({"email": "Admin@Example.com"}, "Email 'admin@example.com' is already registered"),
])
def test_duplicates_are_rejected_ignoring_case(client, registration, changes, message):
    response = client.post("/users/register", json={**registration, **changes})
    assert response.status_code == 409
    assert response.get_json()["message"] == message


@pytest.mark.parametrize("role", ["admin", "analyst", "auditor"])
def test_privileged_roles_need_an_administrator(client, registration, headers_for, role):
    registration["role"] = role
    assert client.post("/users/register", json=registration).status_code == 403
    assert client.post("/users/register", json=registration, headers=headers_for("employee")).status_code == 403
    assert client.post("/users/register", json=registration, headers=headers_for("analyst")).status_code == 403

    response = client.post("/users/register", json=registration, headers=headers_for("admin"))
    assert response.status_code == 201 and response.get_json()["data"]["role"] == role


def test_permission_violation_is_logged(client, registration, audit_actions):
    client.post("/users/register", json={**registration, "role": "admin"})
    assert audit_actions()[-1] == "PERMISSION_DENIED"


def test_an_invalid_token_is_rejected_even_for_self_registration(client, registration):
    response = client.post("/users/register", json=registration, headers={"Authorization": "Bearer forged"})
    assert response.status_code == 401
    assert response.get_json()["message"] == "Invalid authentication token"


def test_unknown_role_is_rejected(client, registration):
    registration["role"] = "superuser"
    assert client.post("/users/register", json=registration).status_code == 400


def test_weak_password_is_rejected_and_nothing_is_saved(client, app, registration):
    registration["password"] = "password"
    response = client.post("/users/register", json=registration)
    assert response.status_code == 400 and "Password must contain" in response.get_json()["message"]
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM users WHERE username = 'nperson'").fetchone()[0] == 0
