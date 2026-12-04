"""POST /users/login and the tokens it returns."""

from datetime import datetime, timedelta, timezone

import jwt
import pytest

from common.auth import TOKEN_ALGORITHM
from config import TestConfig
from services.users.tests.conftest import TEST_PASSWORD


def test_login_returns_a_working_token(client, login):
    response = login("employee")
    data = response.get_json()["data"]

    assert response.status_code == 200
    assert data["token_type"] == "Bearer"
    assert data["user"]["username"] == "employee" and "password_hash" not in data["user"]
    assert data["user"]["last_login_date"] is not None

    me = client.get("/users/employee", headers={"Authorization": f"Bearer {data['token']}"})
    assert me.status_code == 200


def test_token_contents(app, login):
    token = login("analyst").get_json()["data"]["token"]
    payload = jwt.decode(token, TestConfig.SECRET_KEY, algorithms=[TOKEN_ALGORITHM])
    assert payload["username"] == "analyst" and payload["role"] == "analyst"
    lifetime = payload["exp"] - payload["iat"]
    assert lifetime == app.config["TOKEN_EXPIRY_MINUTES"] * 60


@pytest.mark.parametrize("identifier", ["auditor", "AUDITOR", "auditor@example.com", "Auditor@Example.com"])
def test_login_with_username_or_email_in_any_case(login, identifier):
    assert login(identifier).status_code == 200


def test_successful_login_is_logged(login, audit_actions):
    login("admin")
    assert audit_actions()[-1] == "LOGIN_SUCCESS"


@pytest.mark.parametrize("username, password", [
    ("admin", "Wrong!Pass1"),        # wrong password
    ("nobody", "Passw0rd!"),         # unknown user
])
def test_wrong_credentials_give_the_same_401(login, audit_actions, username, password):
    """The same message for both, so the API does not reveal which usernames exist."""
    response = login(username, password)
    assert response.status_code == 401
    assert response.get_json() == {"status": "error", "message": "Invalid username or password"}
    assert audit_actions()[-1] == "LOGIN_FAILED"


@pytest.mark.parametrize("password", [12345678, ["Passw0rd!"], {"p": 1}, True])
def test_non_string_password_is_a_failed_login(login, password):
    assert login("admin", password).status_code == 401


@pytest.mark.parametrize("status", ["Suspended", "Inactive"])
def test_blocked_accounts_cannot_log_in(login, make_user, status):
    make_user("blocked", account_status=status)
    response = login("blocked", TEST_PASSWORD)
    assert response.status_code == 401
    assert response.get_json()["message"] == f"Account is {status.lower()}"


@pytest.mark.parametrize("body", [{"username": "admin"}, {"password": "Passw0rd!"}, {"username": "", "password": "x"},
                                  {"username": "admin", "password": "Passw0rd!", "remember": True}])
def test_login_body_is_validated(client, body):
    assert client.post("/users/login", json=body).status_code == 400


# --- Using the token -----------------------------------------------------------------

def _token(user_id, minutes, key=TestConfig.SECRET_KEY):
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "username": "x", "role": "admin", "iat": now,
               "exp": now + timedelta(minutes=minutes)}
    return {"Authorization": f"Bearer {jwt.encode(payload, key, algorithm=TOKEN_ALGORITHM)}"}


@pytest.mark.parametrize("headers, message", [
    ({}, "Missing authentication token"),
    ({"Authorization": "Token abc"}, "Missing authentication token"),
    ({"Authorization": "Bearer "}, "Missing authentication token"),
    ({"Authorization": "Bearer not.a.jwt"}, "Invalid authentication token"),
])
def test_requests_without_a_valid_token_get_401(client, headers, message):
    response = client.get("/users", headers=headers)
    assert response.status_code == 401
    assert response.get_json()["message"].startswith(message)


def test_expired_token_gets_401(client, seeded):
    response = client.get("/users", headers=_token(seeded["admin"]["user_id"], minutes=-1))
    assert response.status_code == 401 and "expired" in response.get_json()["message"]


def test_token_signed_with_another_key_gets_401(client, seeded):
    forged = _token(seeded["admin"]["user_id"], minutes=10, key="an-attacker-key-that-is-long-enough-123456")
    assert client.get("/users", headers=forged).status_code == 401


def test_token_of_a_deleted_user_gets_401(client, headers_for, make_user, app):
    from common.auth import create_token
    temp = make_user("temp", role="admin")
    with app.app_context():
        temp_headers = {"Authorization": f"Bearer {create_token(temp)}"}
    assert client.delete(f"/users/{temp['user_id']}", headers=headers_for("admin")).status_code == 200
    response = client.get("/users", headers=temp_headers)
    assert response.status_code == 401 and response.get_json()["message"] == "User account no longer exists"


def test_suspending_a_user_revokes_their_token(client, headers_for, seeded):
    analyst_headers = headers_for("analyst")
    assert client.get("/users/analyst", headers=analyst_headers).status_code == 403   # analysts can't read users
    client.put(f"/users/{seeded['analyst']['user_id']}", headers=headers_for("admin"),
               json={"account_status": "Suspended"})
    response = client.get("/users/analyst", headers=analyst_headers)
    assert response.status_code == 401 and response.get_json()["message"] == "User account is suspended"
