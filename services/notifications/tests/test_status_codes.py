"""The HTTP status codes required by Sprint 2 (400, 401, 403, 404, 500, 503) on this service."""

import os
import stat

import pytest
import requests


def test_400_invalid_field(client, auth, payload):
    assert client.post("/notifications", headers=auth("admin"),
                       json={**payload, "severity_level": "Extreme"}).status_code == 400


@pytest.mark.parametrize("headers, message", [
    ({}, "Missing authentication token"),
    ({"Authorization": "Bearer not.a.real.token"}, "Invalid authentication token"),
    ({"Authorization": "Basic YWRtaW46UGFzc3cwcmQh"}, "Missing authentication token"),
])
def test_401_missing_or_fake_token(client, headers, message):
    response = client.get("/notifications/user/1", headers=headers)
    assert response.status_code == 401
    assert message in response.get_json()["message"]


def test_401_expired_token(client, expired_token):
    response = client.get("/notifications/user/1", headers=expired_token)
    assert response.status_code == 401
    assert "expired" in response.get_json()["message"]


def test_401_token_signed_with_another_key(client, app):
    import jwt
    forged = jwt.encode({"sub": "1", "role": "admin"}, "attacker-key-that-is-long-enough-0123456789",
                        algorithm="HS256")
    assert client.get("/notifications/user/1", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_403_wrong_role(client, auth):
    response = client.post("/notifications", headers=auth("employee"), json={"title": "x"})
    assert response.status_code == 403
    assert response.get_json()["status"] == "error"


def test_404_unknown_id(client, auth):
    assert client.get("/notifications/424242", headers=auth("admin")).status_code == 404


def test_fault_demo_is_disabled_by_default(client, auth, monkeypatch):
    monkeypatch.delenv("ENABLE_FAULT_DEMO", raising=False)
    assert client.get("/notifications/fault-demo", headers=auth("admin")).status_code == 404


def test_500_hides_internal_details(client, auth, monkeypatch):
    monkeypatch.setenv("ENABLE_FAULT_DEMO", "1")
    response = client.get("/notifications/fault-demo", headers=auth("admin"))
    assert response.status_code == 500
    body = response.get_json()
    assert body["status"] == "error" and body["message"] == "Internal server error"
    # Only a reference id may be added (shared handler in common/errors.py), nothing internal.
    assert set(body) <= {"status", "message", "error_id"}
    assert b"Traceback" not in response.data and b"RuntimeError" not in response.data


def test_503_when_database_is_read_only(client, auth, payload, db_path):
    """A database that cannot be written (e.g. a read-only volume) gives 503, not 500."""
    os.chmod(db_path, stat.S_IREAD)
    try:
        response = client.post("/notifications", headers=auth("admin"), json=payload)
    finally:
        os.chmod(db_path, stat.S_IREAD | stat.S_IWRITE)
    assert response.status_code == 503
    assert response.get_json()["message"].startswith("The notification database is temporarily unavailable")
    assert b"readonly" not in response.data


@pytest.mark.skipif(not os.environ.get("LIVE_BASE_URL"),
                    reason="needs the running container: set LIVE_BASE_URL=http://localhost:5008")
def test_live_container_health():
    """Integration check against the Docker container (skipped in normal test runs)."""
    response = requests.get(os.environ["LIVE_BASE_URL"] + "/", timeout=5)
    assert response.status_code == 200
    assert response.json()["data"]["service"] == "notifications"
