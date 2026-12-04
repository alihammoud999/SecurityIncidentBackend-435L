"""POST /logs - Create Log Record: validation, boundaries and permissions."""

import pytest

FIELDS = ("user_id", "action", "description", "severity_level", "related_service")


def test_admin_creates_a_log(client, admin, log_body, seeded, log_count):
    response = client.post("/logs", json=log_body, headers=admin)
    data = response.get_json()["data"]
    assert response.status_code == 201
    assert response.get_json()["developed_by"] == "Karim Zarzour"
    assert data["username"] == "analyst" and data["user_id"] == seeded["analyst"]["user_id"]
    assert data["timestamp"].endswith("Z")
    assert log_count() == 1          # the record IS the log: no extra automatic entry


def test_action_is_stored_in_upper_case(client, admin, log_body):
    log_body["action"] = "manual_review"
    assert client.post("/logs", json=log_body, headers=admin).get_json()["data"]["action"] == "MANUAL_REVIEW"


@pytest.mark.parametrize("service", ["users", "assets", "incidents", "threats", "audit_logs", "reports",
                                     "vulnerabilities", "notifications", "playbooks"])
def test_every_service_is_a_valid_related_service(client, admin, log_body, service):
    """Regression (Sprint 2): only audit_logs is loaded in this container, yet all 9 services are valid."""
    log_body["related_service"] = service
    assert client.post("/logs", json=log_body, headers=admin).status_code == 201


@pytest.mark.parametrize("field", FIELDS)
def test_missing_field_gives_400(client, admin, log_body, field):
    del log_body[field]
    response = client.post("/logs", json=log_body, headers=admin)
    assert response.status_code == 400 and field in response.get_json()["message"]


@pytest.mark.parametrize("action", ["MANUAL REVIEW", "1ST_ACTION", "A", "DROP;TABLE", "A" * 101, "_X"])
def test_invalid_action_gives_400(client, admin, log_body, action):
    log_body["action"] = action
    assert client.post("/logs", json=log_body, headers=admin).status_code == 400


@pytest.mark.parametrize("action", ["AB", "DATA_MODIFICATION:threats.add_threat", "A" * 100, "X-1.2"])
def test_valid_action_boundaries(client, admin, log_body, action):
    log_body["action"] = action
    assert client.post("/logs", json=log_body, headers=admin).status_code == 201


@pytest.mark.parametrize("user_id", [0, -5, "2", 2.5, True, [], 2 ** 63])
def test_invalid_user_id_gives_400(client, admin, log_body, user_id):
    log_body["user_id"] = user_id
    assert client.post("/logs", json=log_body, headers=admin).status_code == 400


@pytest.mark.parametrize("user_id", [999, 2 ** 63 - 1])
def test_unknown_user_gives_404(client, admin, log_body, user_id):
    log_body["user_id"] = user_id
    response = client.post("/logs", json=log_body, headers=admin)
    assert response.status_code == 404 and "not found" in response.get_json()["message"]


@pytest.mark.parametrize("field, value", [
    ("severity_level", "Info"), ("severity_level", "warning"), ("related_service", "billing"),
    ("related_service", "logs"), ("description", "x" * 1001), ("description", 12), ("unexpected", "x"),
])
def test_invalid_field_gives_400(client, admin, log_body, field, value):
    log_body[field] = value
    assert client.post("/logs", json=log_body, headers=admin).status_code == 400


def test_longest_description_is_accepted(client, admin, log_body):
    log_body["description"] = "d" * 1000
    assert client.post("/logs", json=log_body, headers=admin).status_code == 201


@pytest.mark.parametrize("data", ['{"action": ', "null", "[]", "{}"])
def test_bad_body_gives_400(client, admin, data):
    assert client.post("/logs", data=data, content_type="application/json", headers=admin).status_code == 400


@pytest.mark.parametrize("user", ["analyst", "auditor", "employee"])
def test_only_admins_create_logs(client, headers_for, log_body, user, audit_actions):
    assert client.post("/logs", json=log_body, headers=headers_for(user)).status_code == 403
    assert audit_actions() == ["PERMISSION_DENIED"]


def test_no_token_gives_401_and_is_logged(client, log_body, audit_actions):
    assert client.post("/logs", json=log_body).status_code == 401
    assert audit_actions() == ["UNAUTHENTICATED_ACCESS"]


def test_expired_token_gives_401(client, log_body, expired_headers):
    assert client.post("/logs", json=log_body, headers=expired_headers).status_code == 401
