"""PUT /incidents/<id>/assign (the notification part is in test_notifications.py)."""

import pytest

HUGE_ID = "99999999999999999999"


def test_admin_assigns_an_analyst(client, admin, make_incident, seeded, query, audit_actions):
    incident = make_incident()
    analyst = seeded["analyst"]
    response = client.put(f"/incidents/{incident['incident_id']}/assign", headers=admin,
                          json={"analyst_id": analyst["user_id"]})
    data = response.get_json()["data"]

    assert response.status_code == 200 and response.get_json()["message"] == "Incident assigned to 'analyst'"
    assert data["incident"]["assigned_analyst_id"] == analyst["user_id"]
    assert data["incident"]["assigned_analyst_username"] == "analyst"
    assert data["incident"]["status"] == "Open"                       # assigning does not change the status
    assert query("SELECT assigned_analyst_id FROM incidents WHERE incident_id = ?",
                 (incident["incident_id"],)) == [(analyst["user_id"],)]
    assert audit_actions()[-1] == "INCIDENT_ASSIGNED"
    assert query("SELECT description FROM logs ORDER BY log_id DESC LIMIT 1") == [
        (f"Incident #{incident['incident_id']} assigned to analyst 'analyst' (id {analyst['user_id']})",)]


def test_an_incident_can_be_reassigned(client, admin, make_incident, make_user, seeded):
    incident = make_incident(assigned_analyst_id=seeded["analyst"]["user_id"], status="Under Investigation")
    other = make_user("analyst2")
    response = client.put(f"/incidents/{incident['incident_id']}/assign", headers=admin,
                          json={"analyst_id": other["user_id"]})
    assert response.status_code == 200
    assert response.get_json()["data"]["incident"]["assigned_analyst_username"] == "analyst2"


@pytest.mark.parametrize("body, message", [
    ({}, "cannot be empty"),
    ({"analyst_id": None}, "Missing required field(s): analyst_id"),
    ({"analyst_id": "2"}, "positive integer"),
    ({"analyst_id": -2}, "positive integer"),
    ({"analyst_id": 2.0}, "positive integer"),
    ({"analyst_id": 99999999999999999999}, "too large"),
    ({"analyst_id": 2, "note": "urgent"}, "Unexpected field"),
])
def test_invalid_bodies(client, admin, make_incident, body, message):
    response = client.put(f"/incidents/{make_incident()['incident_id']}/assign", headers=admin, json=body)
    assert response.status_code == 400 and message in response.get_json()["message"]


@pytest.mark.parametrize("username, role, status, message", [
    ("employee", None, None, "is not a Security Analyst"),
    ("admin", None, None, "is not a Security Analyst"),
    ("away", "analyst", "Suspended", "Analyst 'away' account is suspended"),
    ("gone", "analyst", "Inactive", "Analyst 'gone' account is inactive"),
])
def test_only_active_analysts_can_be_assigned(client, admin, make_incident, make_user, seeded, notifications,
                                              username, role, status, message):
    user = make_user(username, role, status) if role else seeded[username]
    response = client.put(f"/incidents/{make_incident()['incident_id']}/assign", headers=admin,
                          json={"analyst_id": user["user_id"]})
    assert response.status_code == 400 and message in response.get_json()["message"]
    assert notifications.calls == 0


def test_an_unknown_analyst_gives_404(client, admin, make_incident):
    response = client.put(f"/incidents/{make_incident()['incident_id']}/assign", headers=admin,
                          json={"analyst_id": 999999})
    assert response.status_code == 404 and response.get_json()["message"] == "User with id 999999 not found"


@pytest.mark.parametrize("incident_id", ["12345", HUGE_ID])
def test_a_missing_incident_gives_404(client, admin, seeded, incident_id):
    response = client.put(f"/incidents/{incident_id}/assign", headers=admin,
                          json={"analyst_id": seeded["analyst"]["user_id"]})
    assert response.status_code == 404


def test_a_closed_incident_cannot_be_assigned(client, admin, make_incident, seeded, notifications):
    incident = make_incident(status="Closed")
    response = client.put(f"/incidents/{incident['incident_id']}/assign", headers=admin,
                          json={"analyst_id": seeded["analyst"]["user_id"]})
    assert response.status_code == 400 and response.get_json()["message"] == "A closed incident cannot be assigned"
    assert notifications.calls == 0


@pytest.mark.parametrize("role", ["analyst", "employee", "auditor"])
def test_only_admins_assign(client, headers_for, make_incident, seeded, role):
    response = client.put(f"/incidents/{make_incident()['incident_id']}/assign", headers=headers_for(role),
                          json={"analyst_id": seeded["analyst"]["user_id"]})
    assert response.status_code == 403


def test_assigning_needs_a_token(client, make_incident):
    assert client.put(f"/incidents/{make_incident()['incident_id']}/assign", json={"analyst_id": 2}).status_code == 401


def test_the_assigned_analyst_can_then_see_it(client, admin, headers_for, make_incident, seeded):
    incident = make_incident()
    path = f"/incidents/{incident['incident_id']}"
    assert client.get(path, headers=headers_for("analyst")).status_code == 403
    client.put(f"{path}/assign", headers=admin, json={"analyst_id": seeded["analyst"]["user_id"]})
    assert client.get(path, headers=headers_for("analyst")).status_code == 200
