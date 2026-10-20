"""Tests for Service 3: Incident Management."""

import pytest

from common.errors import ServiceUnavailable
from database import get_db

INCIDENT = {
    "title": "Suspicious login from unknown IP",
    "description": "Multiple failed logins followed by a success from 203.0.113.7",
    "category": "Unauthorized Access",
    "severity": "High",
}


@pytest.fixture(autouse=True)
def fake_notifications(monkeypatch):
    """Record the calls to the Notification service instead of making real HTTP requests."""
    sent = []
    monkeypatch.setattr("services.incidents.routes.ServiceClient.__init__", lambda self: None)
    monkeypatch.setattr("services.incidents.routes.ServiceClient.post",
                        lambda self, path, json=None: sent.append((path, json)))
    return sent


@pytest.fixture
def admin(login):
    return login("admin")


@pytest.fixture
def asset_id(client, admin):
    response = client.post("/assets", headers=admin, json={
        "asset_name": "Mail Server", "asset_type": "Server", "ip_address": "10.0.0.5",
        "department": "IT", "owner_id": 1, "criticality_level": "High"})
    return response.get_json()["data"]["asset_id"]


def _user_id(app, username):
    with app.app_context():
        return get_db().execute("SELECT user_id FROM users WHERE username = ?", (username,)).fetchone()[0]


def _create(client, headers, asset_id, **changes):
    response = client.post("/incidents", headers=headers, json={**INCIDENT, "asset_id": asset_id, **changes})
    assert response.status_code == 201, response.get_json()
    return response.get_json()["data"]


def test_create_incident(client, login, asset_id):
    incident = _create(client, login("employee"), asset_id)
    assert incident["status"] == "Open"
    assert incident["reporter_username"] == "employee"
    assert incident["affected_asset_name"] == "Mail Server"
    assert incident["investigation_notes"] == []


@pytest.mark.parametrize("changes, message_part", [
    ({"severity": "Apocalyptic"}, "severity"),
    ({"category": "Aliens"}, "category"),
    ({"asset_id": 999}, "asset_id"),
    ({"asset_id": "abc"}, "asset_id"),
    ({"title": ""}, "title"),
    ({"status": "Closed"}, "Unexpected"),
])
def test_create_incident_validation(client, admin, asset_id, changes, message_part):
    response = client.post("/incidents", headers=admin, json={**INCIDENT, "asset_id": asset_id, **changes})
    assert response.status_code == 400
    assert message_part in response.get_json()["message"]


def test_create_incident_roles(client, login, asset_id):
    body = {**INCIDENT, "asset_id": asset_id}
    assert client.post("/incidents", headers=login("analyst"), json=body).status_code == 403
    assert client.post("/incidents", headers=login("auditor"), json=body).status_code == 403


def test_view_incidents(client, app, admin, login, asset_id):
    incident = _create(client, login("employee"), asset_id)
    other = _create(client, admin, asset_id, severity="Low")
    assert len(client.get("/incidents", headers=login("auditor")).get_json()["data"]) == 2
    assert client.get("/incidents", headers=login("employee")).status_code == 403
    employee = login("employee")
    assert client.get(f"/incidents/{incident['incident_id']}", headers=employee).status_code == 200
    assert client.get(f"/incidents/{other['incident_id']}", headers=employee).status_code == 403
    assert client.get("/incidents/999", headers=admin).status_code == 404
    # Analysts only see incidents assigned to them.
    analyst = login("analyst")
    assert client.get(f"/incidents/{incident['incident_id']}", headers=analyst).status_code == 403
    client.put(f"/incidents/{incident['incident_id']}/assign", headers=admin,
               json={"analyst_id": _user_id(app, "analyst")})
    assert client.get(f"/incidents/{incident['incident_id']}", headers=analyst).status_code == 200


def test_assign_incident(client, app, admin, login, asset_id, fake_notifications):
    incident = _create(client, admin, asset_id)
    url = f"/incidents/{incident['incident_id']}/assign"
    analyst_id = _user_id(app, "analyst")

    assert client.put(url, headers=login("analyst"), json={"analyst_id": analyst_id}).status_code == 403
    assert client.put(url, headers=admin, json={"analyst_id": _user_id(app, "employee")}).status_code == 400
    assert client.put(url, headers=admin, json={"analyst_id": 999}).status_code == 404
    assert client.put("/incidents/999/assign", headers=admin, json={"analyst_id": analyst_id}).status_code == 404

    response = client.put(url, headers=admin, json={"analyst_id": analyst_id})
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert data["incident"]["assigned_analyst_username"] == "analyst"
    assert data["notification"] == "sent"
    path, payload = fake_notifications[-1]
    assert path == "/notifications" and payload["user_id"] == analyst_id
    assert payload["notification_type"] == "Incident Assignment"
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM logs WHERE action = 'INCIDENT_ASSIGNED'").fetchone()[0] == 1


def test_assignment_succeeds_when_notification_service_is_down(client, app, admin, asset_id, monkeypatch):
    def unavailable(self, path, json=None):
        raise ServiceUnavailable("Could not reach the service at /notifications")

    monkeypatch.setattr("services.incidents.routes.ServiceClient.post", unavailable)
    incident = _create(client, admin, asset_id)
    response = client.put(f"/incidents/{incident['incident_id']}/assign", headers=admin,
                          json={"analyst_id": _user_id(app, "analyst")})
    assert response.status_code == 200
    assert response.get_json()["data"]["notification"].startswith("not sent")


def test_full_status_lifecycle(client, app, admin, login, asset_id):
    incident = _create(client, admin, asset_id)
    url = f"/incidents/{incident['incident_id']}/status"
    client.put(f"/incidents/{incident['incident_id']}/assign", headers=admin,
               json={"analyst_id": _user_id(app, "analyst")})
    analyst = login("analyst")

    assert client.put(url, headers=analyst, json={"status": "Closed"}).status_code == 400   # skipping steps
    assert client.put(url, headers=analyst, json={"status": "Pending"}).status_code == 400  # unknown status
    for status in ("Under Investigation", "Mitigated", "Resolved", "Closed"):
        response = client.put(url, headers=analyst, json={"status": status})
        assert response.status_code == 200, response.get_json()
        assert response.get_json()["data"]["status"] == status
    assert response.get_json()["data"]["resolution_date"] is not None
    assert client.put(url, headers=analyst, json={"status": "Open"}).status_code == 400     # no going back
    assert client.put(url, headers=login("employee"), json={"status": "Closed"}).status_code == 403


def test_unassigned_analyst_cannot_update_status(client, admin, login, asset_id):
    incident = _create(client, admin, asset_id)
    response = client.put(f"/incidents/{incident['incident_id']}/status", headers=login("analyst"),
                          json={"status": "Under Investigation"})
    assert response.status_code == 403


def test_investigation_notes(client, app, admin, login, asset_id):
    incident = _create(client, admin, asset_id)
    url = f"/incidents/{incident['incident_id']}/notes"
    analyst = login("analyst")
    assert client.post(url, headers=analyst, json={"note_content": "x"}).status_code == 403   # not assigned
    client.put(f"/incidents/{incident['incident_id']}/assign", headers=admin,
               json={"analyst_id": _user_id(app, "analyst")})

    response = client.post(url, headers=analyst, json={"note_content": "Collected auth logs from the server"})
    assert response.status_code == 201
    client.post(url, headers=admin, json={"note_content": "Blocked 203.0.113.7 at the firewall"})
    assert client.post(url, headers=analyst, json={"note_content": "  "}).status_code == 400
    assert client.post(url, headers=login("employee"), json={"note_content": "hi"}).status_code == 403
    assert client.post("/incidents/999/notes", headers=admin, json={"note_content": "x"}).status_code == 404

    notes = client.get(f"/incidents/{incident['incident_id']}", headers=analyst).get_json()["data"]["investigation_notes"]
    assert [note["analyst_username"] for note in notes] == ["analyst", "admin"]
    assert notes[0]["note_content"] == "Collected auth logs from the server"
