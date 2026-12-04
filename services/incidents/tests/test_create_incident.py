"""POST /incidents."""

import pytest

REQUIRED = ("title", "description", "category", "severity", "asset_id")


def test_an_employee_reports_an_incident(client, headers_for, incident_body, asset, audit_actions):
    response = client.post("/incidents", headers=headers_for("employee"), json=incident_body)
    data = response.get_json()["data"]

    assert response.status_code == 201
    assert response.get_json()["message"] == "Incident created successfully"
    assert response.headers["X-Developed-By"] == "Ali Hammoud"
    assert data["status"] == "Open" and data["resolution_date"] is None
    assert data["reporter_username"] == "employee"                 # the logged-in user, not from the body
    assert data["affected_asset_name"] == "Mail Server" and data["asset_id"] == asset["asset_id"]
    assert data["assigned_analyst_id"] is None and data["investigation_notes"] == []
    assert audit_actions()[-1] == "INCIDENT_CREATED"


def test_an_admin_reports_an_incident(client, admin, incident_body):
    response = client.post("/incidents", headers=admin, json=incident_body)
    assert response.status_code == 201 and response.get_json()["data"]["reporter_username"] == "admin"


def test_the_incident_and_its_audit_record_are_saved(client, admin, incident_body, asset, query):
    incident_id = client.post("/incidents", headers=admin, json=incident_body).get_json()["data"]["incident_id"]
    assert query("SELECT title, status FROM incidents WHERE incident_id = ?", (incident_id,)) == [
        ("Suspicious login from unknown IP", "Open")]
    assert query("SELECT action, description FROM logs ORDER BY log_id DESC LIMIT 1") == [
        ("INCIDENT_CREATED", f"Incident #{incident_id} 'Suspicious login from unknown IP' reported "
                             f"(severity High, asset #{asset['asset_id']})")]


def test_text_is_trimmed(client, admin, incident_body):
    incident_body["title"] = "   Phishing email   "
    assert client.post("/incidents", headers=admin, json=incident_body).get_json()["data"]["title"] == "Phishing email"


@pytest.mark.parametrize("field", REQUIRED)
def test_every_required_field(client, admin, incident_body, field):
    del incident_body[field]
    response = client.post("/incidents", headers=admin, json=incident_body)
    assert response.status_code == 400 and field in response.get_json()["message"]


@pytest.mark.parametrize("changes, message", [
    ({"severity": "Apocalyptic"}, "Invalid severity"),
    ({"category": "Aliens"}, "Invalid category"),
    ({"asset_id": 999999}, "does not match any asset"),
    ({"asset_id": 0}, "positive integer"),
    ({"asset_id": "1"}, "positive integer"),
    ({"asset_id": True}, "positive integer"),
    ({"asset_id": 99999999999999999999}, "too large"),
    ({"title": "x" * 201}, "at most 200"),
    ({"description": "x" * 5001}, "at most 5000"),
    ({"title": 42}, "must be a string"),
    ({"title": "   "}, "Missing required field(s): title"),
    ({"status": "Closed"}, "Unexpected field"),                 # the status always starts as Open
    ({"reporter_id": 1}, "Unexpected field"),                   # the reporter is the logged-in user
])
def test_invalid_incidents_are_rejected(client, admin, incident_body, query, changes, message):
    response = client.post("/incidents", headers=admin, json={**incident_body, **changes})
    assert response.status_code == 400
    assert message in response.get_json()["message"]
    assert query("SELECT COUNT(*) FROM incidents") == [(0,)]          # nothing was saved


def test_length_boundaries_are_accepted(client, admin, incident_body):
    incident_body.update(title="x" * 200, description="y" * 5000)
    assert client.post("/incidents", headers=admin, json=incident_body).status_code == 201


@pytest.mark.parametrize("role", ["analyst", "auditor"])
def test_analysts_and_auditors_cannot_report(client, headers_for, incident_body, audit_actions, role):
    assert client.post("/incidents", headers=headers_for(role), json=incident_body).status_code == 403
    assert audit_actions()[-1] == "PERMISSION_DENIED"


def test_reporting_needs_a_token(client, incident_body):
    assert client.post("/incidents", json=incident_body).status_code == 401


def test_a_suspended_account_cannot_report(client, headers_for, make_user, incident_body):
    suspended = make_user("former", role="employee", account_status="Suspended")
    assert client.post("/incidents", headers=headers_for(suspended), json=incident_body).status_code == 401


@pytest.mark.parametrize("body", ["not json", "[1, 2]", "{}"])
def test_body_must_be_a_json_object(client, admin, body):
    assert client.post("/incidents", headers=admin, data=body, content_type="application/json").status_code == 400
