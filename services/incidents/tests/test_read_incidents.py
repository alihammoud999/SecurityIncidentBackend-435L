"""GET /incidents and GET /incidents/<id>, with the "own incidents only" rules."""

import pytest

HUGE_ID = "99999999999999999999"


# --- GET /incidents ------------------------------------------------------------------------------

@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_admins_and_auditors_list_every_incident(client, headers_for, make_incident, seeded, role):
    make_incident(title="First", assigned_analyst_id=seeded["analyst"]["user_id"])
    make_incident(title="Second")
    response = client.get("/incidents", headers=headers_for(role))
    data = response.get_json()["data"]

    assert response.status_code == 200 and response.get_json()["message"] == "2 incident(s) found"
    assert [incident["title"] for incident in data] == ["First", "Second"]
    assert data[0]["reporter_username"] == "employee" and data[0]["assigned_analyst_username"] == "analyst"
    assert data[0]["affected_asset_name"] == "Mail Server" and data[1]["assigned_analyst_username"] is None


def test_an_empty_list(client, admin):
    response = client.get("/incidents", headers=admin)
    assert response.status_code == 200 and response.get_json()["data"] == []


@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_analysts_and_employees_cannot_list_all(client, headers_for, role):
    assert client.get("/incidents", headers=headers_for(role)).status_code == 403


def test_listing_needs_a_token(client):
    assert client.get("/incidents").status_code == 401


def test_names_stay_when_the_asset_or_reporter_is_deleted(app, client, admin, make_incident, asset, seeded):
    """Assets and users are deleted by other services; the incident stays, without those names."""
    make_incident()
    with app.app_context():
        from database import get_db
        get_db().execute("DELETE FROM assets WHERE asset_id = ?", (asset["asset_id"],))
        get_db().execute("DELETE FROM users WHERE user_id = ?", (seeded["employee"]["user_id"],))
        get_db().commit()
    incident = client.get("/incidents", headers=admin).get_json()["data"][0]
    assert incident["asset_id"] is None and incident["affected_asset_name"] is None
    assert incident["reporter_id"] is None and incident["reporter_username"] is None


# --- GET /incidents/<id> ------------------------------------------------------------------------------

def test_one_incident_with_its_notes_oldest_first(client, admin, make_incident, make_note):
    incident = make_incident()
    make_note(incident["incident_id"], "First look")
    make_note(incident["incident_id"], "Blocked the IP")
    make_note(make_incident()["incident_id"], "Another incident's note")

    data = client.get(f"/incidents/{incident['incident_id']}", headers=admin).get_json()["data"]
    assert [note["note_content"] for note in data["investigation_notes"]] == ["First look", "Blocked the IP"]
    assert data["investigation_notes"][0]["analyst_username"] == "analyst"


def test_the_auditor_sees_any_incident(client, headers_for, make_incident):
    assert client.get(f"/incidents/{make_incident()['incident_id']}", headers=headers_for("auditor")).status_code == 200


def test_an_analyst_sees_only_assigned_incidents(client, headers_for, make_incident, seeded, audit_actions):
    mine = make_incident(assigned_analyst_id=seeded["analyst"]["user_id"])
    other = make_incident()
    assert client.get(f"/incidents/{mine['incident_id']}", headers=headers_for("analyst")).status_code == 200
    response = client.get(f"/incidents/{other['incident_id']}", headers=headers_for("analyst"))
    assert response.status_code == 403
    assert response.get_json()["message"] == "Analysts can only access incidents assigned to them"
    assert audit_actions()[-1] == "PERMISSION_DENIED"


def test_an_employee_sees_only_incidents_they_reported(client, headers_for, make_incident, seeded):
    mine = make_incident()                                           # reported by the seeded employee
    other = make_incident(reporter_id=seeded["admin"]["user_id"])
    assert client.get(f"/incidents/{mine['incident_id']}", headers=headers_for("employee")).status_code == 200
    response = client.get(f"/incidents/{other['incident_id']}", headers=headers_for("employee"))
    assert response.status_code == 403 and response.get_json()["message"] == "You can only view incidents you reported"


@pytest.mark.parametrize("incident_id", ["12345", HUGE_ID])
def test_a_missing_incident_gives_404(client, admin, incident_id):
    response = client.get(f"/incidents/{incident_id}", headers=admin)
    assert response.status_code == 404 and response.get_json()["status"] == "error"


def test_a_non_numeric_id_gives_404(client, admin):
    assert client.get("/incidents/abc", headers=admin).status_code == 404


def test_reading_one_needs_a_token(client, make_incident):
    assert client.get(f"/incidents/{make_incident()['incident_id']}").status_code == 401
