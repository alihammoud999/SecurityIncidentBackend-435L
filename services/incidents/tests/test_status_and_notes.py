"""PUT /incidents/<id>/status (the lifecycle) and POST /incidents/<id>/notes."""

import pytest

LIFECYCLE = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]
HUGE_ID = "99999999999999999999"


@pytest.fixture
def assigned(make_incident, seeded):
    """An incident assigned to the seeded analyst."""
    return make_incident(assigned_analyst_id=seeded["analyst"]["user_id"])


# --- Status -----------------------------------------------------------------------------------------

def test_the_full_lifecycle(client, headers_for, assigned, audit_actions):
    path = f"/incidents/{assigned['incident_id']}/status"
    for new_status in LIFECYCLE[1:]:
        response = client.put(path, headers=headers_for("analyst"), json={"status": new_status})
        assert response.status_code == 200, response.get_json()
        data = response.get_json()["data"]
        assert data["status"] == new_status
        assert response.get_json()["message"] == f"Incident status updated to '{new_status}'"
        assert (data["resolution_date"] is not None) == (new_status in ("Resolved", "Closed"))
    assert audit_actions().count("INCIDENT_STATUS_CHANGED") == 4


def test_the_change_is_in_the_audit_log(client, admin, assigned, query):
    client.put(f"/incidents/{assigned['incident_id']}/status", headers=admin, json={"status": "Under Investigation"})
    assert query("SELECT action, description FROM logs ORDER BY log_id DESC LIMIT 1") == [
        ("INCIDENT_STATUS_CHANGED",
         f"Incident #{assigned['incident_id']} status changed from 'Open' to 'Under Investigation'")]


@pytest.mark.parametrize("current, new", [
    ("Open", "Mitigated"),                     # skipping a step
    ("Open", "Closed"),
    ("Mitigated", "Under Investigation"),      # going back
    ("Resolved", "Resolved"),                  # the same status
    ("Closed", "Open"),                        # a closed incident is final
])
def test_invalid_transitions(client, admin, make_incident, query, current, new):
    incident = make_incident(status=current)
    response = client.put(f"/incidents/{incident['incident_id']}/status", headers=admin, json={"status": new})
    assert response.status_code == 400 and "Invalid status transition" in response.get_json()["message"]
    assert query("SELECT status FROM incidents WHERE incident_id = ?", (incident["incident_id"],)) == [(current,)]


@pytest.mark.parametrize("body, message", [
    ({"status": "Solved"}, "Invalid status"),
    ({"status": 3}, "Invalid status"),
    ({}, "cannot be empty"),
    ({"status": "Mitigated", "severity": "Low"}, "Unexpected field"),
])
def test_invalid_bodies(client, admin, assigned, body, message):
    response = client.put(f"/incidents/{assigned['incident_id']}/status", headers=admin, json=body)
    assert response.status_code == 400 and message in response.get_json()["message"]


def test_an_analyst_cannot_update_an_incident_not_assigned_to_them(client, headers_for, make_incident):
    incident = make_incident()
    response = client.put(f"/incidents/{incident['incident_id']}/status", headers=headers_for("analyst"),
                          json={"status": "Under Investigation"})
    assert response.status_code == 403


@pytest.mark.parametrize("role", ["employee", "auditor"])
def test_employees_and_auditors_cannot_update_the_status(client, headers_for, assigned, role):
    response = client.put(f"/incidents/{assigned['incident_id']}/status", headers=headers_for(role),
                          json={"status": "Under Investigation"})
    assert response.status_code == 403


@pytest.mark.parametrize("incident_id", ["12345", HUGE_ID])
def test_updating_a_missing_incident_gives_404(client, admin, incident_id):
    assert client.put(f"/incidents/{incident_id}/status", headers=admin,
                      json={"status": "Under Investigation"}).status_code == 404


# --- Notes --------------------------------------------------------------------------------------------

def test_the_assigned_analyst_adds_a_note(client, headers_for, assigned, seeded, audit_actions):
    response = client.post(f"/incidents/{assigned['incident_id']}/notes", headers=headers_for("analyst"),
                           json={"note_content": "  Isolated the host from the network  "})
    note = response.get_json()["data"]
    assert response.status_code == 201
    assert response.get_json()["message"] == "Investigation note added successfully"
    assert note["note_content"] == "Isolated the host from the network"
    assert note["incident_id"] == assigned["incident_id"] and note["analyst_id"] == seeded["analyst"]["user_id"]
    assert note["creation_timestamp"]
    assert audit_actions()[-1] == "INVESTIGATION_NOTE_ADDED"


def test_notes_appear_on_the_incident(client, admin, assigned):
    path = f"/incidents/{assigned['incident_id']}"
    for text in ("First", "Second"):
        client.post(f"{path}/notes", headers=admin, json={"note_content": text})
    notes = client.get(path, headers=admin).get_json()["data"]["investigation_notes"]
    assert [note["note_content"] for note in notes] == ["First", "Second"]
    assert notes[0]["analyst_username"] == "admin"


@pytest.mark.parametrize("body, message", [
    ({"note_content": ""}, "Missing required field(s): note_content"),
    ({"note_content": "x" * 5001}, "at most 5000"),
    ({"note_content": ["list"]}, "must be a string"),
    ({"note_content": "ok", "analyst_id": 1}, "Unexpected field"),
    ({}, "cannot be empty"),
])
def test_invalid_notes(client, admin, assigned, query, body, message):
    response = client.post(f"/incidents/{assigned['incident_id']}/notes", headers=admin, json=body)
    assert response.status_code == 400 and message in response.get_json()["message"]
    assert query("SELECT COUNT(*) FROM investigation_notes") == [(0,)]


def test_the_longest_note_is_accepted(client, admin, assigned):
    response = client.post(f"/incidents/{assigned['incident_id']}/notes", headers=admin,
                           json={"note_content": "x" * 5000})
    assert response.status_code == 201


def test_a_closed_incident_gets_no_notes(client, admin, make_incident):
    incident = make_incident(status="Closed")
    response = client.post(f"/incidents/{incident['incident_id']}/notes", headers=admin, json={"note_content": "late"})
    assert response.status_code == 400 and response.get_json()["message"] == "Notes cannot be added to a closed incident"


def test_an_analyst_cannot_add_notes_to_others_incidents(client, headers_for, make_incident):
    response = client.post(f"/incidents/{make_incident()['incident_id']}/notes", headers=headers_for("analyst"),
                           json={"note_content": "not mine"})
    assert response.status_code == 403


@pytest.mark.parametrize("role", ["employee", "auditor"])
def test_employees_and_auditors_cannot_add_notes(client, headers_for, assigned, role):
    response = client.post(f"/incidents/{assigned['incident_id']}/notes", headers=headers_for(role),
                           json={"note_content": "hello"})
    assert response.status_code == 403


@pytest.mark.parametrize("incident_id", ["12345", HUGE_ID])
def test_notes_on_a_missing_incident_give_404(client, admin, incident_id):
    assert client.post(f"/incidents/{incident_id}/notes", headers=admin,
                       json={"note_content": "hello"}).status_code == 404


def test_notes_need_a_token(client, assigned):
    assert client.post(f"/incidents/{assigned['incident_id']}/notes", json={"note_content": "x"}).status_code == 401
