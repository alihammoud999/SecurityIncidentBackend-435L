"""The error responses of the Incidents service: 404, 405, 500 and 503 (400/401/403 are in the other files),
and every change saved together with its audit record."""

import sqlite3

import pytest

from services.incidents.tests.conftest import build_app


def test_unknown_route_gives_json_404(client, admin):
    response = client.get("/incidents/1/history", headers=admin)
    assert response.status_code == 404 and response.get_json()["status"] == "error"


def test_other_services_are_not_served_here(client, admin):
    """The Incidents container only serves the Incidents API."""
    assert client.get("/users", headers=admin).status_code == 404
    assert client.get("/assets", headers=admin).status_code == 404
    assert client.post("/notifications", headers=admin, json={}).status_code == 404


def test_wrong_method_gives_405(client, admin):
    assert client.delete("/incidents/1", headers=admin).status_code == 405


def test_unexpected_error_gives_500_without_details(db_path):
    response = build_app(db_path, ENABLE_FAULT_DEMO=True).test_client().get("/debug/fault")
    body = response.get_json()
    assert response.status_code == 500
    assert set(body) == {"status", "message", "error_id"} and body["message"] == "Internal server error"
    assert str(db_path) not in response.get_data(as_text=True)


@pytest.fixture
def locked_client(db_path, make_incident, seeded):
    """A client whose database is write-locked by another process (incident 1 exists, assigned to the analyst)."""
    assert make_incident(assigned_analyst_id=seeded["analyst"]["user_id"])["incident_id"] == 1
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN EXCLUSIVE")
    yield client
    blocker.rollback()
    blocker.close()


@pytest.mark.parametrize("method, path, body", [
    ("POST", "/incidents", {"title": "t", "description": "d", "category": "Malware Infection", "severity": "Low",
                            "asset_id": 1}),
    ("PUT", "/incidents/1/assign", {"analyst_id": 2}),
    ("PUT", "/incidents/1/status", {"status": "Under Investigation"}),
    ("POST", "/incidents/1/notes", {"note_content": "hello"}),
])
def test_locked_database_gives_503(locked_client, admin, method, path, body):
    response = locked_client.open(path, method=method, headers=admin, json=body)
    assert response.status_code == 503
    assert response.get_json()["message"] == "The database is temporarily unavailable. Please try again later"


def test_reading_still_works_while_another_service_writes(db_path, admin, make_incident):
    """WAL mode: readers are not blocked by a writer in another container."""
    incident = make_incident()
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN IMMEDIATE")
    try:
        assert client.get(f"/incidents/{incident['incident_id']}", headers=admin).status_code == 200
    finally:
        blocker.rollback()
        blocker.close()


def test_no_notification_is_sent_when_the_assignment_fails(locked_client, admin, notifications):
    assert locked_client.put("/incidents/1/assign", headers=admin, json={"analyst_id": 2}).status_code == 503
    assert notifications.calls == 0


# --- A change and its audit record are saved together ---------------------------------------------

@pytest.fixture
def broken_audit_log(monkeypatch):
    def broken_log(*args, **kwargs):
        raise RuntimeError("audit storage failed")

    monkeypatch.setattr("services.incidents.routes.log_event", broken_log)


def test_an_incident_is_not_created_without_its_audit_record(client, admin, incident_body, query, broken_audit_log):
    assert client.post("/incidents", headers=admin, json=incident_body).status_code == 500
    assert query("SELECT COUNT(*) FROM incidents") == [(0,)]


@pytest.mark.parametrize("action, body, column, unchanged", [
    ("assign", {"analyst_id": 2}, "assigned_analyst_id", None),
    ("status", {"status": "Under Investigation"}, "status", "Open"),
])
def test_a_change_is_not_saved_without_its_audit_record(client, admin, make_incident, query, notifications,
                                                        broken_audit_log, action, body, column, unchanged):
    incident = make_incident()
    response = client.put(f"/incidents/{incident['incident_id']}/{action}", headers=admin, json=body)
    assert response.status_code == 500
    assert query(f"SELECT {column} FROM incidents WHERE incident_id = ?", (incident["incident_id"],)) == [(unchanged,)]
    assert notifications.calls == 0                   # nobody is told about an assignment that was not saved


def test_a_note_is_not_saved_without_its_audit_record(client, admin, make_incident, query, broken_audit_log):
    incident = make_incident()
    response = client.post(f"/incidents/{incident['incident_id']}/notes", headers=admin, json={"note_content": "x"})
    assert response.status_code == 500
    assert query("SELECT COUNT(*) FROM investigation_notes") == [(0,)]
