"""PUT /assets/<id> and DELETE /assets/<id>."""

import pytest

HUGE_ID = "99999999999999999999"


# --- PUT ------------------------------------------------------------------------------------

def test_update_reports_old_and_new_values(client, admin, make_asset, seeded, audit_actions):
    asset = make_asset(criticality_level="Critical")
    response = client.put(f"/assets/{asset['asset_id']}", headers=admin, json={
        "criticality_level": "Low", "status": "Under Maintenance", "owner_id": seeded["analyst"]["user_id"]})
    data = response.get_json()["data"]

    assert response.status_code == 200
    assert data["changes"] == {
        "owner_id": {"old": seeded["admin"]["user_id"], "new": seeded["analyst"]["user_id"]},
        "criticality_level": {"old": "Critical", "new": "Low"},
        "status": {"old": "Active", "new": "Under Maintenance"},
    }
    assert data["asset"]["owner_username"] == "analyst"
    assert audit_actions()[-1] == "ASSET_UPDATED"


def test_sending_the_same_values_changes_nothing(client, admin, make_asset, query):
    asset = make_asset(department="IT")
    response = client.put(f"/assets/{asset['asset_id']}", headers=admin, json={"department": "IT"})
    assert response.status_code == 200 and response.get_json()["data"]["changes"] == {}
    assert query("SELECT description FROM logs ORDER BY log_id DESC LIMIT 1")[0][0].endswith("no changes")


@pytest.mark.parametrize("body, message", [
    ({"ip_address": "10.0.0.2"}, "Unexpected field"),          # only some fields may change
    ({"asset_type": "Database"}, "Unexpected field"),
    ({"criticality_level": "Extreme"}, "Invalid criticality_level"),
    ({"status": "Retired"}, "Invalid status"),
    ({"owner_id": 999999}, "does not match any user"),
    ({"asset_name": ""}, "cannot be empty"),
    ({"department": "x" * 101}, "at most 100"),
    ({}, "cannot be empty"),
])
def test_invalid_updates(client, admin, make_asset, body, message):
    response = client.put(f"/assets/{make_asset()['asset_id']}", headers=admin, json=body)
    assert response.status_code == 400 and message in response.get_json()["message"]


def test_a_rejected_update_changes_nothing(client, admin, make_asset, query):
    asset = make_asset(criticality_level="High")
    client.put(f"/assets/{asset['asset_id']}", headers=admin, json={"criticality_level": "Low", "owner_id": 0})
    assert query("SELECT criticality_level FROM assets WHERE asset_id = ?", (asset["asset_id"],)) == [("High",)]


@pytest.mark.parametrize("asset_id", ["12345", HUGE_ID])
def test_updating_a_missing_asset_gives_404(client, admin, asset_id):
    assert client.put(f"/assets/{asset_id}", headers=admin, json={"status": "Inactive"}).status_code == 404


@pytest.mark.parametrize("role", ["analyst", "employee", "auditor"])
def test_only_admins_update(client, headers_for, make_asset, role):
    response = client.put(f"/assets/{make_asset()['asset_id']}", headers=headers_for(role), json={"status": "Inactive"})
    assert response.status_code == 403


# --- DELETE -------------------------------------------------------------------------------------

def test_delete_keeps_incidents_and_removes_vulnerabilities(client, admin, make_asset, make_incident,
                                                            make_vulnerability, query, audit_actions):
    asset = make_asset(asset_name="Old Server")
    incident = make_incident(asset["asset_id"])
    make_vulnerability(asset["asset_id"])

    response = client.delete(f"/assets/{asset['asset_id']}", headers=admin)
    assert response.status_code == 200
    assert response.get_json()["message"] == "Asset 'Old Server' deleted successfully"
    assert query("SELECT asset_id FROM incidents WHERE incident_id = ?", (incident,)) == [(None,)]
    assert query("SELECT COUNT(*) FROM vulnerabilities") == [(0,)]
    assert audit_actions()[-1] == "ASSET_DELETED"
    assert client.get(f"/assets/{asset['asset_id']}", headers=admin).status_code == 404
    assert client.delete(f"/assets/{asset['asset_id']}", headers=admin).status_code == 404


@pytest.mark.parametrize("asset_id", ["12345", HUGE_ID])
def test_deleting_a_missing_asset_gives_404(client, admin, asset_id):
    assert client.delete(f"/assets/{asset_id}", headers=admin).status_code == 404


@pytest.mark.parametrize("role", ["analyst", "employee", "auditor"])
def test_only_admins_delete(client, headers_for, make_asset, role):
    asset = make_asset()
    assert client.delete(f"/assets/{asset['asset_id']}", headers=headers_for(role)).status_code == 403
    assert client.delete(f"/assets/{asset['asset_id']}").status_code == 401


def test_deleting_the_owner_keeps_the_asset(app, client, admin, make_asset, query, seeded):
    """Users are deleted by another service; the shared database keeps the asset, without owner."""
    asset = make_asset(owner_id=seeded["employee"]["user_id"])
    with app.app_context():
        from database import get_db
        get_db().execute("DELETE FROM users WHERE user_id = ?", (seeded["employee"]["user_id"],))
        get_db().commit()
    data = client.get(f"/assets/{asset['asset_id']}", headers=admin).get_json()["data"]
    assert data["owner_id"] is None and data["owner_username"] is None


# --- A change and its audit record are saved together ------------------------------------

@pytest.mark.parametrize("method, body", [("PUT", {"status": "Inactive"}), ("DELETE", None)])
def test_a_change_is_not_saved_without_its_audit_record(client, admin, make_asset, query, monkeypatch,
                                                        method, body):
    asset = make_asset()
    logs_before = query("SELECT COUNT(*) FROM logs")

    def broken_log(*args, **kwargs):
        raise RuntimeError("audit storage failed")

    monkeypatch.setattr("services.assets.routes.log_event", broken_log)
    response = client.open(f"/assets/{asset['asset_id']}", method=method, headers=admin, json=body)
    assert response.status_code == 500
    assert query("SELECT status FROM assets WHERE asset_id = ?", (asset["asset_id"],)) == [("Active",)]
    assert query("SELECT COUNT(*) FROM logs") == logs_before


def test_an_asset_is_not_created_without_its_audit_record(client, admin, asset_body, query, monkeypatch):
    def broken_log(*args, **kwargs):
        raise RuntimeError("audit storage failed")

    monkeypatch.setattr("services.assets.routes.log_event", broken_log)
    assert client.post("/assets", headers=admin, json=asset_body).status_code == 500
    assert query("SELECT COUNT(*) FROM assets") == [(0,)]
