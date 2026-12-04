"""POST /assets."""

import pytest

REQUIRED = ("asset_name", "asset_type", "ip_address", "department", "owner_id", "criticality_level")


def test_admin_adds_an_asset(client, admin, asset_body, audit_actions):
    response = client.post("/assets", headers=admin, json=asset_body)
    data = response.get_json()["data"]

    assert response.status_code == 201
    assert response.get_json()["message"] == "Asset created successfully"
    assert response.headers["X-Developed-By"] == "Ali Hammoud"
    assert data["asset_name"] == "Web Server 01" and data["status"] == "Active"     # default status
    assert data["owner_username"] == "admin"
    assert data["related_incidents"] == [] and data["related_vulnerabilities"] == []
    assert audit_actions()[-1] == "ASSET_CREATED"


def test_optional_fields_can_be_left_out(client, admin, asset_body):
    del asset_body["operating_system"], asset_body["location"]
    data = client.post("/assets", headers=admin, json=asset_body).get_json()["data"]
    assert data["operating_system"] is None and data["location"] is None


def test_text_is_trimmed_and_ip_normalized(client, admin, asset_body):
    asset_body.update(asset_name="  Web Server 01  ", ip_address="2001:DB8:0:0:0:0:0:1")
    data = client.post("/assets", headers=admin, json=asset_body).get_json()["data"]
    assert data["asset_name"] == "Web Server 01" and data["ip_address"] == "2001:db8::1"


@pytest.mark.parametrize("field", REQUIRED)
def test_every_required_field(client, admin, asset_body, field):
    del asset_body[field]
    response = client.post("/assets", headers=admin, json=asset_body)
    assert response.status_code == 400 and field in response.get_json()["message"]


@pytest.mark.parametrize("changes, message", [
    ({"ip_address": "999.1.1.1"}, "Invalid IP address"),
    ({"asset_type": "Toaster"}, "Invalid asset_type"),
    ({"criticality_level": "Extreme"}, "Invalid criticality_level"),
    ({"status": "Broken"}, "Invalid status"),
    ({"owner_id": 999999}, "does not match any user"),
    ({"owner_id": 0}, "positive integer"),
    ({"owner_id": "1"}, "positive integer"),
    ({"owner_id": 99999999999999999999}, "too large"),
    ({"asset_name": "   "}, "Missing required field(s): asset_name"),
    ({"asset_name": "x" * 101}, "at most 100"),
    ({"location": "x" * 101}, "at most 100"),
    ({"operating_system": 24}, "must be a string"),
    ({"color": "red"}, "Unexpected field"),
])
def test_invalid_assets_are_rejected(client, admin, asset_body, query, changes, message):
    response = client.post("/assets", headers=admin, json={**asset_body, **changes})
    assert response.status_code == 400
    assert message in response.get_json()["message"]
    assert query("SELECT COUNT(*) FROM assets") == [(0,)]          # nothing was saved


def test_name_length_boundary_is_accepted(client, admin, asset_body):
    asset_body["asset_name"] = "x" * 100
    assert client.post("/assets", headers=admin, json=asset_body).status_code == 201


@pytest.mark.parametrize("role", ["analyst", "employee", "auditor"])
def test_only_admins_add_assets(client, headers_for, asset_body, audit_actions, role):
    assert client.post("/assets", headers=headers_for(role), json=asset_body).status_code == 403
    assert audit_actions()[-1] == "PERMISSION_DENIED"


def test_adding_needs_a_token(client, asset_body):
    assert client.post("/assets", json=asset_body).status_code == 401


@pytest.mark.parametrize("body", ["not json", "[1, 2]", "{}"])
def test_body_must_be_a_json_object(client, admin, body):
    assert client.post("/assets", headers=admin, data=body, content_type="application/json").status_code == 400


def test_the_asset_and_its_audit_record_are_saved(client, admin, asset_body, query):
    asset_id = client.post("/assets", headers=admin, json=asset_body).get_json()["data"]["asset_id"]
    assert query("SELECT asset_name FROM assets WHERE asset_id = ?", (asset_id,)) == [("Web Server 01",)]
    assert query("SELECT action, description FROM logs ORDER BY log_id DESC LIMIT 1") == [
        ("ASSET_CREATED", f"Asset #{asset_id} 'Web Server 01' created (criticality Critical)")]
