"""Tests for Service 2: Asset Management."""

import pytest

ASSET = {
    "asset_name": "Web Server 01",
    "asset_type": "Server",
    "ip_address": "10.0.0.15",
    "department": "IT",
    "owner_id": 1,
    "criticality_level": "Critical",
    "operating_system": "Ubuntu 24.04",
    "location": "Data Center A",
}


@pytest.fixture
def admin(login):
    return login("admin")


def _create(client, headers, **changes):
    response = client.post("/assets", headers=headers, json={**ASSET, **changes})
    assert response.status_code == 201, response.get_json()
    return response.get_json()["data"]


def test_add_asset(client, admin):
    asset = _create(client, admin)
    assert asset["status"] == "Active"
    assert asset["owner_username"] == "admin"
    assert asset["related_incidents"] == [] and asset["related_vulnerabilities"] == []


@pytest.mark.parametrize("changes, message_part", [
    ({"ip_address": "999.1.1.1"}, "IP address"),
    ({"asset_type": "Toaster"}, "asset_type"),
    ({"criticality_level": "Extreme"}, "criticality_level"),
    ({"status": "Broken"}, "status"),
    ({"owner_id": 999}, "owner_id"),
    ({"asset_name": "   "}, "asset_name"),
    ({"color": "red"}, "Unexpected"),
])
def test_add_asset_validation(client, admin, changes, message_part):
    response = client.post("/assets", headers=admin, json={**ASSET, **changes})
    assert response.status_code == 400
    assert message_part in response.get_json()["message"]


def test_only_admin_can_modify_assets(client, admin, login):
    asset = _create(client, admin)
    for role in ("analyst", "employee", "auditor"):
        headers = login(role)
        assert client.post("/assets", headers=headers, json=ASSET).status_code == 403
        assert client.put(f"/assets/{asset['asset_id']}", headers=headers, json={"status": "Inactive"}).status_code == 403
        assert client.delete(f"/assets/{asset['asset_id']}", headers=headers).status_code == 403


def test_update_asset_reports_changes(client, admin):
    asset = _create(client, admin)
    response = client.put(f"/assets/{asset['asset_id']}", headers=admin,
                          json={"criticality_level": "Low", "status": "Under Maintenance", "owner_id": 2})
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert data["changes"]["criticality_level"] == {"old": "Critical", "new": "Low"}
    assert data["asset"]["status"] == "Under Maintenance" and data["asset"]["owner_username"] == "analyst"
    assert client.put(f"/assets/{asset['asset_id']}", headers=admin, json={"ip_address": "1.1.1.1"}).status_code == 400
    assert client.put("/assets/999", headers=admin, json={"status": "Inactive"}).status_code == 404


def test_delete_asset(client, admin):
    asset = _create(client, admin)
    assert client.delete(f"/assets/{asset['asset_id']}", headers=admin).status_code == 200
    assert client.get(f"/assets/{asset['asset_id']}", headers=admin).status_code == 404
    assert client.delete(f"/assets/{asset['asset_id']}", headers=admin).status_code == 404


def test_read_access(client, admin, login):
    asset = _create(client, admin)
    assert client.get("/assets", headers=login("auditor")).status_code == 200
    assert client.get("/assets", headers=login("analyst")).status_code == 403
    assert client.get(f"/assets/{asset['asset_id']}", headers=login("analyst")).status_code == 200
    assert client.get(f"/assets/{asset['asset_id']}", headers=login("employee")).status_code == 403
    assert client.get("/assets/search?asset_type=Server", headers=login("employee")).status_code == 403


def test_search_assets(client, admin, login):
    _create(client, admin)
    _create(client, admin, asset_name="HR Laptop", asset_type="Workstation", ip_address="10.0.1.20",
            department="HR", criticality_level="Low")
    _create(client, admin, asset_name="Customer DB", asset_type="Database", ip_address="10.0.0.30",
            criticality_level="Critical")
    analyst = login("analyst")

    def names(query):
        response = client.get(f"/assets/search?{query}", headers=analyst)
        assert response.status_code == 200, response.get_json()
        return sorted(asset["asset_name"] for asset in response.get_json()["data"])

    assert names("asset_type=Server") == ["Web Server 01"]
    assert names("criticality_level=Critical") == ["Customer DB", "Web Server 01"]
    assert names("ip_address=10.0.0") == ["Customer DB", "Web Server 01"]
    assert names("asset_name=laptop") == ["HR Laptop"]
    assert names("department=IT&criticality_level=Critical&asset_type=Database") == ["Customer DB"]
    assert names("department=Finance") == []
    assert client.get("/assets/search", headers=analyst).status_code == 400
    assert client.get("/assets/search?asset_type=Toaster", headers=analyst).status_code == 400
    assert client.get("/assets/search?color=red", headers=analyst).status_code == 400
    assert client.get("/assets/search?asset_name=' OR 1=1 --", headers=analyst).get_json()["data"] == []
