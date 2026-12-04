"""GET /assets, GET /assets/<id> and GET /assets/search."""

import pytest

HUGE_ID = "99999999999999999999"


# --- GET /assets -----------------------------------------------------------------------

@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_list_all_assets_with_their_owner(client, headers_for, make_asset, seeded, role):
    make_asset(asset_name="A"), make_asset(asset_name="B", owner_id=seeded["analyst"]["user_id"])
    response = client.get("/assets", headers=headers_for(role))
    data = response.get_json()["data"]
    assert response.status_code == 200 and response.get_json()["message"] == "2 asset(s) found"
    assert [(a["asset_name"], a["owner_username"]) for a in data] == [("A", "admin"), ("B", "analyst")]


def test_an_empty_list(client, admin):
    response = client.get("/assets", headers=admin)
    assert response.status_code == 200 and response.get_json()["data"] == []


@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_other_roles_cannot_list_assets(client, headers_for, role):
    assert client.get("/assets", headers=headers_for(role)).status_code == 403


# --- GET /assets/<id> ------------------------------------------------------------------------

@pytest.mark.parametrize("role", ["admin", "analyst", "auditor"])
def test_get_one_asset_with_relations(client, headers_for, make_asset, make_incident, make_vulnerability, role):
    asset = make_asset()
    make_incident(asset["asset_id"], title="Malware found")
    make_vulnerability(asset["asset_id"], title="Weak TLS")
    data = client.get(f"/assets/{asset['asset_id']}", headers=headers_for(role)).get_json()["data"]
    assert [i["title"] for i in data["related_incidents"]] == ["Malware found"]
    assert [v["title"] for v in data["related_vulnerabilities"]] == ["Weak TLS"]
    assert set(data["related_incidents"][0]) == {"incident_id", "title", "severity", "status"}


def test_employees_cannot_read_assets(client, headers_for, make_asset):
    assert client.get(f"/assets/{make_asset()['asset_id']}", headers=headers_for("employee")).status_code == 403


@pytest.mark.parametrize("asset_id", ["12345", HUGE_ID])
def test_missing_asset_gives_404(client, admin, asset_id):
    response = client.get(f"/assets/{asset_id}", headers=admin)
    assert response.status_code == 404 and response.get_json()["message"] == f"Asset with id {asset_id} not found"


@pytest.mark.parametrize("asset_id", ["abc", "-1", "1.5"])
def test_non_numeric_ids_are_not_routes(client, admin, asset_id):
    assert client.get(f"/assets/{asset_id}", headers=admin).status_code == 404


# --- GET /assets/search ----------------------------------------------------------------------

@pytest.fixture
def inventory(make_asset):
    make_asset(asset_name="Web Server 01", asset_type="Server", ip_address="10.0.0.15", department="IT",
               criticality_level="Critical")
    make_asset(asset_name="HR Laptop", asset_type="Workstation", ip_address="10.0.1.20", department="HR",
               criticality_level="Low", status="Inactive")
    make_asset(asset_name="Customer DB", asset_type="Database", ip_address="10.0.0.30", department="IT Ops",
               criticality_level="Critical", status="Under Maintenance")


def names(client, headers, query):
    response = client.get(f"/assets/search?{query}", headers=headers)
    assert response.status_code == 200, response.get_json()
    return sorted(asset["asset_name"] for asset in response.get_json()["data"])


@pytest.mark.parametrize("query, expected", [
    ("asset_type=Server", ["Web Server 01"]),
    ("criticality_level=Critical", ["Customer DB", "Web Server 01"]),
    ("status=Under%20Maintenance", ["Customer DB"]),
    ("ip_address=10.0.0", ["Customer DB", "Web Server 01"]),
    ("asset_name=LAPTOP", ["HR Laptop"]),                       # partial matches ignore case
    ("department=IT", ["Customer DB", "Web Server 01"]),        # "IT" is part of "IT Ops"
    ("department=IT&criticality_level=Critical&asset_type=Database", ["Customer DB"]),
    ("asset_type=Server&criticality_level=Low", []),
    ("asset_name=' OR 1=1 --", []),                             # treated as text, never as SQL
])
def test_search(client, headers_for, inventory, query, expected):
    assert names(client, headers_for("analyst"), query) == expected


@pytest.mark.parametrize("query, message", [
    ("", "Provide at least one search parameter"),
    ("asset_type=Toaster", "Invalid asset_type"),
    ("criticality_level=critical", "Invalid criticality_level"),
    ("color=red", "Unsupported search parameter"),
    ("owner_id=1", "Unsupported search parameter"),
    ("asset_name=", "cannot be empty"),
])
def test_invalid_searches(client, admin, query, message):
    response = client.get(f"/assets/search?{query}", headers=admin)
    assert response.status_code == 400 and message in response.get_json()["message"]


def test_employees_cannot_search(client, headers_for):
    assert client.get("/assets/search?asset_type=Server", headers=headers_for("employee")).status_code == 403


def test_search_message_counts_the_results(client, admin, inventory):
    response = client.get("/assets/search?department=IT", headers=admin)
    assert response.get_json()["message"] == "2 asset(s) match the search"
