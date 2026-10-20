"""Tests for Service 7: Vulnerability Management."""

import pytest

from database import get_db, utc_now

NEW_VULNERABILITY = {
    "title": "Apache Log4j Remote Code Execution",
    "description": "JNDI lookup in log messages allows remote code execution",
    "cve_identifier": "CVE-2021-44228",
    "cvss_score": 10.0,
    "severity_level": "Critical",
    "affected_asset_id": 1,
    "discovery_source": "Nessus Scan",
}


@pytest.fixture(autouse=True)
def asset(app):
    """Every test gets one asset (id 1) to attach vulnerabilities to."""
    with app.app_context():
        db = get_db()
        db.execute("INSERT INTO assets (asset_name, asset_type, ip_address, department, criticality_level,"
                   " created_date) VALUES ('Web Server 01', 'Server', '10.0.0.5', 'IT', 'High', ?)", (utc_now(),))
        db.commit()


def _create(client, headers, **changes):
    return client.post("/vulnerabilities", headers=headers, json={**NEW_VULNERABILITY, **changes})


def _actions(app):
    with app.app_context():
        return [row[0] for row in get_db().execute("SELECT action FROM logs")]


def test_add_vulnerability(client, app, login):
    response = _create(client, login("admin"))
    body = response.get_json()["data"]
    assert response.status_code == 201
    assert body["status"] == "Open" and body["severity_level"] == "Critical" and body["resolution_date"] is None
    assert response.headers["X-Developed-By"] == "Taha Ramadan"
    assert "VULNERABILITY_CREATED" in _actions(app)


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_admin_can_add(client, login, role):
    assert _create(client, login(role)).status_code == 403


@pytest.mark.parametrize("changes, status, message_part", [
    ({"cve_identifier": "LOG4J"}, 400, "CVE"),
    ({"cvss_score": 11}, 400, "between"),
    ({"cvss_score": "high"}, 400, "number"),
    ({"severity_level": "Severe"}, 400, "Invalid severity_level"),
    ({"severity_level": "Low"}, 400, "does not match"),
    ({"affected_asset_id": 99}, 404, "Asset"),
    ({"affected_asset_id": "1"}, 400, "positive integer"),
    ({"title": "   "}, 400, "Missing"),
    ({"status": "Closed"}, 400, "Unexpected"),
])
def test_add_vulnerability_validation(client, login, changes, status, message_part):
    response = _create(client, login("admin"), **changes)
    assert response.status_code == status
    assert message_part in response.get_json()["message"]


def test_duplicate_cve_on_same_asset(client, login):
    admin = login("admin")
    _create(client, admin)
    response = _create(client, admin, cve_identifier="cve-2021-44228")
    assert response.status_code == 409


def test_get_all_and_specific(client, login):
    admin = login("admin")
    _create(client, admin)
    _create(client, admin, cve_identifier="CVE-2023-0001", cvss_score=5.3, severity_level="Medium")
    for role in ("admin", "analyst", "auditor"):
        response = client.get("/vulnerabilities", headers=login(role))
        assert response.status_code == 200 and len(response.get_json()["data"]) == 2
    assert client.get("/vulnerabilities", headers=login("employee")).status_code == 403
    assert client.get("/vulnerabilities/2", headers=admin).get_json()["data"]["cvss_score"] == 5.3
    missing = client.get("/vulnerabilities/99", headers=admin)
    assert missing.status_code == 404
    assert missing.get_json() == {"status": "error", "message": "Vulnerability with id 99 not found"}


def test_full_lifecycle(client, login):
    analyst = login("analyst")
    _create(client, login("admin"))
    for status in ("Under Investigation", "In Progress", "Resolved", "Closed"):
        response = client.put("/vulnerabilities/1", headers=analyst, json={"status": status})
        assert response.status_code == 200 and response.get_json()["data"]["status"] == status
    assert response.get_json()["data"]["resolution_date"] is not None


def test_invalid_transitions(client, login):
    admin = login("admin")
    _create(client, admin)
    skip = client.put("/vulnerabilities/1", headers=admin, json={"status": "Closed"})
    assert skip.status_code == 400 and "can only move to 'Under Investigation'" in skip.get_json()["message"]
    assert client.put("/vulnerabilities/1", headers=admin, json={"status": "Open"}).status_code == 400
    assert client.put("/vulnerabilities/1", headers=admin, json={"status": "Fixed"}).status_code == 400


def test_update_validation(client, login):
    admin = login("admin")
    _create(client, admin)
    assert client.put("/vulnerabilities/1", headers=admin, json={"cvss_score": 5.0}).status_code == 400
    response = client.put("/vulnerabilities/1", headers=admin, json={"cvss_score": 5.0, "severity_level": "Medium"})
    assert response.status_code == 200 and response.get_json()["data"]["severity_level"] == "Medium"
    early = client.put("/vulnerabilities/1", headers=admin, json={"resolution_date": "2026-10-20"})
    assert early.status_code == 400 and "resolution_date" in early.get_json()["message"]
    assert client.put("/vulnerabilities/1", headers=admin, json={"title": "x"}).status_code == 400
    assert client.put("/vulnerabilities/1", headers=login("auditor"), json={"description": "x"}).status_code == 403
    assert client.put("/vulnerabilities/99", headers=admin, json={"description": "x"}).status_code == 404


def test_search(client, login):
    admin = login("admin")
    _create(client, admin)
    _create(client, admin, cve_identifier="CVE-2024-3094", cvss_score=10.0)
    _create(client, admin, cve_identifier="CVE-2024-1111", cvss_score=4.3, severity_level="Medium")
    client.put("/vulnerabilities/3", headers=admin, json={"status": "Under Investigation"})

    def search(query, headers=admin):
        return client.get(f"/vulnerabilities/search?{query}", headers=headers)

    assert len(search("cve_identifier=cve-2024").get_json()["data"]) == 2
    assert len(search("severity_level=Critical").get_json()["data"]) == 2
    assert len(search("status=Under Investigation").get_json()["data"]) == 1
    assert len(search("affected_asset_id=1&severity_level=Medium", login("auditor")).get_json()["data"]) == 1
    assert search("affected_asset_id=2").get_json()["data"] == []
    assert search("severity_level=Huge").status_code == 400
    assert search("affected_asset_id=abc").status_code == 400
    assert search("owner=1").status_code == 400
    assert search("status=Open", login("employee")).status_code == 403


def test_delete(client, app, login):
    _create(client, login("admin"))
    assert client.delete("/vulnerabilities/1", headers=login("analyst")).status_code == 403
    assert client.delete("/vulnerabilities/1", headers=login("auditor")).status_code == 403
    admin = login("admin")
    assert client.delete("/vulnerabilities/1", headers=admin).status_code == 200
    assert client.delete("/vulnerabilities/1", headers=admin).status_code == 404
    assert "VULNERABILITY_DELETED" in _actions(app)
