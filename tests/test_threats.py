"""Tests for Service 4: Threat Intelligence (Karim Zarzour)."""

import pytest

from database import get_db

SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

THREATS = [
    {"threat_type": "IP Address", "threat_value": "185.220.101.45", "description": "Tor exit node used in brute force",
     "severity_level": "High", "source": "AbuseIPDB"},
    {"threat_type": "Domain", "threat_value": "malicious-login-portal.com", "description": "Phishing site",
     "severity_level": "Critical", "source": "PhishTank"},
    {"threat_type": "File Hash", "threat_value": SHA256, "description": "EICAR test file",
     "severity_level": "Critical", "source": "VirusTotal"},
    {"threat_type": "Malware Signature", "threat_value": "Trojan.Emotet.Gen", "description": "Emotet loader",
     "severity_level": "Medium", "source": "Internal SOC"},
]


@pytest.fixture
def admin(login):
    return login("admin")


@pytest.fixture
def seeded(client, admin):
    """Insert the sample threats and return their records."""
    return [client.post("/threats", json=threat, headers=admin).get_json()["data"] for threat in THREATS]


def test_add_threat(client, admin, app):
    response = client.post("/threats", json=THREATS[0], headers=admin)
    body = response.get_json()
    assert response.status_code == 201
    assert body["developed_by"] == "Karim Zarzour"
    assert response.headers["X-Developed-By"] == "Karim Zarzour"
    assert body["data"]["threat_value"] == "185.220.101.45" and body["data"]["date_added"]
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM threats").fetchone()[0] == 1
        assert get_db().execute("SELECT action FROM logs ORDER BY log_id DESC").fetchone()[0] == "THREAT_ADDED"


def test_duplicate_threat_is_rejected_even_if_written_differently(client, admin):
    client.post("/threats", json=THREATS[1], headers=admin)
    duplicate = {**THREATS[1], "threat_value": "MALICIOUS-LOGIN-PORTAL.COM", "source": "Other feed"}
    response = client.post("/threats", json=duplicate, headers=admin)
    assert response.status_code == 409
    assert "already exists" in response.get_json()["message"]


def test_same_value_with_different_type_is_allowed(client, admin):
    client.post("/threats", json=THREATS[3], headers=admin)
    other = {**THREATS[3], "threat_type": "Other"}
    assert client.post("/threats", json=other, headers=admin).status_code == 201


@pytest.mark.parametrize("changes, message_part", [
    ({"threat_value": "999.1.1.1"}, "Invalid IP address"),
    ({"threat_type": "Domain", "threat_value": "not a domain"}, "Invalid domain"),
    ({"threat_type": "File Hash", "threat_value": "abc123"}, "Invalid hash"),
    ({"threat_type": "Phone"}, "Invalid threat_type"),
    ({"severity_level": "Extreme"}, "Invalid severity_level"),
    ({"source": "   "}, "Missing required field"),
    ({"extra": 1}, "Unexpected field"),
])
def test_add_threat_validation(client, admin, changes, message_part):
    response = client.post("/threats", json={**THREATS[0], **changes}, headers=admin)
    body = response.get_json()
    assert response.status_code == 400
    assert body["status"] == "error" and message_part in body["message"]
    assert body["developed_by"] == "Karim Zarzour"


def test_add_threat_empty_body_and_missing_fields(client, admin):
    assert client.post("/threats", json={}, headers=admin).status_code == 400
    response = client.post("/threats", json={"threat_type": "Domain"}, headers=admin)
    assert "threat_value" in response.get_json()["message"]


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_admin_can_add(client, login, role):
    response = client.post("/threats", json=THREATS[0], headers=login(role))
    assert response.status_code == 403
    assert response.get_json() == {"status": "error", "developed_by": "Karim Zarzour",
                                   "message": "User does not have permission to perform this operation"}


def test_requires_login(client):
    assert client.get("/threats").status_code == 401


def test_get_all_threats(client, login, seeded):
    for role in ("admin", "analyst", "auditor"):
        response = client.get("/threats", headers=login(role))
        assert response.status_code == 200
        assert len(response.get_json()["data"]) == len(THREATS)
    assert client.get("/threats", headers=login("employee")).status_code == 403


def test_get_specific_threat(client, login, seeded):
    threat_id = seeded[1]["threat_id"]
    response = client.get(f"/threats/{threat_id}", headers=login("auditor"))
    assert response.status_code == 200 and response.get_json()["data"]["threat_type"] == "Domain"
    missing = client.get("/threats/9999", headers=login("auditor"))
    assert missing.status_code == 404
    assert missing.get_json()["message"] == "Threat indicator with id 9999 not found"


@pytest.mark.parametrize("query, expected_count", [
    ("threat_type=Domain", 1),
    ("severity_level=Critical", 2),
    ("source=virus", 1),
    ("threat_value=185.220", 1),
    ("severity_level=Critical&threat_type=File Hash", 1),
    ("severity_level=Low", 0),
    ("", len(THREATS)),
])
def test_search_threats(client, login, seeded, query, expected_count):
    response = client.get(f"/threats/search?{query}", headers=login("analyst"))
    assert response.status_code == 200
    assert len(response.get_json()["data"]) == expected_count


@pytest.mark.parametrize("query", ["severity_level=Extreme", "threat_type=Phone", "color=red", "source="])
def test_search_threats_invalid(client, login, seeded, query):
    response = client.get(f"/threats/search?{query}", headers=login("admin"))
    assert response.status_code == 400 and response.get_json()["status"] == "error"


def test_search_threats_permissions(client, login):
    assert client.get("/threats/search?threat_type=Domain", headers=login("auditor")).status_code == 200
    assert client.get("/threats/search?threat_type=Domain", headers=login("employee")).status_code == 403


def test_update_threat(client, admin, seeded):
    threat_id = seeded[0]["threat_id"]
    response = client.put(f"/threats/{threat_id}", json={"severity_level": "Critical", "source": "CrowdStrike"},
                          headers=admin)
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert data["severity_level"] == "Critical" and data["source"] == "CrowdStrike"
    assert data["description"] == THREATS[0]["description"] and data["threat_value"] == "185.220.101.45"


@pytest.mark.parametrize("body, status", [
    ({"severity_level": "Extreme"}, 400),
    ({"threat_value": "1.1.1.1"}, 400),
    ({"description": ""}, 400),
    ({"owner": "x"}, 400),
    ({}, 400),
])
def test_update_threat_validation(client, admin, seeded, body, status):
    assert client.put(f"/threats/{seeded[0]['threat_id']}", json=body, headers=admin).status_code == status


def test_update_threat_not_found_and_not_allowed(client, login):
    assert client.put("/threats/9999", json={"source": "x"}, headers=login("admin")).status_code == 404
    assert client.put("/threats/9999", json={"source": "x"}, headers=login("analyst")).status_code == 403


def test_delete_threat(client, login, seeded, app):
    threat_id = seeded[2]["threat_id"]
    assert client.delete(f"/threats/{threat_id}", headers=login("analyst")).status_code == 403
    response = client.delete(f"/threats/{threat_id}", headers=login("admin"))
    assert response.status_code == 200 and response.get_json()["data"]["threat_id"] == threat_id
    assert client.get(f"/threats/{threat_id}", headers=login("admin")).status_code == 404
    assert client.delete(f"/threats/{threat_id}", headers=login("admin")).status_code == 404
    with app.app_context():
        actions = [row[0] for row in get_db().execute("SELECT action FROM logs")]
    assert "THREAT_DELETED" in actions and "PERMISSION_DENIED" in actions
