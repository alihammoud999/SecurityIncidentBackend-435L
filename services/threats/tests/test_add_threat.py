"""POST /threats - Add Threat Indicator: validation, normalization, duplicates and permissions."""

import pytest

from services.threats.models import ThreatRepository

REQUIRED = ("threat_type", "threat_value", "description", "severity_level", "source")


def test_admin_adds_a_threat(client, admin, threat_body):
    response = client.post("/threats", json=threat_body, headers=admin)
    body = response.get_json()
    assert response.status_code == 201
    assert body["status"] == "success" and body["developed_by"] == "Karim Zarzour"
    assert body["data"]["threat_id"] > 0
    assert {k: body["data"][k] for k in REQUIRED} == threat_body
    assert body["data"]["date_added"].endswith("Z")
    assert response.headers["X-Developed-By"] == "Karim Zarzour"


def test_adding_a_threat_is_audited(client, admin, threat_body, audit_actions):
    client.post("/threats", json=threat_body, headers=admin)
    assert audit_actions()[-1] == "THREAT_ADDED"


@pytest.mark.parametrize("threat_type, raw, stored", [
    ("IP Address", " 8.8.8.8 ", "8.8.8.8"),
    ("IP Address", "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ("Domain", "Evil-Updates.NET", "evil-updates.net"),
    ("File Hash", "44D88612FEA8A8F36DE82E1278ABB02F", "44d88612fea8a8f36de82e1278abb02f"),
    ("File Hash", "a" * 64, "a" * 64),
    ("Malware Signature", "Trojan.Emotet.Gen", "Trojan.Emotet.Gen"),
    ("Other", "Suspicious user agent: sqlmap/1.7", "Suspicious user agent: sqlmap/1.7"),
])
def test_values_are_validated_and_normalized_by_type(client, admin, threat_body, threat_type, raw, stored):
    threat_body.update(threat_type=threat_type, threat_value=raw)
    response = client.post("/threats", json=threat_body, headers=admin)
    assert response.status_code == 201, response.get_json()
    assert response.get_json()["data"]["threat_value"] == stored


@pytest.mark.parametrize("field", REQUIRED)
def test_missing_field_gives_400(client, admin, threat_body, field):
    del threat_body[field]
    response = client.post("/threats", json=threat_body, headers=admin)
    assert response.status_code == 400
    assert field in response.get_json()["message"]


@pytest.mark.parametrize("field", REQUIRED)
@pytest.mark.parametrize("blank", ["", "   ", None])
def test_blank_field_gives_400(client, admin, threat_body, field, blank):
    threat_body[field] = blank
    assert client.post("/threats", json=threat_body, headers=admin).status_code == 400


@pytest.mark.parametrize("threat_type, value", [
    ("IP Address", "999.1.1.1"),
    ("IP Address", "10.0.0"),
    ("Domain", "not a domain"),
    ("Domain", "-bad-.com"),
    ("Domain", "localhost"),
    ("File Hash", "xyz123"),
    ("File Hash", "a" * 33),
    ("File Hash", "g" * 32),
])
def test_invalid_value_for_type_gives_400(client, admin, threat_body, threat_type, value):
    threat_body.update(threat_type=threat_type, threat_value=value)
    response = client.post("/threats", json=threat_body, headers=admin)
    assert response.status_code == 400
    assert "Invalid" in response.get_json()["message"]


@pytest.mark.parametrize("field, value", [
    ("threat_type", "Ransomware"),
    ("severity_level", "Extreme"),
    ("severity_level", "high"),           # enums are case-sensitive
    ("description", 42),
    ("source", ["list"]),
    ("description", "x" * 1001),
    ("source", "s" * 101),
    ("description", "bad\x00byte"),
])
def test_invalid_field_gives_400(client, admin, threat_body, field, value):
    threat_body[field] = value
    assert client.post("/threats", json=threat_body, headers=admin).status_code == 400


def test_longest_allowed_description_and_source_are_accepted(client, admin, threat_body):
    threat_body.update(description="d" * 1000, source="s" * 100)
    assert client.post("/threats", json=threat_body, headers=admin).status_code == 201


def test_unknown_field_gives_400(client, admin, threat_body):
    threat_body["threat_id"] = 7
    response = client.post("/threats", json=threat_body, headers=admin)
    assert response.status_code == 400 and "threat_id" in response.get_json()["message"]


@pytest.mark.parametrize("data, content_type", [
    ('{"threat_type": "Domain",', "application/json"),      # malformed JSON
    ("[1, 2, 3]", "application/json"),                       # not an object
    ("{}", "application/json"),                              # empty object
    ("threat_type=Domain", "application/x-www-form-urlencoded"),
])
def test_bad_body_gives_400(client, admin, data, content_type):
    response = client.post("/threats", data=data, content_type=content_type, headers=admin)
    assert response.status_code == 400 and response.get_json()["status"] == "error"


def test_duplicate_indicator_gives_409(client, admin, threat_body):
    assert client.post("/threats", json=threat_body, headers=admin).status_code == 201
    response = client.post("/threats", json=threat_body, headers=admin)
    assert response.status_code == 409 and "already exists" in response.get_json()["message"]


def test_same_indicator_written_differently_is_still_a_duplicate(client, admin, threat_body):
    threat_body.update(threat_type="Domain", threat_value="evil.com")
    client.post("/threats", json=threat_body, headers=admin)
    threat_body["threat_value"] = "EVIL.COM"
    assert client.post("/threats", json=threat_body, headers=admin).status_code == 409


def test_same_value_with_another_type_is_allowed(client, admin, threat_body):
    threat_body.update(threat_type="Other", threat_value="evil.com")
    client.post("/threats", json=threat_body, headers=admin)
    threat_body["threat_type"] = "Domain"
    assert client.post("/threats", json=threat_body, headers=admin).status_code == 201


def test_concurrent_duplicate_rejected_by_the_database(app, client, admin, threat_body, monkeypatch):
    """Two requests pass the duplicate check at the same time: the UNIQUE constraint wins."""
    client.post("/threats", json=threat_body, headers=admin)
    monkeypatch.setattr(ThreatRepository, "find_duplicate", lambda self, t, v: None)
    response = client.post("/threats", json=threat_body, headers=admin)
    assert response.status_code == 409


@pytest.mark.parametrize("user", ["analyst", "auditor", "employee"])
def test_only_admins_add_threats(client, headers_for, threat_body, user, audit_actions):
    response = client.post("/threats", json=threat_body, headers=headers_for(user))
    assert response.status_code == 403
    assert audit_actions()[-1] == "PERMISSION_DENIED"


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer not.a.real.token"},
    {"Authorization": "Basic YWRtaW46UGFzc3cwcmQh"},
    {"Authorization": "Bearer "},
])
def test_missing_or_fake_token_gives_401(client, threat_body, headers):
    response = client.post("/threats", json=threat_body, headers=headers)
    assert response.status_code == 401 and response.get_json()["developed_by"] == "Karim Zarzour"


def test_expired_token_gives_401(client, threat_body, expired_headers):
    response = client.post("/threats", json=threat_body, headers=expired_headers)
    assert response.status_code == 401 and "expired" in response.get_json()["message"]


def test_token_signed_with_another_key_gives_401(client, threat_body, seeded):
    import jwt
    token = jwt.encode({"sub": str(seeded["admin"]["user_id"])}, "a-different-key-0123456789-abcdefghijkl",
                       algorithm="HS256")
    response = client.post("/threats", json=threat_body, headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
