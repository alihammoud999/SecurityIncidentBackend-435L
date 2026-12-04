"""PUT /threats/<id> (Update Threat Information) and DELETE /threats/<id>."""

import pytest


def test_admin_updates_description_severity_and_source(client, admin, sample_threats, audit_actions):
    threat = sample_threats[0]
    changes = {"description": "Confirmed C2 server", "severity_level": "Critical", "source": "CERT"}
    response = client.put(f"/threats/{threat['threat_id']}", json=changes, headers=admin)
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert {k: data[k] for k in changes} == changes
    assert data["threat_value"] == threat["threat_value"] and data["date_added"] == threat["date_added"]
    assert audit_actions()[-1] == "THREAT_UPDATED"


def test_partial_update_keeps_the_other_fields(client, admin, sample_threats):
    threat = sample_threats[3]
    data = client.put(f"/threats/{threat['threat_id']}", json={"severity_level": "High"},
                      headers=admin).get_json()["data"]
    assert data["severity_level"] == "High" and data["source"] == threat["source"]


@pytest.mark.parametrize("changes", [{"threat_type": "Domain"}, {"threat_value": "1.2.3.4"},
                                     {"threat_value": "1.2.3.4", "source": "x"}])
def test_identity_fields_cannot_change(client, admin, sample_threats, changes):
    response = client.put(f"/threats/{sample_threats[0]['threat_id']}", json=changes, headers=admin)
    assert response.status_code == 400 and "cannot be changed" in response.get_json()["message"]


@pytest.mark.parametrize("changes", [{"severity_level": "Severe"}, {"description": ""}, {"source": 5},
                                     {"date_added": "2020-01-01"}, {"description": "x" * 1001}])
def test_invalid_update_gives_400(client, admin, sample_threats, changes):
    assert client.put(f"/threats/{sample_threats[0]['threat_id']}", json=changes,
                      headers=admin).status_code == 400


def test_update_with_empty_body_gives_400(client, admin, sample_threats):
    assert client.put(f"/threats/{sample_threats[0]['threat_id']}", json={}, headers=admin).status_code == 400


def test_update_unknown_threat_gives_404(client, admin):
    assert client.put("/threats/4242", json={"source": "x"}, headers=admin).status_code == 404


@pytest.mark.parametrize("user", ["analyst", "auditor", "employee"])
def test_only_admins_update_or_delete(client, headers_for, sample_threats, user):
    threat_id = sample_threats[0]["threat_id"]
    assert client.put(f"/threats/{threat_id}", json={"source": "x"}, headers=headers_for(user)).status_code == 403
    assert client.delete(f"/threats/{threat_id}", headers=headers_for(user)).status_code == 403


def test_admin_deletes_a_threat(client, admin, sample_threats, audit_actions):
    threat = sample_threats[2]
    response = client.delete(f"/threats/{threat['threat_id']}", headers=admin)
    assert response.status_code == 200 and response.get_json()["data"] == threat
    assert audit_actions()[-1] == "THREAT_DELETED"
    assert client.get(f"/threats/{threat['threat_id']}", headers=admin).status_code == 404
    assert client.delete(f"/threats/{threat['threat_id']}", headers=admin).status_code == 404


def test_deleted_indicator_can_be_added_again(client, admin, threat_body):
    threat_id = client.post("/threats", json=threat_body, headers=admin).get_json()["data"]["threat_id"]
    client.delete(f"/threats/{threat_id}", headers=admin)
    assert client.post("/threats", json=threat_body, headers=admin).status_code == 201
