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


# --- Sprint 2 optimization: one commit per write ----------------------------------------

@pytest.fixture
def commits(app, monkeypatch):
    """Counts the commits of the request's database connection."""
    import sqlite3

    import database
    count = {"n": 0}
    real_connect = sqlite3.connect

    class CountingConnection(sqlite3.Connection):
        def commit(self):
            count["n"] += 1
            return super().commit()

    monkeypatch.setattr(database.sqlite3, "connect",
                        lambda *args, **kwargs: real_connect(*args, factory=CountingConnection, **kwargs))
    return count


def test_add_update_delete_commit_once_each(client, admin, threat_body, commits, audit_actions):
    threat_id = client.post("/threats", json=threat_body, headers=admin).get_json()["data"]["threat_id"]
    client.put(f"/threats/{threat_id}", json={"source": "CERT"}, headers=admin)
    client.delete(f"/threats/{threat_id}", headers=admin)
    assert commits["n"] == 3
    assert audit_actions()[-3:] == ["THREAT_ADDED", "THREAT_UPDATED", "THREAT_DELETED"]


def test_change_and_its_log_are_saved_together(client, admin, threat_body, monkeypatch, audit_actions):
    """If writing the audit record fails, the threat is not saved either (no unaudited change)."""
    from services.threats import routes

    def failing_log(*args, **kwargs):
        raise RuntimeError("log storage failure")

    monkeypatch.setattr(routes, "log_event", failing_log)
    assert client.post("/threats", json=threat_body, headers=admin).status_code == 500
    monkeypatch.undo()
    assert client.get("/threats", headers=admin).get_json()["data"] == []
