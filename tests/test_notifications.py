"""Tests for Service 8: Notification and Alert Management."""

import pytest

from database import get_db, utc_now

# Seeded user ids (seed.py inserts them in this order).
ADMIN, ANALYST, EMPLOYEE, AUDITOR = 1, 2, 3, 4


def _notification(user_id=ANALYST, **changes):
    return {"user_id": user_id, "title": "Suspicious login detected",
            "message": "Login from an unknown IP address was blocked", "notification_type": "Security Alert",
            "severity_level": "High", **changes}


def _create(client, headers, **changes):
    return client.post("/notifications", headers=headers, json=_notification(**changes))


def _actions(app):
    with app.app_context():
        return [row[0] for row in get_db().execute("SELECT action FROM logs")]


def test_create_notification(client, app, login):
    response = _create(client, login("admin"))
    body = response.get_json()["data"]
    assert response.status_code == 201
    assert body["status"] == "Unread" and body["read_date"] is None and body["user_id"] == ANALYST
    assert response.headers["X-Developed-By"] == "Taha Ramadan"
    assert "NOTIFICATION_CREATED" in _actions(app)


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_admin_can_create(client, login, role):
    assert _create(client, login(role)).status_code == 403


@pytest.mark.parametrize("changes, status, message_part", [
    ({"notification_type": "Spam"}, 400, "Invalid notification_type"),
    ({"severity_level": "Urgent"}, 400, "Invalid severity_level"),
    ({"user_id": 99}, 404, "User with id 99"),
    ({"user_id": "2"}, 400, "positive integer"),
    ({"message": ""}, 400, "Missing"),
    ({"status": "Read"}, 400, "Unexpected"),
])
def test_create_validation(client, login, changes, status, message_part):
    response = _create(client, login("admin"), **changes)
    assert response.status_code == status
    assert message_part in response.get_json()["message"]


def test_user_notifications(client, login):
    admin = login("admin")
    _create(client, admin)
    _create(client, admin, notification_type="Threat Alert")
    _create(client, admin, user_id=EMPLOYEE)

    response = client.get(f"/notifications/user/{ANALYST}", headers=login("analyst"))
    assert response.status_code == 200 and len(response.get_json()["data"]) == 2
    assert response.get_json()["message"] == "2 notification(s) found, 2 unread"
    assert len(client.get(f"/notifications/user/{EMPLOYEE}", headers=login("employee")).get_json()["data"]) == 1
    assert client.get(f"/notifications/user/{AUDITOR}", headers=admin).get_json()["data"] == []
    assert client.get(f"/notifications/user/{ANALYST}", headers=login("auditor")).status_code == 200
    assert client.get(f"/notifications/user/{ANALYST}", headers=login("employee")).status_code == 403
    assert client.get("/notifications/user/99", headers=admin).status_code == 404


def test_get_specific_notification(client, login):
    _create(client, login("admin"))
    assert client.get("/notifications/1", headers=login("analyst")).status_code == 200
    assert client.get("/notifications/1", headers=login("auditor")).status_code == 200
    assert client.get("/notifications/1", headers=login("employee")).status_code == 403
    missing = client.get("/notifications/99", headers=login("admin"))
    assert missing.status_code == 404
    assert missing.get_json() == {"status": "error", "message": "Notification with id 99 not found"}


def test_mark_as_read(client, app, login):
    _create(client, login("admin"))
    assert client.put("/notifications/1/read", headers=login("employee")).status_code == 403
    assert client.put("/notifications/1/read", headers=login("auditor")).status_code == 403

    analyst = login("analyst")
    first = client.put("/notifications/1/read", headers=analyst).get_json()["data"]
    assert first["status"] == "Read" and first["read_date"] is not None
    again = client.put("/notifications/1/read", headers=analyst)
    assert again.status_code == 200 and "already marked as read" in again.get_json()["message"]
    assert again.get_json()["data"]["read_date"] == first["read_date"]
    assert client.put("/notifications/99/read", headers=analyst).status_code == 404
    assert "NOTIFICATION_READ" in _actions(app)


def test_search(client, login):
    admin = login("admin")
    _create(client, admin)
    _create(client, admin, notification_type="Threat Alert", severity_level="Critical")
    _create(client, admin, user_id=EMPLOYEE, notification_type="System Notification", severity_level="Low")
    client.put("/notifications/1/read", headers=admin)

    def search(query, headers=admin):
        return client.get(f"/notifications/search?{query}", headers=headers)

    assert len(search(f"user_id={ANALYST}").get_json()["data"]) == 2
    assert len(search("notification_type=Threat Alert").get_json()["data"]) == 1
    assert len(search("severity_level=Low", login("auditor")).get_json()["data"]) == 1
    assert len(search("status=Unread").get_json()["data"]) == 2
    assert search("status=Read&severity_level=Critical").get_json()["data"] == []

    analyst = login("analyst")
    own = search("", analyst).get_json()["data"]
    assert len(own) == 2 and all(n["user_id"] == ANALYST for n in own)
    assert search(f"user_id={EMPLOYEE}", analyst).status_code == 403
    assert search("status=Archived").status_code == 400
    assert search("user_id=abc").status_code == 400
    assert search("title=x").status_code == 400
    assert search("status=Unread", login("employee")).status_code == 403


def test_delete(client, app, login):
    _create(client, login("admin"))
    assert client.delete("/notifications/1", headers=login("analyst")).status_code == 403
    assert client.delete("/notifications/1", headers=login("employee")).status_code == 403
    admin = login("admin")
    assert client.delete("/notifications/1", headers=admin).status_code == 200
    assert client.delete("/notifications/1", headers=admin).status_code == 404
    assert "NOTIFICATION_DELETED" in _actions(app)


class FakeServiceClient:
    """Stands in for the HTTP client: the test client cannot receive real service-to-service calls."""

    calls = []

    def post(self, path, json=None):
        self.calls.append((path, json))
        return {"notification_id": 7, "user_id": json["user_id"]}


@pytest.mark.parametrize("cve, cvss, severity, alerted", [
    ("CVE-2021-44228", 10.0, "Critical", True),
    ("CVE-2023-21528", 7.8, "High", True),
    ("CVE-2024-0519", 6.5, "Medium", False),
])
def test_vulnerability_alert_sent_to_asset_owner(client, app, login, monkeypatch, cve, cvss, severity, alerted):
    with app.app_context():
        db = get_db()
        db.execute("INSERT INTO assets (asset_name, asset_type, ip_address, owner_id, department,"
                   " criticality_level, created_date) VALUES ('Finance PC', 'Workstation', '10.0.0.9', ?,"
                   " 'Finance', 'Medium', ?)", (EMPLOYEE, utc_now()))
        db.commit()
    FakeServiceClient.calls = []
    monkeypatch.setattr("services.vulnerabilities.routes.ServiceClient", FakeServiceClient)

    response = client.post("/vulnerabilities", headers=login("admin"), json={
        "title": "Test vulnerability", "description": "Found during a scan", "cve_identifier": cve,
        "cvss_score": cvss, "severity_level": severity, "affected_asset_id": 1, "discovery_source": "Nessus"})

    assert response.status_code == 201
    assert len(FakeServiceClient.calls) == (1 if alerted else 0)
    if alerted:
        path, body = FakeServiceClient.calls[0]
        assert path == "/notifications"
        assert body["user_id"] == EMPLOYEE and body["notification_type"] == "Vulnerability Alert"
        assert "sent to the asset owner (user 3)" in response.get_json()["message"]


def test_vulnerability_still_created_when_notification_service_fails(client, app, login):
    """Without a running server the real ServiceClient fails; the vulnerability must still be saved."""
    with app.app_context():
        db = get_db()
        db.execute("INSERT INTO assets (asset_name, asset_type, ip_address, owner_id, department,"
                   " criticality_level, created_date) VALUES ('Finance PC', 'Workstation', '10.0.0.9', ?,"
                   " 'Finance', 'Medium', ?)", (EMPLOYEE, utc_now()))
        db.commit()
    app.config["SERVICE_BASE_URL"] = "http://127.0.0.1:1"   # nothing listens on port 1
    response = client.post("/vulnerabilities", headers=login("admin"), json={
        "title": "Test vulnerability", "description": "Found during a scan", "cve_identifier": "CVE-2021-44228",
        "cvss_score": 10.0, "severity_level": "Critical", "affected_asset_id": 1, "discovery_source": "Nessus"})
    assert response.status_code == 201
    assert "NOTIFICATION_FAILED" in _actions(app)
