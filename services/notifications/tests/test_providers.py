"""Enhancement tests: Third-Party Notification Provider (mock email / SMS) with retries."""

import json
import os

import pytest

from services.notifications import providers


def _outbox(folder, name):
    path = os.path.join(folder, name)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as outbox:
        return [json.loads(line) for line in outbox]


# --- Unit tests of the provider module ---------------------------------------

@pytest.mark.parametrize("severity, channels", [
    ("Low", ["email"]), ("Medium", ["email"]), ("High", ["email", "sms"]), ("Critical", ["email", "sms"]),
])
def test_channels_depend_on_severity(severity, channels):
    assert providers.channels_for({"severity_level": severity}) == channels


def test_provider_down_raises():
    with pytest.raises(providers.ProviderError, match="unavailable"):
        providers.MockEmailProvider("down").send("a@b.com", "s", "b", attempt=1)


def test_flaky_provider_fails_only_first_attempt():
    with pytest.raises(providers.ProviderError, match="timed out"):
        providers.MockSMSProvider("flaky").send("user:x", "s", "b", attempt=1)


def test_retry_gives_up_after_max_attempts(monkeypatch):
    monkeypatch.setattr(providers, "BACKOFF_SECONDS", 0)
    status, attempts, message_id, error = providers.send_with_retry(
        providers.MockEmailProvider("down"), "a@b.com", "s", "b")
    assert (status, attempts, message_id) == ("Failed", providers.MAX_ATTEMPTS, None)
    assert "unavailable" in error


# --- Through the API ---------------------------------------------------------

def test_medium_notification_is_emailed(client, auth, payload, isolated_outbox):
    response = client.post("/notifications", headers=auth("admin"), json=payload)
    deliveries = response.get_json()["data"]["deliveries"]
    assert response.status_code == 201
    assert [(d["channel"], d["status"], d["attempts"]) for d in deliveries] == [("email", "Sent", 1)]
    assert deliveries[0]["recipient"] == "analyst@example.com"
    emails = _outbox(isolated_outbox, "email_outbox.jsonl")
    assert len(emails) == 1 and emails[0]["subject"] == payload["title"]
    assert emails[0]["message_id"] == deliveries[0]["provider_message_id"]
    assert _outbox(isolated_outbox, "sms_outbox.jsonl") == []


def test_critical_notification_is_emailed_and_texted(client, auth, payload, isolated_outbox):
    response = client.post("/notifications", headers=auth("admin"), json={**payload, "severity_level": "Critical"})
    channels = [d["channel"] for d in response.get_json()["data"]["deliveries"]]
    assert channels == ["email", "sms"]
    assert _outbox(isolated_outbox, "sms_outbox.jsonl")[0]["to"] == "user:analyst"


def test_flaky_provider_succeeds_on_retry(client, auth, payload, monkeypatch):
    monkeypatch.setenv("MOCK_PROVIDER_MODE", "flaky")
    deliveries = client.post("/notifications", headers=auth("admin"), json=payload).get_json()["data"]["deliveries"]
    assert [(d["status"], d["attempts"]) for d in deliveries] == [("Sent", 2)]


def test_provider_outage_keeps_notification_and_records_failure(client, auth, payload, monkeypatch, audit_actions,
                                                                isolated_outbox):
    monkeypatch.setenv("MOCK_PROVIDER_MODE", "down")
    response = client.post("/notifications", headers=auth("admin"), json={**payload, "severity_level": "High"})
    body = response.get_json()
    assert response.status_code == 201  # the notification itself is not lost
    assert [(d["channel"], d["status"], d["attempts"]) for d in body["data"]["deliveries"]] == [
        ("email", "Failed", 3), ("sms", "Failed", 3)]
    assert "email Failed, sms Failed" in body["message"]
    assert "NOTIFICATION_DELIVERY_FAILED" in audit_actions()
    assert _outbox(isolated_outbox, "email_outbox.jsonl") == []


def test_retry_endpoint_delivers_after_outage(client, auth, payload, monkeypatch):
    monkeypatch.setenv("MOCK_PROVIDER_MODE", "down")
    nid = client.post("/notifications", headers=auth("admin"), json=payload).get_json()["data"]["notification_id"]
    monkeypatch.setenv("MOCK_PROVIDER_MODE", "ok")
    response = client.post(f"/notifications/{nid}/deliveries/retry", headers=auth("admin"))
    delivery = response.get_json()["data"][0]
    assert response.status_code == 200
    assert (delivery["status"], delivery["attempts"], delivery["last_error"]) == ("Sent", 4, None)
    again = client.post(f"/notifications/{nid}/deliveries/retry", headers=auth("admin")).get_json()
    assert again["message"] == "No failed deliveries to retry"


def test_deliveries_endpoint_permissions(client, auth, payload):
    nid = client.post("/notifications", headers=auth("admin"), json=payload).get_json()["data"]["notification_id"]
    assert client.get(f"/notifications/{nid}/deliveries", headers=auth("auditor")).status_code == 200
    assert client.get(f"/notifications/{nid}/deliveries", headers=auth("analyst")).status_code == 403
    assert client.post(f"/notifications/{nid}/deliveries/retry", headers=auth("auditor")).status_code == 403
    assert client.get("/notifications/999/deliveries", headers=auth("admin")).status_code == 404


def test_deleting_notification_deletes_its_deliveries(client, auth, payload, app):
    from database import get_db
    nid = client.post("/notifications", headers=auth("admin"), json=payload).get_json()["data"]["notification_id"]
    client.delete(f"/notifications/{nid}", headers=auth("admin"))
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM notification_deliveries").fetchone()[0] == 0
