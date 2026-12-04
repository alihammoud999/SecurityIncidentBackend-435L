"""Assignment notifications to the Notification service, through the circuit breaker.

The first part uses the fake Notification service; the last part makes real HTTP
calls to ``notification_stub`` (the same path as between two containers).
"""

import time

import pytest

from common.errors import APIError, ServiceUnavailable
from services.incidents.tests.notification_stub import notification_stub


@pytest.fixture
def assign(client, admin, make_incident, seeded):
    """``assign()`` -> the response data of assigning a new incident to the seeded analyst."""

    def _assign(headers=None):
        incident = make_incident(title="Ransomware on file server", severity="Critical")
        response = client.put(f"/incidents/{incident['incident_id']}/assign", headers=headers or admin,
                              json={"analyst_id": seeded["analyst"]["user_id"]})
        assert response.status_code == 200, response.get_json()      # an assignment never fails on a notification
        return response.get_json()["data"]

    return _assign


def test_the_analyst_is_notified(assign, notifications, seeded):
    data = assign()
    assert data["notification"] == "sent"
    path, body = notifications.sent[0]
    assert path == "/notifications"
    assert body == {"user_id": seeded["analyst"]["user_id"],
                    "title": f"Incident #{data['incident']['incident_id']} assigned to you",
                    "message": f"You have been assigned incident #{data['incident']['incident_id']} "
                               "'Ransomware on file server' (severity: Critical).",
                    "notification_type": "Incident Assignment", "severity_level": "Critical"}


def test_the_call_uses_the_notification_timeout(app, assign, notifications):
    app.config["NOTIFICATION_TIMEOUT_SECONDS"] = 1.5
    assign()
    assert notifications.timeouts == [1.5]


def test_the_assignment_is_saved_even_if_the_notification_fails(assign, notifications, query):
    notifications.error = ServiceUnavailable("Could not reach the service at /notifications")
    data = assign()
    assert data["notification"] == "not sent: Could not reach the service at /notifications"
    assert query("SELECT assigned_analyst_id FROM incidents WHERE incident_id = ?",
                 (data["incident"]["incident_id"],)) == [(data["incident"]["assigned_analyst_id"],)]


def test_after_3_failures_the_service_is_not_called(assign, notifications, audit_actions):
    notifications.error = ServiceUnavailable("down")
    for _ in range(3):
        assign()
    data = assign()
    assert notifications.calls == 3                                   # the 4th assignment did not call
    assert data["notification"].startswith("not sent: Notification service unavailable (circuit open")
    assert audit_actions().count("CIRCUIT_OPEN") == 1


def test_opening_the_circuit_is_in_the_audit_log(assign, notifications, query):
    notifications.error = APIError("Internal server error", 500)
    for _ in range(3):
        assign()
    rows = query("SELECT action, description, severity_level, related_service FROM logs"
                 " WHERE action LIKE 'CIRCUIT_%'")
    assert rows == [("CIRCUIT_OPEN", "Circuit to the Notification service changed from 'closed' to 'open' after "
                     "3 failed call(s); calls are skipped for 30 s", "Warning", "incidents")]


def test_the_circuit_closes_when_the_service_is_back(assign, notifications, breaker, clock, audit_actions):
    notifications.error = ServiceUnavailable("down")
    for _ in range(3):
        assign()
    notifications.error = None
    assert assign()["notification"].startswith("not sent")            # still open: not even tried
    clock.now += 30
    assert assign()["notification"] == "sent"                         # the trial call
    assert breaker.state == "closed" and notifications.calls == 4
    assert audit_actions()[-3:] == ["INCIDENT_ASSIGNED", "CIRCUIT_HALF_OPEN", "CIRCUIT_CLOSED"]
    assert audit_actions().count("CIRCUIT_OPEN") == 1


def test_a_refused_notification_does_not_open_the_circuit(assign, notifications, breaker):
    notifications.error = APIError("Invalid severity_level", 400)
    for _ in range(5):
        assert assign()["notification"] == "not sent: Invalid severity_level"
    assert breaker.state == "closed" and notifications.calls == 5


def test_the_threshold_comes_from_the_settings(app, assign, notifications, breaker):
    breaker.failure_threshold = 1
    notifications.error = ServiceUnavailable("down")
    assign()
    assert breaker.state == "open"


# --- GET /incidents/circuit-breaker ---------------------------------------------------------------

@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_admins_and_auditors_see_the_breaker(client, headers_for, role):
    response = client.get("/incidents/circuit-breaker", headers=headers_for(role))
    assert response.status_code == 200
    assert response.get_json()["data"] == {"service": "Notification", "state": "closed", "consecutive_failures": 0,
                                           "failure_threshold": 3, "reset_seconds": 30.0, "retry_after_seconds": 0}


def test_the_breaker_status_shows_an_open_circuit(client, admin, assign, notifications, breaker, clock):
    notifications.error = ServiceUnavailable("down")
    for _ in range(3):
        assign()
    clock.now += 10
    data = client.get("/incidents/circuit-breaker", headers=admin).get_json()["data"]
    assert data["state"] == "open" and data["consecutive_failures"] == 3 and data["retry_after_seconds"] == 20


@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_others_cannot_see_the_breaker(client, headers_for, role):
    assert client.get("/incidents/circuit-breaker", headers=headers_for(role)).status_code == 403


def test_the_breaker_status_needs_a_token(client):
    assert client.get("/incidents/circuit-breaker").status_code == 401


# --- Real HTTP calls -------------------------------------------------------------------------------

def test_a_real_notification_call(assign, http_notifications, admin):
    with notification_stub("ok") as stub:
        http_notifications(stub)
        assert assign()["notification"] == "sent"
    assert stub.received[0]["notification_type"] == "Incident Assignment"
    assert stub.tokens == [admin["Authorization"]]                     # the admin's token is forwarded


@pytest.mark.parametrize("mode, reason", [
    ("down", "Could not reach the service at /notifications"),
    ("error", "Notification service answered 500"),
])
def test_a_stopped_or_broken_service_opens_the_circuit(app, assign, http_notifications, mode, reason):
    with notification_stub(mode) as stub:
        http_notifications(stub)
        assert [assign()["notification"] for _ in range(3)] == [f"not sent: {reason}"] * 3
        assert "circuit open" in assign()["notification"]
    assert len(stub.received) == (3 if mode == "error" else 0)


def test_a_stuck_service_is_skipped_once_the_circuit_opens(app, assign, http_notifications):
    app.config["NOTIFICATION_TIMEOUT_SECONDS"] = 0.3
    with notification_stub("hang", hang_seconds=5) as stub:
        http_notifications(stub)
        for _ in range(3):
            start = time.perf_counter()
            assert assign()["notification"] == "not sent: Could not reach the service at /notifications"
            assert time.perf_counter() - start >= 0.3                 # waited for the timeout
        start = time.perf_counter()
        assert "circuit open" in assign()["notification"]
        assert time.perf_counter() - start < 0.3                      # answered at once
        assert len(stub.received) == 3


def test_a_real_trial_call_closes_the_circuit(app, assign, http_notifications, breaker, clock):
    with notification_stub("error") as stub:
        http_notifications(stub)
        for _ in range(3):
            assign()
        stub.mode = "ok"
        clock.now += 30
        assert assign()["notification"] == "sent" and breaker.state == "closed"
