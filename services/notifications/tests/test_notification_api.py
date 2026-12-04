"""API tests of Service 8: Notification and Alert Management (Taha Ramadan, Sprint 2)."""

import pytest

from common.errors import ValidationError
from common.validators import validate_choice, validate_positive_int
from common.constants import NotificationType
from services.notifications.tests.conftest import ADMIN_ID, ANALYST_ID, AUDITOR_ID, EMPLOYEE_ID

BIG_ID = 99999999999999999999


def _create(client, headers, body):
    return client.post("/notifications", headers=headers, json=body)


# --- Validators used by the service (pytest.raises) -------------------------

@pytest.mark.parametrize("value", [0, -1, True, "5", 5.0, None, 2 ** 63])
def test_user_id_must_be_a_positive_storable_integer(value):
    with pytest.raises(ValidationError):
        validate_positive_int(value, "user_id")


@pytest.mark.parametrize("value", ["Spam", "security alert", "", None])
def test_notification_type_must_be_a_known_value(value):
    with pytest.raises(ValidationError):
        validate_choice(value, "notification_type", NotificationType.ALL)


# --- Create -----------------------------------------------------------------

def test_admin_creates_unread_notification(client, auth, payload, audit_actions):
    response = _create(client, auth("admin"), payload)
    data = response.get_json()["data"]
    assert response.status_code == 201
    assert data["status"] == "Unread" and data["read_date"] is None and data["user_id"] == ANALYST_ID
    assert response.headers["X-Developed-By"] == "Taha Ramadan"
    assert "NOTIFICATION_CREATED" in audit_actions()


@pytest.mark.parametrize("field", ["user_id", "title", "message", "notification_type", "severity_level"])
def test_each_required_field_is_enforced(client, auth, payload, field):
    body = {key: value for key, value in payload.items() if key != field}
    response = _create(client, auth("admin"), body)
    assert response.status_code == 400 and field in response.get_json()["message"]


@pytest.mark.parametrize("changes, message", [
    ({"title": "t" * 151}, "150"),
    ({"message": "m" * 1001}, "1000"),
    ({"notification_type": "Spam"}, "notification_type"),
    ({"severity_level": "Urgent"}, "severity_level"),
    ({"user_id": -3}, "positive integer"),
    ({"status": "Read"}, "Unexpected field"),
    ({"title": "bad\x00title"}, "title"),
])
def test_invalid_input_returns_400(client, auth, payload, changes, message):
    response = _create(client, auth("admin"), {**payload, **changes})
    assert response.status_code == 400 and message in response.get_json()["message"]


def test_longest_allowed_title_and_message(client, auth, payload):
    response = _create(client, auth("admin"), {**payload, "title": "t" * 150, "message": "m" * 1000})
    assert response.status_code == 201


def test_malformed_json_returns_400(client, auth):
    response = client.post("/notifications", headers={**auth("admin"), "Content-Type": "application/json"},
                           data="{'single quotes': 1}")
    assert response.status_code == 400


@pytest.mark.parametrize("user_id", [999, BIG_ID - 1])
def test_unknown_recipient_returns_404(client, auth, payload, user_id):
    response = _create(client, auth("admin"), {**payload, "user_id": min(user_id, 2 ** 63 - 1)})
    assert response.status_code == 404


@pytest.mark.parametrize("role", ["analyst", "employee", "auditor"])
def test_only_admin_creates(client, auth, payload, role):
    assert _create(client, auth(role), payload).status_code == 403


# --- Retrieve ---------------------------------------------------------------

def test_user_sees_own_notifications_with_unread_count(client, auth, make_notification):
    make_notification(ANALYST_ID)
    make_notification(ANALYST_ID, status="Read")
    make_notification(EMPLOYEE_ID)
    response = client.get(f"/notifications/user/{ANALYST_ID}", headers=auth("analyst"))
    assert response.status_code == 200
    assert len(response.get_json()["data"]) == 2
    assert response.get_json()["message"] == "2 notification(s) found, 1 unread"


def test_user_with_no_notifications_gets_empty_list(client, auth):
    body = client.get(f"/notifications/user/{EMPLOYEE_ID}", headers=auth("employee")).get_json()
    assert body["data"] == []


@pytest.mark.parametrize("role, status", [("employee", 403), ("analyst", 403), ("admin", 200), ("auditor", 200)])
def test_reading_someone_elses_list(client, auth, role, status):
    other = AUDITOR_ID if role != "auditor" else ADMIN_ID
    assert client.get(f"/notifications/user/{other}", headers=auth(role)).status_code == status


def test_list_of_unknown_user_returns_404(client, auth):
    assert client.get("/notifications/user/777", headers=auth("admin")).status_code == 404


def test_get_one_own_and_foreign(client, auth, make_notification):
    own = make_notification(EMPLOYEE_ID)["notification_id"]
    foreign = make_notification(ANALYST_ID)["notification_id"]
    assert client.get(f"/notifications/{own}", headers=auth("employee")).status_code == 200
    assert client.get(f"/notifications/{foreign}", headers=auth("employee")).status_code == 403


@pytest.mark.parametrize("notification_id", [404, BIG_ID])
def test_get_missing_or_huge_id_returns_404(client, auth, notification_id):
    assert client.get(f"/notifications/{notification_id}", headers=auth("admin")).status_code == 404


# --- Mark as read -----------------------------------------------------------

def test_mark_as_read_sets_date_once(client, auth, make_notification):
    nid = make_notification(EMPLOYEE_ID)["notification_id"]
    first = client.put(f"/notifications/{nid}/read", headers=auth("employee")).get_json()["data"]
    assert first["status"] == "Read" and first["read_date"]
    again = client.put(f"/notifications/{nid}/read", headers=auth("employee"))
    assert again.status_code == 200 and "already marked" in again.get_json()["message"]
    assert again.get_json()["data"]["read_date"] == first["read_date"]


def test_cannot_mark_someone_elses(client, auth, make_notification):
    nid = make_notification(ANALYST_ID)["notification_id"]
    assert client.put(f"/notifications/{nid}/read", headers=auth("employee")).status_code == 403


def test_auditor_is_read_only(client, auth, make_notification):
    nid = make_notification(AUDITOR_ID)["notification_id"]
    assert client.put(f"/notifications/{nid}/read", headers=auth("auditor")).status_code == 403


# --- Search and delete ------------------------------------------------------

@pytest.mark.parametrize("query, count", [
    ("status=Unread", 2), ("severity_level=High", 1), ("notification_type=Threat Alert", 1),
    (f"user_id={ANALYST_ID}&status=Read", 1), (f"user_id={EMPLOYEE_ID}", 0),
])
def test_admin_search(client, auth, make_notification, query, count):
    make_notification(ANALYST_ID)
    make_notification(ANALYST_ID, status="Read")
    make_notification(ADMIN_ID, severity="High", notification_type="Threat Alert")
    response = client.get(f"/notifications/search?{query}", headers=auth("admin"))
    assert response.status_code == 200 and len(response.get_json()["data"]) == count


def test_analyst_search_is_limited_to_own(client, auth, make_notification):
    make_notification(ANALYST_ID)
    make_notification(ADMIN_ID)
    response = client.get("/notifications/search", headers=auth("analyst"))
    assert [n["user_id"] for n in response.get_json()["data"]] == [ANALYST_ID]
    assert client.get(f"/notifications/search?user_id={ADMIN_ID}", headers=auth("analyst")).status_code == 403


@pytest.mark.parametrize("query", ["status=Archived", "user_id=abc", "user_id=0", "priority=1"])
def test_search_rejects_bad_filters(client, auth, query):
    assert client.get(f"/notifications/search?{query}", headers=auth("admin")).status_code == 400


def test_delete(client, auth, make_notification, audit_actions):
    nid = make_notification(EMPLOYEE_ID)["notification_id"]
    assert client.delete(f"/notifications/{nid}", headers=auth("employee")).status_code == 403
    assert client.delete(f"/notifications/{nid}", headers=auth("admin")).status_code == 200
    assert client.delete(f"/notifications/{nid}", headers=auth("admin")).status_code == 404
    assert "NOTIFICATION_DELETED" in audit_actions()
