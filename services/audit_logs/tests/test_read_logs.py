"""GET /logs, GET /logs/<id>, GET /logs/user/<user_id> and GET /logs/search."""

import pytest


@pytest.mark.parametrize("user, status", [("admin", 200), ("auditor", 200), ("analyst", 403), ("employee", 403)])
def test_who_can_list_all_logs(client, headers_for, sample_logs, user, status):
    assert client.get("/logs", headers=headers_for(user)).status_code == status


def test_list_returns_every_log_oldest_first(client, admin, sample_logs):
    data = client.get("/logs", headers=admin).get_json()["data"]
    assert [log["log_id"] for log in data] == [log["log_id"] for log in sample_logs]


@pytest.mark.parametrize("user, status", [("admin", 200), ("auditor", 200), ("analyst", 200), ("employee", 403)])
def test_who_can_read_one_log(client, headers_for, sample_logs, user, status):
    assert client.get(f"/logs/{sample_logs[0]['log_id']}", headers=headers_for(user)).status_code == status


def test_get_one_log(client, admin, sample_logs):
    assert client.get(f"/logs/{sample_logs[2]['log_id']}", headers=admin).get_json()["data"] == sample_logs[2]


@pytest.mark.parametrize("log_id", ["9999", "0", "99999999999999999999999"])
def test_unknown_log_gives_404(client, admin, log_id):
    assert client.get(f"/logs/{log_id}", headers=admin).status_code == 404


def test_logs_by_user(client, admin, seeded, sample_logs):
    response = client.get(f"/logs/user/{seeded['analyst']['user_id']}", headers=admin)
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert [log["action"] for log in data] == ["LOGIN_FAILED", "LOGIN_FAILED"]


def test_logs_by_user_without_logs_is_an_empty_list(client, admin, seeded, sample_logs):
    body = client.get(f"/logs/user/{seeded['auditor']['user_id']}", headers=admin).get_json()
    assert body["data"] == [] and "No log records" in body["message"]


@pytest.mark.parametrize("user_id", ["4242", "99999999999999999999"])
def test_logs_by_unknown_user_gives_404(client, admin, user_id):
    assert client.get(f"/logs/user/{user_id}", headers=admin).status_code == 404


def test_logs_by_user_forbidden_for_analysts(client, headers_for, seeded):
    assert client.get(f"/logs/user/{seeded['admin']['user_id']}", headers=headers_for("analyst")).status_code == 403


def _actions(client, headers, query):
    response = client.get(f"/logs/search?{query}", headers=headers)
    assert response.status_code == 200, response.get_json()
    return [log["action"] for log in response.get_json()["data"]]


@pytest.mark.parametrize("query, expected", [
    ("action=login", ["LOGIN_SUCCESS", "LOGIN_FAILED", "LOGIN_FAILED"]),
    ("action=LOGIN_FAILED&username=analyst", ["LOGIN_FAILED", "LOGIN_FAILED"]),
    ("severity_level=Critical", ["LOG_DELETED"]),
    ("related_service=threats", ["THREAT_ADDED"]),
    ("related_service=audit_logs", ["LOG_DELETED"]),
    ("date=2026-12-02", ["THREAT_ADDED", "LOGIN_FAILED"]),          # 23:59:59 is still that day
    ("date=2026-12-03", ["PERMISSION_DENIED", "LOG_DELETED"]),      # 00:00:00 starts the day
    ("date_from=2026-12-02", ["THREAT_ADDED", "LOGIN_FAILED", "PERMISSION_DENIED", "LOG_DELETED"]),
    ("date_to=2026-12-01", ["LOGIN_SUCCESS", "LOGIN_FAILED"]),
    ("date_from=2026-12-01T09:00:00Z&date_to=2026-12-02T12:00:00Z", ["LOGIN_FAILED", "THREAT_ADDED"]),
    ("date=2025-01-01", []),
])
def test_search(client, admin, sample_logs, query, expected):
    assert _actions(client, admin, query) == expected


def test_search_by_user_id(client, admin, seeded, sample_logs):
    assert _actions(client, admin, f"user_id={seeded['employee']['user_id']}") == ["PERMISSION_DENIED"]


def test_search_date_with_timezone_offset(client, admin, sample_logs):
    # 2026-12-02T13:00:00+02:00 is 11:00 UTC: the THREAT_ADDED log is the first one from then on
    assert _actions(client, admin, "date_from=2026-12-02T13:00:00%2B02:00&date_to=2026-12-02T13:00:00%2B02:00") \
        == ["THREAT_ADDED"]


@pytest.mark.parametrize("query", [
    "level=High", "user_id=abc", "user_id=0", "user_id=-3", "date=yesterday", "date=2026-13-01",
    "date=2026-12-01&date_from=2026-12-01", "date_from=2026-12-03&date_to=2026-12-01",
    "severity_level=Low", "related_service=payroll", "username=" + "u" * 31, "action=",
])
def test_bad_search_gives_400(client, admin, query):
    assert client.get(f"/logs/search?{query}", headers=admin).status_code == 400


def test_employee_cannot_search(client, headers_for):
    assert client.get("/logs/search?action=LOGIN", headers=headers_for("employee")).status_code == 403
