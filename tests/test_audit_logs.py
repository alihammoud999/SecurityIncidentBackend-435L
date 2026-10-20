"""Tests for Service 5: Security Audit Logging (Karim Zarzour)."""

import sqlite3

import pytest

from database import get_db, utc_now

# Seeded user ids (see seed.py): admin=1, analyst=2, employee=3, auditor=4.
ANALYST_ID, EMPLOYEE_ID = 2, 3

NEW_LOG = {"user_id": ANALYST_ID, "action": "MANUAL_REVIEW",
           "description": "Analyst reviewed firewall alerts for the finance subnet",
           "severity_level": "Information", "related_service": "incidents"}


@pytest.fixture
def admin(login):
    return login("admin")


def _actions(app):
    with app.app_context():
        return [row[0] for row in get_db().execute("SELECT action FROM logs ORDER BY log_id")]


def _insert_log(app, **values):
    """Insert a log directly (to control its timestamp) and return its id."""
    record = {"user_id": None, "username": None, "action": "TEST", "description": "test",
              "timestamp": utc_now(), "severity_level": "Information", "related_service": "users", **values}
    with app.app_context():
        db = get_db()
        cursor = db.execute(f"INSERT INTO logs ({', '.join(record)}) VALUES ({', '.join('?' * len(record))})",
                            list(record.values()))
        db.commit()
        return cursor.lastrowid


# --- Create Log Record -------------------------------------------------------

def test_create_log(client, admin, app):
    before = len(_actions(app))
    response = client.post("/logs", json={**NEW_LOG, "action": "manual_review"}, headers=admin)
    body = response.get_json()
    assert response.status_code == 201
    assert body["developed_by"] == "Karim Zarzour" and response.headers["X-Developed-By"] == "Karim Zarzour"
    data = body["data"]
    assert data["username"] == "analyst" and data["action"] == "MANUAL_REVIEW" and data["timestamp"]
    assert len(_actions(app)) == before + 1  # no duplicate automatic entry


@pytest.mark.parametrize("changes, status, message_part", [
    ({"severity_level": "Urgent"}, 400, "Invalid severity_level"),
    ({"related_service": "payroll"}, 400, "Invalid related_service"),
    ({"user_id": 999}, 404, "User with id 999 not found"),
    ({"user_id": "2"}, 400, "positive integer"),
    ({"action": "manual review"}, 400, "no spaces"),
    ({"description": " "}, 400, "Missing required field"),
    ({"timestamp": "2020-01-01"}, 400, "Unexpected field"),
])
def test_create_log_validation(client, admin, changes, status, message_part):
    response = client.post("/logs", json={**NEW_LOG, **changes}, headers=admin)
    body = response.get_json()
    assert response.status_code == status
    assert body["status"] == "error" and message_part in body["message"]
    assert body["developed_by"] == "Karim Zarzour"


def test_create_log_missing_fields(client, admin):
    response = client.post("/logs", json={"action": "X_Y"}, headers=admin)
    assert response.status_code == 400 and "user_id" in response.get_json()["message"]


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_admin_can_create_logs(client, login, role):
    assert client.post("/logs", json=NEW_LOG, headers=login(role)).status_code == 403


# --- Retrieve All / Specific --------------------------------------------------

def test_get_all_logs(client, login):
    for role in ("admin", "auditor"):
        response = client.get("/logs", headers=login(role))
        assert response.status_code == 200
        assert any(log["action"] == "LOGIN_SUCCESS" for log in response.get_json()["data"])
    for role in ("analyst", "employee"):
        assert client.get("/logs", headers=login(role)).status_code == 403
    assert client.get("/logs").status_code == 401


def test_get_specific_log(client, login, admin):
    log_id = client.post("/logs", json=NEW_LOG, headers=admin).get_json()["data"]["log_id"]
    response = client.get(f"/logs/{log_id}", headers=login("analyst"))
    assert response.status_code == 200 and response.get_json()["data"]["action"] == "MANUAL_REVIEW"
    missing = client.get("/logs/99999", headers=login("analyst"))
    assert missing.status_code == 404
    assert missing.get_json()["message"] == "Audit log with id 99999 not found"
    assert client.get(f"/logs/{log_id}", headers=login("employee")).status_code == 403


# --- Search Logs --------------------------------------------------------------

@pytest.fixture
def activity(client, login, admin, app):
    """A known set of log records: 3 logins, 1 failed login, 1 manual Warning log, 2 old logs."""
    client.post("/users/login", json={"username": "analyst", "password": "wrong"})
    login("analyst")
    client.post("/logs", json={**NEW_LOG, "user_id": EMPLOYEE_ID, "action": "LAPTOP_LOST",
                               "severity_level": "Warning", "related_service": "assets"}, headers=admin)
    _insert_log(app, action="OLD_EVENT", timestamp="2020-03-15T10:00:00Z")
    _insert_log(app, action="OLD_EVENT", timestamp="2020-03-16T10:00:00Z")


@pytest.mark.parametrize("query, expected", [
    ("action=login", {"LOGIN_SUCCESS", "LOGIN_FAILED"}),
    ("action=LOGIN_FAILED", {"LOGIN_FAILED"}),
    ("severity_level=Warning", {"LOGIN_FAILED", "LAPTOP_LOST"}),
    ("related_service=assets", {"LAPTOP_LOST"}),
    (f"user_id={EMPLOYEE_ID}", {"LAPTOP_LOST"}),
    ("username=analyst&severity_level=Information", {"LOGIN_SUCCESS"}),
    ("date=2020-03-15", {"OLD_EVENT"}),
    ("date_from=2020-01-01&date_to=2020-12-31", {"OLD_EVENT"}),
    ("date_from=2019-01-01&date_to=2019-12-31", set()),
])
def test_search_logs(client, login, activity, query, expected):
    response = client.get(f"/logs/search?{query}", headers=login("auditor"))
    assert response.status_code == 200
    assert {log["action"] for log in response.get_json()["data"]} == expected


def test_search_logs_by_date_counts_whole_day(client, login, activity):
    response = client.get("/logs/search?date=2020-03-15", headers=login("admin"))
    assert len(response.get_json()["data"]) == 1
    response = client.get("/logs/search?date_from=2020-03-15&date_to=2020-03-16", headers=login("admin"))
    assert len(response.get_json()["data"]) == 2
    today = utc_now()[:10]
    assert client.get(f"/logs/search?date={today}", headers=login("admin")).get_json()["data"]


@pytest.mark.parametrize("query", [
    "severity_level=Urgent", "related_service=payroll", "user_id=abc", "date=yesterday",
    "date=2020-01-01&date_from=2020-01-01", "date_from=2021-01-01&date_to=2020-01-01", "colour=red", "action=",
])
def test_search_logs_invalid(client, login, query):
    response = client.get(f"/logs/search?{query}", headers=login("analyst"))
    assert response.status_code == 400 and response.get_json()["status"] == "error"


def test_search_logs_permissions(client, login):
    assert client.get("/logs/search?action=LOGIN", headers=login("analyst")).status_code == 200
    assert client.get("/logs/search?action=LOGIN", headers=login("employee")).status_code == 403


# --- Delete Logs --------------------------------------------------------------

def test_delete_log(client, login, admin, app):
    log_id = client.post("/logs", json=NEW_LOG, headers=admin).get_json()["data"]["log_id"]
    for role in ("analyst", "auditor", "employee"):
        assert client.delete(f"/logs/{log_id}", headers=login(role)).status_code == 403
    response = client.delete(f"/logs/{log_id}", headers=admin)
    assert response.status_code == 200 and response.get_json()["data"]["log_id"] == log_id
    assert client.get(f"/logs/{log_id}", headers=admin).status_code == 404
    assert client.delete(f"/logs/{log_id}", headers=admin).status_code == 404
    with app.app_context():
        entry = get_db().execute("SELECT * FROM logs WHERE action = 'LOG_DELETED'").fetchall()
    assert len(entry) == 1 and f"#{log_id}" in entry[0]["description"]
    assert entry[0]["username"] == "admin" and entry[0]["severity_level"] == "Warning"


# --- Logs cannot be modified ----------------------------------------------------

@pytest.mark.parametrize("method", ["put", "patch"])
def test_logs_cannot_be_modified(client, admin, app, method):
    response = getattr(client, method)("/logs/1", json={"action": "TAMPERED"}, headers=admin)
    assert response.status_code == 405
    assert response.get_json() == {"status": "error", "message": "Audit logs cannot be modified after creation",
                                   "developed_by": "Karim Zarzour"}
    assert "LOG_MODIFICATION_BLOCKED" in _actions(app)
    assert "TAMPERED" not in _actions(app)
    with app.app_context(), pytest.raises(sqlite3.IntegrityError):
        get_db().execute("UPDATE logs SET action = 'TAMPERED' WHERE log_id = 1")


def test_modify_requires_login(client):
    assert client.put("/logs/1", json={"action": "X"}).status_code == 401


# --- Retrieve Logs By User ----------------------------------------------------

def test_logs_by_user(client, login, admin):
    login("analyst")
    client.post("/logs", json=NEW_LOG, headers=admin)
    response = client.get(f"/logs/user/{ANALYST_ID}", headers=login("auditor"))
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert {log["action"] for log in data} == {"LOGIN_SUCCESS", "MANUAL_REVIEW"}
    assert all(log["user_id"] == ANALYST_ID for log in data)


def test_logs_by_user_with_no_logs(client, admin):
    new_user = {"full_name": "Lina Haddad", "username": "lhaddad", "email": "lhaddad@example.com",
                "password": "Str0ng!Pass", "department": "Human Resources", "role": "employee"}
    user_id = client.post("/users/register", json=new_user, headers=admin).get_json()["data"]["user_id"]
    response = client.get(f"/logs/user/{user_id}", headers=admin)
    assert response.status_code == 200
    assert response.get_json()["data"] == []
    assert response.get_json()["message"] == "No log records found for user 'lhaddad'"


def test_logs_by_user_errors_and_permissions(client, login):
    assert client.get("/logs/user/999", headers=login("admin")).status_code == 404
    for role in ("analyst", "employee"):
        assert client.get(f"/logs/user/{ANALYST_ID}", headers=login(role)).status_code == 403
