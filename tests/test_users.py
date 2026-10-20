"""Tests for Service 1: Users and Identity Management."""

from database import get_db


def _user_id(app, username):
    with app.app_context():
        return get_db().execute("SELECT user_id FROM users WHERE username = ?", (username,)).fetchone()[0]


def _actions(app):
    with app.app_context():
        return [row[0] for row in get_db().execute("SELECT action FROM logs")]


def test_get_all_users(client, login):
    for role in ("admin", "auditor"):
        response = client.get("/users", headers=login(role))
        users = response.get_json()["data"]
        assert response.status_code == 200 and len(users) == 4
        assert all("password_hash" not in user for user in users)
    assert client.get("/users", headers=login("analyst")).status_code == 403
    assert client.get("/users", headers=login("employee")).status_code == 403


def test_get_user_by_username(client, login):
    response = client.get("/users/analyst", headers=login("auditor"))
    assert response.status_code == 200 and response.get_json()["data"]["role"] == "analyst"
    assert client.get("/users/ghost", headers=login("admin")).status_code == 404
    employee = login("employee")
    assert client.get("/users/employee", headers=employee).status_code == 200
    assert client.get("/users/admin", headers=employee).status_code == 403
    assert client.get("/users/admin", headers=login("analyst")).status_code == 403


def test_employee_updates_own_profile_only(client, app, login):
    employee_id = _user_id(app, "employee")
    headers = login("employee")
    response = client.put(f"/users/{employee_id}", headers=headers,
                          json={"full_name": "New Name", "department": "HR", "email": "New@Example.com"})
    body = response.get_json()["data"]
    assert response.status_code == 200
    assert (body["full_name"], body["department"], body["email"]) == ("New Name", "HR", "new@example.com")
    assert client.put(f"/users/{_user_id(app, 'admin')}", headers=headers, json={"department": "x"}).status_code == 403
    assert client.put(f"/users/{employee_id}", headers=headers, json={"role": "admin"}).status_code == 403


def test_admin_updates_role_and_status(client, app, login):
    admin = login("admin")
    analyst_id = _user_id(app, "analyst")
    response = client.put(f"/users/{analyst_id}", headers=admin, json={"role": "auditor"})
    assert response.status_code == 200 and response.get_json()["data"]["role"] == "auditor"
    response = client.put(f"/users/{analyst_id}", headers=admin, json={"account_status": "Suspended"})
    assert response.get_json()["data"]["account_status"] == "Suspended"
    assert client.post("/users/login", json={"username": "analyst", "password": "Passw0rd!"}).status_code == 401
    assert {"ROLE_CHANGED", "ACCOUNT_STATUS_CHANGED"} <= set(_actions(app))


def test_update_user_validation(client, app, login):
    admin = login("admin")
    admin_id = _user_id(app, "admin")
    employee_id = _user_id(app, "employee")
    assert client.put(f"/users/{employee_id}", headers=admin, json={"email": "bad"}).status_code == 400
    assert client.put(f"/users/{employee_id}", headers=admin, json={"role": "king"}).status_code == 400
    assert client.put(f"/users/{employee_id}", headers=admin, json={"username": "x"}).status_code == 400
    assert client.put(f"/users/{employee_id}", headers=admin, json={"email": "admin@example.com"}).status_code == 409
    assert client.put(f"/users/{admin_id}", headers=admin, json={"role": "employee"}).status_code == 400
    assert client.put("/users/999", headers=admin, json={"department": "x"}).status_code == 404


def test_delete_user(client, app, login):
    employee_id = _user_id(app, "employee")
    assert client.delete(f"/users/{employee_id}", headers=login("analyst")).status_code == 403
    assert client.delete(f"/users/{employee_id}", headers=login("auditor")).status_code == 403
    admin = login("admin")
    assert client.delete(f"/users/{_user_id(app, 'admin')}", headers=admin).status_code == 400
    assert client.delete(f"/users/{employee_id}", headers=admin).status_code == 200
    assert client.delete(f"/users/{employee_id}", headers=admin).status_code == 404
    assert client.get("/users/employee", headers=admin).status_code == 404
    assert "USER_DELETED" in _actions(app)
