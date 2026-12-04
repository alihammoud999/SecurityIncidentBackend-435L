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


def test_user_details_include_role_permissions(client, login):
    data = client.get("/users/auditor", headers=login("admin")).get_json()["data"]
    assert data["role"] == "auditor"
    assert "GET /users" in data["permissions"] and "GET /logs/{log_id}" in data["permissions"]
    assert not any(p.startswith(("POST", "PUT", "DELETE")) for p in data["permissions"])  # auditor is read-only
    employee = client.get("/users/employee", headers=login("employee")).get_json()["data"]["permissions"]
    assert "POST /incidents" in employee and "DELETE /users/{user_id}" not in employee


def test_huge_ids_return_404_not_500(client, login):
    admin = login("admin")
    huge = "99999999999999999999"
    assert client.put(f"/users/{huge}", headers=admin, json={"department": "x"}).status_code == 404
    assert client.delete(f"/users/{huge}", headers=admin).status_code == 404


def test_password_maximum_length(client):
    response = client.post("/users/register", json={
        "full_name": "Long Password", "username": "longpw", "email": "longpw@example.com",
        "password": "Aa1!" * 40, "department": "IT", "role": "employee"})
    assert response.status_code == 400 and "at most 128" in response.get_json()["message"]


def test_database_constraint_violation_returns_409(app):
    import sqlite3

    @app.route("/raise-integrity-error")
    def raise_integrity_error():
        raise sqlite3.IntegrityError("UNIQUE constraint failed: users.username")

    response = app.test_client().get("/raise-integrity-error")
    assert response.status_code == 409
    assert response.get_json() == {"status": "error", "message": "The request conflicts with existing data"}


def test_user_created_log_names_the_acting_user(client, app, login):
    new_user = {"full_name": "New Person", "username": "nperson", "email": "nperson@example.com",
                "password": "Str0ng!Pass", "department": "Finance", "role": "employee"}
    assert client.post("/users/register", json=new_user).status_code == 201
    analyst = {**new_user, "username": "nanalyst", "email": "nanalyst@example.com", "role": "analyst"}
    assert client.post("/users/register", json=analyst, headers=login("admin")).status_code == 201
    employee = {**new_user, "username": "nemployee", "email": "nemployee@example.com"}
    assert client.post("/users/register", json=employee, headers=login("admin")).status_code == 201
    bad_token = {"Authorization": "Bearer not-a-token"}
    assert client.post("/users/register", json={**new_user, "username": "nbadtoken", "email": "nbad@example.com"}, headers=bad_token).status_code == 401
    with app.app_context():
        rows = get_db().execute("SELECT username, user_id FROM logs WHERE action = 'USER_CREATED' "
                                "ORDER BY log_id").fetchall()
    # self-registration is linked to the new account; accounts an admin creates (any role) to the admin
    assert [row[0] for row in rows] == ["nperson", "admin", "admin"]
    assert [row[1] for row in rows] == [_user_id(app, "nperson"), _user_id(app, "admin"), _user_id(app, "admin")]
