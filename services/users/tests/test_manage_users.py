"""GET /users, GET /users/<username>, PUT /users/<id>, DELETE /users/<id>."""

import pytest

HUGE_ID = "99999999999999999999"


# --- GET /users ------------------------------------------------------------------------

@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_admins_and_auditors_list_all_users(client, headers_for, make_user, role):
    make_user()
    response = client.get("/users", headers=headers_for(role))
    users = response.get_json()["data"]
    assert response.status_code == 200
    assert len(users) == 5 and response.get_json()["message"] == "5 user(s) found"
    assert all("password_hash" not in user for user in users)
    assert [user["user_id"] for user in users] == sorted(user["user_id"] for user in users)


@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_other_roles_cannot_list_users(client, headers_for, audit_actions, role):
    response = client.get("/users", headers=headers_for(role))
    assert response.status_code == 403
    assert response.get_json()["message"] == "User does not have permission to perform this operation"
    assert audit_actions()[-1] == "PERMISSION_DENIED"


# --- GET /users/<username> ---------------------------------------------------------------

def test_employee_sees_only_their_own_record(client, headers_for):
    headers = headers_for("employee")
    own = client.get("/users/EMPLOYEE", headers=headers)            # usernames ignore case
    assert own.status_code == 200 and own.get_json()["data"]["username"] == "employee"
    assert client.get("/users/admin", headers=headers).status_code == 403


def test_unknown_username_gives_404(client, headers_for):
    response = client.get("/users/ghost", headers=headers_for("auditor"))
    assert response.status_code == 404
    assert response.get_json()["message"] == "User 'ghost' not found"


def test_details_list_what_the_role_may_do(client, headers_for):
    data = client.get("/users/auditor", headers=headers_for("admin")).get_json()["data"]
    assert data["permissions"] == ["GET /users", "GET /users/{username}"]     # only the Users service runs here
    admin = client.get("/users/admin", headers=headers_for("admin")).get_json()["data"]["permissions"]
    assert "DELETE /users/{user_id}" in admin and "PUT /users/{user_id}" in admin


# --- PUT /users/<id> --------------------------------------------------------------------

def test_employee_updates_their_own_profile(client, headers_for, seeded):
    response = client.put(f"/users/{seeded['employee']['user_id']}", headers=headers_for("employee"),
                          json={"full_name": "  New Name ", "email": "New@Example.com", "department": "HR"})
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert (data["full_name"], data["email"], data["department"]) == ("New Name", "new@example.com", "HR")


def test_employee_cannot_update_someone_else(client, headers_for, seeded):
    response = client.put(f"/users/{seeded['admin']['user_id']}", headers=headers_for("employee"),
                          json={"department": "HR"})
    assert response.status_code == 403


@pytest.mark.parametrize("field, value", [("role", "admin"), ("account_status", "Active")])
def test_employee_cannot_change_role_or_status(client, headers_for, seeded, field, value):
    response = client.put(f"/users/{seeded['employee']['user_id']}", headers=headers_for("employee"),
                          json={field: value})
    assert response.status_code == 403


def test_admin_changes_role_and_status(client, headers_for, make_user, audit_actions):
    bob = make_user("bob")
    admin = headers_for("admin")
    response = client.put(f"/users/{bob['user_id']}", headers=admin,
                          json={"role": "analyst", "account_status": "Inactive"})
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert (data["role"], data["account_status"]) == ("analyst", "Inactive")
    assert audit_actions()[-3:] == ["ROLE_CHANGED", "ACCOUNT_STATUS_CHANGED", "USER_UPDATED"]


@pytest.mark.parametrize("changes", [{"role": "employee"}, {"account_status": "Suspended"}])
def test_admin_cannot_change_their_own_role_or_status(client, headers_for, seeded, changes):
    response = client.put(f"/users/{seeded['admin']['user_id']}", headers=headers_for("admin"), json=changes)
    assert response.status_code == 400


def test_admin_may_resend_their_own_unchanged_role(client, headers_for, seeded):
    response = client.put(f"/users/{seeded['admin']['user_id']}", headers=headers_for("admin"),
                          json={"role": "admin", "department": "SOC"})
    assert response.status_code == 200


@pytest.mark.parametrize("body, status", [
    ({"email": "not-an-email"}, 400),
    ({"role": "king"}, 400),
    ({"account_status": "Deleted"}, 400),
    ({"username": "renamed"}, 400),            # usernames cannot be changed
    ({"full_name": ""}, 400),
    ({"department": "x" * 101}, 400),
    ({"email": "ADMIN@example.com"}, 409),     # someone else's email
])
def test_update_validation(client, headers_for, seeded, body, status):
    response = client.put(f"/users/{seeded['employee']['user_id']}", headers=headers_for("admin"), json=body)
    assert response.status_code == status


def test_keeping_your_own_email_is_not_a_conflict(client, headers_for, seeded):
    response = client.put(f"/users/{seeded['employee']['user_id']}", headers=headers_for("employee"),
                          json={"email": "Employee@Example.com"})
    assert response.status_code == 200


@pytest.mark.parametrize("user_id", ["123456", HUGE_ID])
def test_updating_a_missing_user_gives_404(client, headers_for, user_id):
    assert client.put(f"/users/{user_id}", headers=headers_for("admin"), json={"department": "x"}).status_code == 404


def test_update_needs_a_body(client, headers_for, seeded):
    response = client.put(f"/users/{seeded['employee']['user_id']}", headers=headers_for("admin"), json={})
    assert response.status_code == 400


# --- DELETE /users/<id> -----------------------------------------------------------------

def test_admin_deletes_a_user_and_the_logs_stay(client, app, headers_for, make_user, audit_actions):
    bob = make_user("bob")
    admin = headers_for("admin")
    response = client.delete(f"/users/{bob['user_id']}", headers=admin)
    assert response.status_code == 200
    assert response.get_json()["message"] == "User 'bob' deleted successfully"
    assert client.delete(f"/users/{bob['user_id']}", headers=admin).status_code == 404
    assert client.get("/users/bob", headers=admin).status_code == 404
    assert audit_actions()[-1] == "USER_DELETED"


def test_admin_cannot_delete_themselves(client, headers_for, seeded):
    response = client.delete(f"/users/{seeded['admin']['user_id']}", headers=headers_for("admin"))
    assert response.status_code == 400


@pytest.mark.parametrize("role", ["analyst", "employee", "auditor"])
def test_only_admins_delete_users(client, headers_for, make_user, role):
    bob = make_user("bob")
    assert client.delete(f"/users/{bob['user_id']}", headers=headers_for(role)).status_code == 403
    assert client.delete(f"/users/{bob['user_id']}").status_code == 401


@pytest.mark.parametrize("user_id", ["123456", HUGE_ID])
def test_deleting_a_missing_user_gives_404(client, headers_for, user_id):
    assert client.delete(f"/users/{user_id}", headers=headers_for("admin")).status_code == 404


# --- A change and its audit records are saved together ------------------------------

def _row(db_path, sql):
    import sqlite3
    with sqlite3.connect(str(db_path)) as other_process:
        return other_process.execute(sql).fetchall()


def test_update_and_its_audit_records_are_saved(client, db_path, headers_for, make_user):
    bob = make_user("bob")
    client.put(f"/users/{bob['user_id']}", headers=headers_for("admin"), json={"role": "auditor"})
    # read with another connection, as another service would
    assert _row(db_path, f"SELECT role FROM users WHERE user_id = {bob['user_id']}") == [("auditor",)]
    assert _row(db_path, "SELECT action FROM logs ORDER BY log_id DESC LIMIT 2") == [("USER_UPDATED",),
                                                                                    ("ROLE_CHANGED",)]


def test_a_change_is_not_saved_without_its_audit_record(client, db_path, headers_for, make_user, monkeypatch):
    bob = make_user("bob")
    logs_before = _row(db_path, "SELECT COUNT(*) FROM logs")

    def broken_log(*args, **kwargs):
        raise RuntimeError("audit storage failed")

    monkeypatch.setattr("services.users.routes.log_event", broken_log)
    response = client.put(f"/users/{bob['user_id']}", headers=headers_for("admin"), json={"role": "auditor"})
    assert response.status_code == 500
    assert _row(db_path, f"SELECT role FROM users WHERE user_id = {bob['user_id']}") == [("employee",)]
    assert _row(db_path, "SELECT COUNT(*) FROM logs") == logs_before


def test_registration_and_login_records_are_saved(client, db_path, registration):
    assert client.post("/users/register", json=registration).status_code == 201
    login = client.post("/users/login", json={"username": "nperson", "password": registration["password"]})
    assert login.status_code == 200
    assert _row(db_path, "SELECT last_login_date IS NOT NULL FROM users WHERE username = 'nperson'") == [(1,)]
    assert _row(db_path, "SELECT action FROM logs ORDER BY log_id DESC LIMIT 2") == [("LOGIN_SUCCESS",),
                                                                                    ("USER_CREATED",)]
