"""DELETE /logs/<id>, and audit logs can never be modified (405, trigger, repository)."""

import sqlite3

import pytest

from database import get_db
from services.audit_logs.models import LogRepository


def test_admin_deletes_a_log_and_the_deletion_is_logged(client, admin, sample_logs, audit_actions):
    target = sample_logs[1]
    response = client.delete(f"/logs/{target['log_id']}", headers=admin)
    assert response.status_code == 200 and response.get_json()["data"] == target
    actions = audit_actions()
    assert actions[-1] == "LOG_DELETED" and len(actions) == len(sample_logs)   # one removed, one added
    assert client.get(f"/logs/{target['log_id']}", headers=admin).status_code == 404


def test_delete_unknown_log_gives_404(client, admin):
    assert client.delete("/logs/777", headers=admin).status_code == 404


@pytest.mark.parametrize("user", ["auditor", "analyst", "employee"])
def test_only_admins_delete_logs(client, headers_for, sample_logs, user):
    assert client.delete(f"/logs/{sample_logs[0]['log_id']}", headers=headers_for(user)).status_code == 403


@pytest.mark.parametrize("method", ["put", "patch"])
def test_modifying_a_log_gives_405_and_is_recorded(client, admin, sample_logs, audit_actions, method):
    log_id = sample_logs[0]["log_id"]
    response = getattr(client, method)(f"/logs/{log_id}", json={"action": "TAMPERED"}, headers=admin)
    assert response.status_code == 405 and "cannot be modified" in response.get_json()["message"]
    assert audit_actions()[-1] == "LOG_MODIFICATION_BLOCKED"
    assert client.get(f"/logs/{log_id}", headers=admin).get_json()["data"]["action"] == "LOGIN_SUCCESS"


def test_modifying_without_a_token_gives_401(client, sample_logs):
    assert client.put(f"/logs/{sample_logs[0]['log_id']}", json={"action": "X"}).status_code == 401


def test_repository_refuses_updates(app, sample_logs):
    with app.app_context(), pytest.raises(PermissionError, match="cannot be modified"):
        LogRepository().update(sample_logs[0]["log_id"], {"action": "X"})


def test_database_trigger_blocks_raw_updates(app, sample_logs):
    with app.app_context():
        with pytest.raises(sqlite3.IntegrityError, match="cannot be modified"):
            get_db().execute("UPDATE logs SET description = 'edited' WHERE log_id = ?", (sample_logs[0]["log_id"],))


def test_deleting_a_user_keeps_their_logs_with_the_username(app, seeded, sample_logs):
    with app.app_context():
        db = get_db()
        db.execute("DELETE FROM users WHERE username = 'analyst'")
        db.commit()
        rows = db.execute("SELECT user_id, username FROM logs WHERE action = 'LOGIN_FAILED'").fetchall()
    assert [tuple(row) for row in rows] == [(None, "analyst"), (None, "analyst")]


def test_find_by_user_and_unknown_columns(app, seeded, sample_logs):
    with app.app_context():
        repo = LogRepository()
        assert len(repo.find_by_user(seeded["admin"]["user_id"])) == 3
        assert repo.find_by_user(9999) == []
        with pytest.raises(ValueError):
            repo.search(exact={"password_hash": "x"})
