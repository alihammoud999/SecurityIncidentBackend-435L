"""Sprint 2 optimization: the log searches use indexes instead of reading the whole table."""

import sqlite3

import pytest

from database import get_db
from services.audit_logs.tests.conftest import build_app


def plan(app, query, params):
    with app.app_context():
        return " ".join(row[3] for row in get_db().execute("EXPLAIN QUERY PLAN " + query, params))


def test_indexes_exist_after_start(app):
    with app.app_context():
        names = {row[0] for row in get_db().execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert {"idx_logs_user_id", "idx_logs_username", "idx_logs_timestamp"} <= names


@pytest.mark.parametrize("where, params, index", [
    ("user_id = ?", (3,), "idx_logs_user_id"),
    ("username = ? AND action LIKE ? COLLATE NOCASE", ("analyst", "%LOGIN%"), "idx_logs_username"),
    ("timestamp >= ? AND timestamp <= ?", ("2026-12-01", "2026-12-02"), "idx_logs_timestamp"),
])
def test_searches_use_an_index(app, where, params, index):
    query_plan = plan(app, f"SELECT * FROM logs WHERE {where} ORDER BY log_id", params)
    assert index in query_plan and "SCAN logs" not in query_plan


def test_results_are_unchanged_and_in_id_order(client, admin, seeded, sample_logs):
    data = client.get(f"/logs/search?user_id={seeded['admin']['user_id']}", headers=admin).get_json()["data"]
    assert [log["log_id"] for log in data] == sorted(log["log_id"] for log in data)
    assert [log["action"] for log in data] == ["LOGIN_SUCCESS", "THREAT_ADDED", "LOG_DELETED"]


def test_service_starts_even_if_indexes_cannot_be_created(db_path, monkeypatch, caplog):
    import database

    def read_only(*args, **kwargs):
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(database, "get_db", read_only)
    monkeypatch.setattr(database, "init_db", lambda: None)
    client = build_app(db_path).test_client()
    assert "Could not create the indexes" in caplog.text
    monkeypatch.undo()
    assert client.get("/").status_code == 200
