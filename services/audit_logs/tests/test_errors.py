"""Error responses of the Audit Logs service: 404, 405, 500 and 503 (400/401/403 are in the other files)."""

import sqlite3

from services.audit_logs.tests.conftest import build_app


def test_unknown_route_gives_json_404(client, admin):
    response = client.get("/logs/export", headers=admin)
    assert response.status_code == 404 and response.get_json()["status"] == "error"


def test_other_services_are_not_served_here(client, admin):
    assert client.get("/threats", headers=admin).status_code == 404


def test_wrong_method_on_collection_gives_405(client, admin):
    assert client.delete("/logs", headers=admin).status_code == 405


def test_unexpected_error_gives_500_without_details(db_path):
    response = build_app(db_path, ENABLE_FAULT_DEMO=True).test_client().get("/debug/fault")
    assert response.status_code == 500
    assert set(response.get_json()) == {"status", "message", "error_id"}
    assert str(db_path) not in response.get_data(as_text=True)


def test_locked_database_gives_503(db_path, headers_for, log_body):
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    headers = headers_for("admin")
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN EXCLUSIVE")
    try:
        response = client.post("/logs", json=log_body, headers=headers)
    finally:
        blocker.rollback()
        blocker.close()
    assert response.status_code == 503
    assert "temporarily unavailable" in response.get_json()["message"]
    assert client.post("/logs", json=log_body, headers=headers).status_code == 201    # recovers


def test_read_only_database_gives_503(db_path, headers_for, log_body, monkeypatch):
    import database
    client = build_app(db_path).test_client()
    headers = headers_for("admin")
    real_connect = sqlite3.connect
    monkeypatch.setattr(database.sqlite3, "connect",
                        lambda path, **kw: real_connect(f"file:{path}?mode=ro", uri=True, **kw))
    assert client.post("/logs", json=log_body, headers=headers).status_code == 503
