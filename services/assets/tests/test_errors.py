"""The error responses of the Assets service: 404, 405, 500 and 503 (400/401/403 are in the other files)."""

import sqlite3

import pytest

from services.assets.tests.conftest import build_app

ASSET = {"asset_name": "Lock Test", "asset_type": "Server", "ip_address": "10.0.0.99", "department": "IT",
         "owner_id": 1, "criticality_level": "Low"}


def test_unknown_route_gives_json_404(client, admin):
    response = client.get("/assets/1/history", headers=admin)
    assert response.status_code == 404 and response.get_json()["status"] == "error"


def test_other_services_are_not_served_here(client, admin):
    """The Assets container only serves the Assets API."""
    assert client.get("/users", headers=admin).status_code == 404
    assert client.get("/incidents", headers=admin).status_code == 404


def test_wrong_method_gives_405(client, admin):
    assert client.patch("/assets/1", headers=admin, json={}).status_code == 405


def test_unexpected_error_gives_500_without_details(db_path):
    response = build_app(db_path, ENABLE_FAULT_DEMO=True).test_client().get("/debug/fault")
    body = response.get_json()
    assert response.status_code == 500
    assert set(body) == {"status", "message", "error_id"} and body["message"] == "Internal server error"
    assert str(db_path) not in response.get_data(as_text=True)


@pytest.fixture
def locked_client(db_path, make_asset):
    """A client whose database is write-locked by another process (asset 1 exists)."""
    assert make_asset()["asset_id"] == 1
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN EXCLUSIVE")
    yield client
    blocker.rollback()
    blocker.close()


@pytest.mark.parametrize("method, path, body", [
    ("POST", "/assets", ASSET),
    ("PUT", "/assets/1", {"status": "Inactive"}),
    ("DELETE", "/assets/1", None),
])
def test_locked_database_gives_503(locked_client, admin, method, path, body):
    response = locked_client.open(path, method=method, headers=admin, json=body)
    assert response.status_code == 503
    assert response.get_json()["message"] == "The database is temporarily unavailable. Please try again later"


def test_reading_still_works_while_another_service_writes(db_path, admin, make_asset):
    """WAL mode: readers are not blocked by a writer in another container."""
    asset = make_asset()
    client = build_app(db_path, DATABASE_TIMEOUT=0.2).test_client()
    blocker = sqlite3.connect(str(db_path))
    blocker.execute("BEGIN IMMEDIATE")
    try:
        assert client.get(f"/assets/{asset['asset_id']}", headers=admin).status_code == 200
    finally:
        blocker.rollback()
        blocker.close()
