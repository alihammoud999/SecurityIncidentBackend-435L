"""Enhancement: Database Indexing (indexes.sql). The queries must use the indexes."""

import os
import re
import sqlite3

import pytest

import database
from services.assets.models import INDEXES_FILE
from services.assets.tests.conftest import build_app


def plan(app, sql):
    with app.app_context():
        return " / ".join(row["detail"] for row in database.get_db().execute("EXPLAIN QUERY PLAN " + sql))


def test_every_index_in_the_file_exists(app, query):
    with open(INDEXES_FILE, encoding="utf-8") as sql:
        expected = set(re.findall(r"CREATE INDEX IF NOT EXISTS (\w+)", sql.read()))
    existing = {row[0] for row in query("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert len(expected) == 4 and expected <= existing


@pytest.mark.parametrize("sql, index", [
    ("SELECT incident_id FROM incidents WHERE asset_id = 1", "idx_incidents_asset_id"),
    ("SELECT vulnerability_id FROM vulnerabilities WHERE affected_asset_id = 1",
     "idx_vulnerabilities_affected_asset_id"),
    ("SELECT asset_id FROM assets WHERE owner_id = 1", "idx_assets_owner_id"),
    ("SELECT * FROM assets WHERE asset_type = 'Server' AND criticality_level = 'High'", "idx_assets_type_criticality"),
])
def test_queries_use_the_indexes(app, sql, index):
    assert f"INDEX {index}" in plan(app, sql)


def test_partial_text_search_cannot_use_an_index(app):
    """LIKE '%text%' always reads every asset: a known limitation, not something an index fixes."""
    assert plan(app, "SELECT * FROM assets WHERE department LIKE '%IT%'").startswith("SCAN assets")


def test_indexes_are_created_on_an_existing_database(tmp_path):
    """A database made before Sprint II (no indexes) gets them when the service starts."""
    path = tmp_path / "old.db"
    schema_file = os.path.join(os.path.dirname(database.__file__), "schema.sql")
    with open(schema_file, encoding="utf-8") as schema, sqlite3.connect(str(path)) as old:
        old.executescript(schema.read())
    app = build_app(path)
    assert "idx_incidents_asset_id" in plan(app, "SELECT 1 FROM incidents WHERE asset_id = 1")


def test_service_starts_even_if_the_indexes_cannot_be_created(db_path, monkeypatch, caplog):
    def read_only_database():
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(database, "get_db", read_only_database)
    monkeypatch.setattr(database, "init_db", lambda: None)
    client = build_app(db_path).test_client()
    assert "Could not create the indexes" in caplog.text
    monkeypatch.undo()
    assert client.get("/").status_code == 200
