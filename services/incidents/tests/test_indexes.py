"""Enhancement: Database Indexing (indexes.sql). The queries must use the indexes."""

import os
import re
import sqlite3

import pytest

import database
from services.incidents.models import INDEXES_FILE
from services.incidents.tests.conftest import build_app


def plan(app, sql):
    with app.app_context():
        return " / ".join(row["detail"] for row in database.get_db().execute("EXPLAIN QUERY PLAN " + sql))


def test_every_index_in_the_file_exists(app, query):
    with open(INDEXES_FILE, encoding="utf-8") as sql:
        expected = set(re.findall(r"CREATE INDEX IF NOT EXISTS (\w+)", sql.read()))
    existing = {row[0] for row in query("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert len(expected) == 4 and expected <= existing


@pytest.mark.parametrize("sql, index", [
    ("SELECT * FROM investigation_notes WHERE incident_id = 1 ORDER BY note_id", "idx_investigation_notes_incident_id"),
    ("SELECT incident_id FROM incidents WHERE reporter_id = 1", "idx_incidents_reporter_id"),
    ("SELECT incident_id FROM incidents WHERE assigned_analyst_id = 1", "idx_incidents_assigned_analyst_id"),
    ("SELECT note_id FROM investigation_notes WHERE analyst_id = 1", "idx_investigation_notes_analyst_id"),
])
def test_queries_use_the_indexes(app, sql, index):
    assert f"INDEX {index}" in plan(app, sql)


def test_the_notes_of_an_incident_need_no_sorting(app):
    """note_id is part of every index entry, so the notes come out already in order."""
    assert "TEMP B-TREE" not in plan(app, "SELECT * FROM investigation_notes WHERE incident_id = 1 ORDER BY note_id")


def test_indexes_are_created_on_an_existing_database(tmp_path):
    """A database made before Sprint II (no indexes) gets them when the service starts."""
    path = tmp_path / "old.db"
    schema_file = os.path.join(os.path.dirname(database.__file__), "schema.sql")
    with open(schema_file, encoding="utf-8") as schema, sqlite3.connect(str(path)) as old:
        old.executescript(schema.read())
    app = build_app(path)
    assert "idx_investigation_notes_incident_id" in plan(app, "SELECT 1 FROM investigation_notes WHERE incident_id = 1")


def test_service_starts_even_if_the_indexes_cannot_be_created(db_path, monkeypatch, caplog):
    def read_only_database():
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(database, "get_db", read_only_database)
    monkeypatch.setattr(database, "init_db", lambda: None)
    client = build_app(db_path).test_client()
    assert "Could not create the indexes" in caplog.text
    monkeypatch.undo()
    assert client.get("/").status_code == 200
