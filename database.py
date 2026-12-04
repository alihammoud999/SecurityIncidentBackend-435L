"""SQLite connection handling and a reusable :class:`Repository` base class.

Each service defines a small subclass of :class:`Repository` in its
``models.py`` that names its table and columns, and gets safe CRUD and search
methods for free. All queries use ``?`` placeholders, and column names are
checked against a whitelist, which prevents SQL injection.
"""

import sqlite3
from datetime import datetime, timezone

import click
from flask import current_app, g


def get_db():
    """Return the database connection for the current request (opened on first use).

    :return: Connection whose rows behave like dicts (``sqlite3.Row``)
    :rtype: sqlite3.Connection
    """
    if "db" not in g:
        # timeout: when another service (container) is writing, wait for its lock
        # instead of failing at once; after the timeout the request gets a 503.
        db = sqlite3.connect(current_app.config["DATABASE"],
                             timeout=current_app.config.get("DATABASE_TIMEOUT", 5))
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        g.db = db
    return g.db


def close_db(exception=None):
    """Close the request's database connection, if one was opened."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create all tables from ``schema.sql`` (existing tables are kept).

    Also switches the file to WAL mode, which lets several services (one per
    container) read while another one writes to the shared database file.
    """
    db = get_db()
    db.execute("PRAGMA journal_mode = WAL")
    with current_app.open_resource("schema.sql") as schema_file:
        db.executescript(schema_file.read().decode("utf-8"))
    db.commit()


def utc_now():
    """Return the current UTC time as an ISO-8601 string, e.g. ``2026-10-20T18:30:00Z``.

    :rtype: str
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def row_to_dict(row):
    """Convert a ``sqlite3.Row`` to a plain dict (``None`` stays ``None``)."""
    return dict(row) if row is not None else None


#: SQLite integers are 64-bit, so no record can have an id outside this range.
SQLITE_MAX_INT = 2 ** 63 - 1


def is_storable_id(record_id):
    """Return ``True`` if ``record_id`` could exist in the database.

    Larger numbers (e.g. ``/users/99999999999999999999``) would make SQLite raise
    an ``OverflowError``; such ids simply do not exist.
    """
    return isinstance(record_id, int) and -SQLITE_MAX_INT - 1 <= record_id <= SQLITE_MAX_INT


class Repository:
    """Generic data-access object for one table.

    Subclasses set three attributes::

        class AssetRepository(Repository):
            table = "assets"
            id_column = "asset_id"
            columns = ("asset_name", "asset_type", ...)   # every non-id column

    and can add their own methods for anything more specific.
    """

    table = None
    id_column = None
    columns = ()

    def _check_columns(self, names):
        """Reject column names that are not part of this table (SQL injection guard)."""
        allowed = set(self.columns) | {self.id_column}
        unknown = [name for name in names if name not in allowed]
        if unknown:
            raise ValueError(f"Unknown column(s) for {self.table}: {', '.join(unknown)}")

    @property
    def db(self):
        return get_db()

    def find_by_id(self, record_id):
        """Return one record as a dict, or ``None`` if it does not exist."""
        if not is_storable_id(record_id):
            return None
        row = self.db.execute(
            f"SELECT * FROM {self.table} WHERE {self.id_column} = ?", (record_id,)
        ).fetchone()
        return row_to_dict(row)

    def find_all(self):
        """Return every record, ordered by id."""
        rows = self.db.execute(f"SELECT * FROM {self.table} ORDER BY {self.id_column}").fetchall()
        return [dict(row) for row in rows]

    def find_one_where(self, **filters):
        """Return the first record whose columns equal the given values, or ``None``."""
        results = self.search(exact=filters)
        return results[0] if results else None

    def search(self, exact=None, partial=None, date_from=None, date_to=None, date_column=None):
        """Search records.

        :param exact: ``{column: value}`` pairs that must match exactly
        :type exact: dict
        :param partial: ``{column: text}`` pairs matched case-insensitively with ``LIKE %text%``
        :type partial: dict
        :param date_from: Keep records whose ``date_column`` is ``>=`` this ISO date
        :param date_to: Keep records whose ``date_column`` is ``<=`` this ISO date
        :param date_column: Column used by ``date_from`` / ``date_to``
        :return: List of matching records
        :rtype: list[dict]
        """
        exact = exact or {}
        partial = partial or {}
        self._check_columns(list(exact) + list(partial) + ([date_column] if date_column else []))

        conditions, params = [], []
        for column, value in exact.items():
            conditions.append(f"{column} = ?")
            params.append(value)
        for column, value in partial.items():
            conditions.append(f"{column} LIKE ? COLLATE NOCASE")
            params.append(f"%{value}%")
        if date_column and date_from:
            conditions.append(f"{date_column} >= ?")
            params.append(date_from)
        if date_column and date_to:
            conditions.append(f"{date_column} <= ?")
            params.append(date_to)

        query = f"SELECT * FROM {self.table}"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += f" ORDER BY {self.id_column}"
        return [dict(row) for row in self.db.execute(query, params).fetchall()]

    def insert(self, data, commit=True):
        """Insert a record and return it (with its new id).

        :param data: ``{column: value}`` for the new record
        :type data: dict
        :param commit: ``False`` leaves the change uncommitted, to save it in one transaction
            with other changes (call ``get_db().commit()`` afterwards); see :meth:`update`
        :rtype: dict
        """
        self._check_columns(data)
        names = ", ".join(data)
        placeholders = ", ".join("?" for _ in data)
        cursor = self.db.execute(
            f"INSERT INTO {self.table} ({names}) VALUES ({placeholders})", list(data.values())
        )
        if commit:
            self.db.commit()
        return self.find_by_id(cursor.lastrowid)

    def update(self, record_id, data, commit=True):
        """Update some columns of a record and return the updated record (``None`` if missing).

        :param record_id: Id of the record to update
        :param data: ``{column: new_value}``
        :type data: dict
        :param commit: ``False`` leaves the change uncommitted. Every commit waits for the disk,
            so saving a change and its audit log records in ONE commit is faster, and they are
            then saved together or not at all::

                users.update(user_id, changes, commit=False)
                log_event("USER_UPDATED", "...", commit=False)
                get_db().commit()
        :rtype: dict
        """
        if not is_storable_id(record_id):
            return None
        if not data:
            return self.find_by_id(record_id)
        self._check_columns(data)
        assignments = ", ".join(f"{column} = ?" for column in data)
        cursor = self.db.execute(
            f"UPDATE {self.table} SET {assignments} WHERE {self.id_column} = ?",
            [*data.values(), record_id],
        )
        if commit:
            self.db.commit()
        return self.find_by_id(record_id) if cursor.rowcount else None

    def delete(self, record_id, commit=True):
        """Delete a record (``commit=False``: see :meth:`update`).

        :return: ``True`` if a record was deleted, ``False`` if it did not exist
        :rtype: bool
        """
        if not is_storable_id(record_id):
            return False
        cursor = self.db.execute(f"DELETE FROM {self.table} WHERE {self.id_column} = ?", (record_id,))
        if commit:
            self.db.commit()
        return cursor.rowcount > 0

    def count(self, **filters):
        """Count records, optionally only those matching ``{column: value}``."""
        self._check_columns(filters)
        query = f"SELECT COUNT(*) FROM {self.table}"
        if filters:
            query += " WHERE " + " AND ".join(f"{column} = ?" for column in filters)
        return self.db.execute(query, list(filters.values())).fetchone()[0]


def create_indexes(app, sql_file):
    """Run a service's ``indexes.sql`` (``CREATE INDEX IF NOT EXISTS ...``) on the app's database.

    If the database cannot be written (read-only, locked), the service still starts:
    the queries only become slower, and the error is logged.
    """
    with app.app_context():
        try:
            with open(sql_file, encoding="utf-8") as sql:
                get_db().executescript(sql.read())
        except sqlite3.OperationalError as error:
            app.logger.error("Could not create the indexes in %s (%s); queries will be slower", sql_file, error)


def create_indexes_on_start(blueprint, sql_file):
    """Create a service's indexes once, when its blueprint is registered (the service starts).

    Usage in ``services/<service>/routes.py``::

        create_indexes_on_start(bp, os.path.join(os.path.dirname(__file__), "indexes.sql"))
    """
    blueprint.record_once(lambda state: create_indexes(state.app, sql_file))


def register_database(app):
    """Hook the database into the app: close connections, create tables, add CLI commands."""
    app.teardown_appcontext(close_db)

    with app.app_context():
        try:
            init_db()
        except sqlite3.OperationalError as error:
            # e.g. the data volume is missing or read-only: the service still starts,
            # and requests that need the database are answered with 503.
            app.logger.error("Database unavailable at startup (%s); requests will get 503", error)

    @app.cli.command("reset-db")
    def reset_db_command():
        """Drop every table and recreate the empty schema."""
        db = get_db()
        db.execute("PRAGMA foreign_keys = OFF")
        tables = [row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )]
        for table in tables:
            db.execute(f"DROP TABLE IF EXISTS {table}")
        db.commit()
        init_db()
        click.echo("Database reset.")

    @app.cli.command("seed-db")
    def seed_db_command():
        """Insert one test account per role."""
        from seed import seed_users
        for line in seed_users():
            click.echo(line)
