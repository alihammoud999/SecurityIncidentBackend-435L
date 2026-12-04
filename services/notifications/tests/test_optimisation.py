"""Req 4 optimisation checks: the service creates its indexes when it starts."""

from database import get_db


def test_service_indexes_are_created_on_startup(app):
    with app.app_context():
        names = {row[0] for row in get_db().execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert {"idx_notifications_user_status", "idx_deliveries_notification"} <= names
