"""Run Service 9 (Security Playbook and Response Automation) on its own, on port 5009.

Sprint 2 puts every service in its own container. This file builds a Flask app
that loads only this service's blueprint, plus the shared database, error
handlers, audit logging and ``X-Developed-By`` header from ``common/``.

Run it from the project root or from this folder::

    python services/playbooks/run.py      # http://127.0.0.1:5009

Environment variables: ``PORT`` (default 5009), ``HOST`` (default 127.0.0.1,
``0.0.0.0`` in Docker), ``SECRET_KEY``, ``DATABASE_PATH``, ``NOTIFICATIONS_URL``, ``INCIDENTS_URL``.
"""

import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from flask import Flask  # noqa: E402

from common.audit import register_audit_hooks  # noqa: E402
from common.auth import register_author_header  # noqa: E402
from common.errors import register_error_handlers  # noqa: E402
from common.responses import success  # noqa: E402
from config import Config  # noqa: E402
from database import get_db, register_database  # noqa: E402

SERVICE_NAME = "playbooks"
DEFAULT_PORT = 5009
SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))


def apply_service_sql(app):
    """Run this service's extra SQL files (own tables, indexes), which only use ``IF NOT EXISTS``."""
    with app.app_context():
        db = get_db()
        for name in ("tables.sql", "indexes.sql"):
            path = os.path.join(SERVICE_DIR, name)
            if os.path.exists(path):
                with open(path, encoding="utf-8") as sql_file:
                    db.executescript(sql_file.read())
        db.commit()


def create_service_app(config_class=Config, **overrides):
    """Build a Flask app that serves only the Security Playbook and Response Automation service.

    :param config_class: Configuration class to load
    :param overrides: Individual config values to override (used by the tests)
    :rtype: flask.Flask
    """
    from services.playbooks.routes import bp

    # root_path = project root, so register_database() finds schema.sql there.
    app = Flask(SERVICE_NAME, root_path=ROOT)
    app.config.from_object(config_class)
    app.config.update(overrides)
    app.json.sort_keys = False

    register_database(app)          # opens the shared SQLite file and creates missing tables
    apply_service_sql(app)
    register_error_handlers(app)
    register_audit_hooks(app)
    register_author_header(app)
    app.register_blueprint(bp)

    @app.route("/", methods=["GET"])
    def health():
        """Health check used by Docker and Postman."""
        return success({"service": SERVICE_NAME, "port": int(os.environ.get("PORT", DEFAULT_PORT))},
                       "Security Playbook and Response Automation service is running")

    return app


if __name__ == "__main__":
    create_service_app().run(host=os.environ.get("HOST", "127.0.0.1"),
                             port=int(os.environ.get("PORT", DEFAULT_PORT)),
                             debug=False, threaded=True)
