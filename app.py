"""Security Incident Detection and Response Management System - backend entry point.

Run all 9 services together (one server on port 5000)::

    python app.py

Run one service alone on its own port (see ``serve.py`` and ``docker-compose.yml``)::

    python serve.py users        # http://127.0.0.1:5001

Other commands::

    flask --app app seed-db     # create one test account per role
    flask --app app reset-db    # delete all data and recreate the tables
    flask --app app routes      # list every API route
"""

from flask import Flask

from common.audit import register_audit_hooks
from common.auth import register_author_header
from common.errors import register_error_handlers, register_fault_demo
from common.responses import success
from config import Config
from database import register_database
from services import register_services


def create_app(config_class=Config, services=None, **overrides):
    """Build and configure the Flask application.

    :param config_class: Configuration class to load
    :param services: Names of the services to load, e.g. ``["users"]`` (default: the ``SERVICES``
        setting, which is the container's own service when ``SERVICE_NAME`` is set, otherwise all 9)
    :type services: list[str]
    :param overrides: Individual config values to override (used by the tests)
    :return: The configured application
    :rtype: flask.Flask
    """
    app = Flask(__name__)
    app.config.from_object(config_class)
    app.config.update(overrides)
    app.json.sort_keys = False

    register_database(app)
    register_error_handlers(app)
    register_audit_hooks(app)
    register_author_header(app)
    loaded = register_services(app, services if services is not None else app.config.get("SERVICES"))
    app.config["LOADED_SERVICES"] = loaded
    register_fault_demo(app)

    @app.route("/", methods=["GET"])
    def index():
        """Confirms the server is running and lists the services it serves."""
        return success({"services": loaded},
                       "Security Incident Detection and Response Management System is running")

    return app


if __name__ == "__main__":
    # threaded=True lets a service call another service on the same server (ServiceClient).
    create_app().run(host="127.0.0.1", port=5000, debug=True, threaded=True)
