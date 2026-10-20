"""Security Incident Detection and Response Management System - backend entry point.

Run the server::

    python app.py

Other commands::

    flask --app app seed-db     # create one test account per role
    flask --app app reset-db    # delete all data and recreate the tables
    flask --app app routes      # list every API route
"""

from flask import Flask

from common.audit import register_audit_hooks
from common.auth import register_author_header
from common.errors import register_error_handlers
from common.responses import success
from config import Config
from database import register_database
from services import SERVICE_BLUEPRINTS, register_services


def create_app(config_class=Config, **overrides):
    """Build and configure the Flask application.

    :param config_class: Configuration class to load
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
    register_services(app)

    @app.route("/", methods=["GET"])
    def index():
        """Health check: confirms the server is running and lists the services."""
        return success({"services": [blueprint.name for blueprint in SERVICE_BLUEPRINTS]},
                       "Security Incident Detection and Response Management System is running")

    return app


if __name__ == "__main__":
    # threaded=True lets a service call another service on the same server (ServiceClient).
    create_app().run(host="127.0.0.1", port=5000, debug=True, threaded=True)
