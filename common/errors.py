"""Error classes and the handlers that turn them into consistent JSON responses.

Every error returned by any service has the format::

    {"status": "error", "message": "..."}

Inside a route, just ``raise`` one of the classes below and the handler
registered by :func:`register_error_handlers` builds the response.
"""

import sqlite3

from flask import g, jsonify
from werkzeug.exceptions import HTTPException


class APIError(Exception):
    """Base class for all errors returned to the client."""

    status_code = 400
    default_message = "Bad request"

    def __init__(self, message=None, status_code=None):
        super().__init__(message or self.default_message)
        self.message = message or self.default_message
        if status_code is not None:
            self.status_code = status_code

    def to_response(self):
        """Build the ``(json, status_code)`` response for this error."""
        return jsonify({"status": "error", "message": self.message}), self.status_code


class ValidationError(APIError):
    """Invalid, missing or unexpected input data (400)."""

    status_code = 400
    default_message = "Invalid input data"


class AuthenticationError(APIError):
    """Missing/invalid credentials or token (401)."""

    status_code = 401
    default_message = "Authentication is required"


class PermissionDenied(APIError):
    """Authenticated user lacks permission for the operation (403)."""

    status_code = 403
    default_message = "User does not have permission to perform this operation"


class NotFound(APIError):
    """Requested resource does not exist (404)."""

    status_code = 404
    default_message = "Resource not found"


class Conflict(APIError):
    """Resource already exists, e.g. duplicate username or threat indicator (409)."""

    status_code = 409
    default_message = "Resource already exists"


class ServiceUnavailable(APIError):
    """Another service could not be reached (503)."""

    status_code = 503
    default_message = "A required service is unavailable"


class NotImplementedYet(APIError):
    """Placeholder raised by routes that a team member has not implemented yet (501)."""

    status_code = 501

    def __init__(self, api_name="This API"):
        super().__init__(f"{api_name} is not implemented yet")


def _rollback_open_transaction():
    """Undo uncommitted database work from a request that failed."""
    db = g.get("db")
    if db is not None:
        db.rollback()


def register_error_handlers(app):
    """Attach the JSON error handlers to the Flask app.

    :param app: The Flask application
    :type app: flask.Flask
    """

    @app.errorhandler(APIError)
    def handle_api_error(error):
        _rollback_open_transaction()
        return error.to_response()

    @app.errorhandler(sqlite3.IntegrityError)
    def handle_integrity_error(error):
        # Last line of defence when a database constraint rejects a write, e.g. two
        # identical usernames registered at the same moment (UNIQUE constraint).
        _rollback_open_transaction()
        return jsonify({"status": "error", "message": "The request conflicts with existing data"}), 409

    @app.errorhandler(HTTPException)
    def handle_http_exception(error):
        # Unknown routes (404), wrong HTTP method (405), malformed JSON (400), ...
        return jsonify({"status": "error", "message": error.description}), error.code

    @app.errorhandler(Exception)
    def handle_unexpected_error(error):
        _rollback_open_transaction()
        app.logger.exception("Unhandled error")
        return jsonify({"status": "error", "message": "Internal server error"}), 500
