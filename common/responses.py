"""Helpers for reading requests and building success responses."""

from flask import jsonify, request

from common.errors import ValidationError


def get_json_body():
    """Return the request body as a dict, rejecting empty or non-JSON bodies.

    :return: The parsed JSON object
    :rtype: dict
    :raises ValidationError: If the body is missing, not JSON, or not an object
    """
    data = request.get_json(silent=True)
    if data is None:
        raise ValidationError("Request body must be valid JSON")
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a JSON object")
    if not data:
        raise ValidationError("Request body cannot be empty")
    return data


def success(data=None, message=None, status_code=200):
    """Build a consistent success response::

        {"status": "success", "message": "...", "data": ...}

    :param data: The payload to return (dict, list, ...)
    :param message: Optional human-readable message
    :type message: str
    :param status_code: HTTP status code (200, 201, ...)
    :type status_code: int
    :return: Flask response tuple
    """
    body = {"status": "success"}
    if message is not None:
        body["message"] = message
    if data is not None:
        body["data"] = data
    return jsonify(body), status_code
