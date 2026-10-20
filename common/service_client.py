"""HTTP client used by one service to call another service's REST API.

The project requires services to communicate through API calls. Use this
client instead of reading another service's tables directly, e.g. in the
Reports service::

    users = ServiceClient().get("/users")            # forwards the caller's token
    incidents = ServiceClient().get("/incidents")

The caller's ``Authorization`` header is forwarded, so the called service
applies its own permission checks to the same user.

Note: the Flask test client cannot receive real HTTP calls, so code using
this client must be tested with the server running (``python app.py``).
"""

import requests
from flask import current_app, request

from common.errors import APIError, ServiceUnavailable


class ServiceClient:
    """Small wrapper around :mod:`requests` that returns the ``data`` of a success response."""

    def __init__(self, base_url=None, timeout=5):
        self.base_url = (base_url or current_app.config["SERVICE_BASE_URL"]).rstrip("/")
        self.timeout = timeout

    def _headers(self):
        headers = {"Accept": "application/json"}
        token = request.headers.get("Authorization") if request else None
        if token:
            headers["Authorization"] = token
        return headers

    def call(self, method, path, json=None, params=None):
        """Call another service.

        :param method: ``"GET"``, ``"POST"``, ``"PUT"`` or ``"DELETE"``
        :param path: Path of the API, e.g. ``"/incidents"``
        :param json: Optional request body
        :param params: Optional query-string parameters
        :return: The ``data`` field of the response (or the whole body if it has none)
        :raises ServiceUnavailable: If the service cannot be reached
        :raises APIError: With the other service's status/message if it returned an error
        """
        try:
            response = requests.request(
                method, f"{self.base_url}{path}", json=json, params=params,
                headers=self._headers(), timeout=self.timeout,
            )
        except requests.RequestException:
            raise ServiceUnavailable(f"Could not reach the service at {path}")

        try:
            body = response.json()
        except ValueError:
            body = {}
        if response.status_code >= 400:
            raise APIError(body.get("message", f"Call to {path} failed"), response.status_code)
        return body.get("data", body)

    def get(self, path, params=None):
        return self.call("GET", path, params=params)

    def post(self, path, json=None):
        return self.call("POST", path, json=json)

    def put(self, path, json=None):
        return self.call("PUT", path, json=json)

    def delete(self, path):
        return self.call("DELETE", path)
