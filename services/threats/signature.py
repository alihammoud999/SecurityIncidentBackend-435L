"""Adds the developer's name to the JSON body of every response of a blueprint.

``@author`` (in ``common/auth.py``) already sends the name in the
``X-Developed-By`` header; this also puts it in the body, so it is visible in
the Postman Body tab::

    {"status": "success", "message": "...", "developed_by": "Karim Zarzour", "data": ...}

Used by the services developed by Karim Zarzour (4, 5 and 6).

Sprint 2 optimization (Req 4): profiling the Reports workload showed this hook
decoding and re-encoding EVERY response body just to add one field: 16 % of the
Reports time, because the bodies are full record lists (5,000 logs, 2,000 threats).
Success responses built by ``common.responses.success`` always start with
``{"status":...,"message":...,"data":``, so the field is now inserted right before
``"data"`` in the encoded bytes; only that short head is parsed, to check it. Any
other body (errors, no ``data``) is small and still goes through the full parse.
"""

import json

from flask import current_app

DEVELOPER = "Karim Zarzour"

#: Where ``"data"`` starts in a body encoded by Flask's ``jsonify`` (compact, outside debug mode).
DATA_MARKER = b',"data":'


def _insert_before_data(raw, full_name):
    """Return ``raw`` with ``"developed_by"`` inserted before ``"data"``, or ``None`` if not possible.

    The marker cannot appear inside a JSON string before it (quotes in strings are escaped
    as ``\\"``), and the head is parsed to make sure it is exactly the status and message.
    """
    position = raw.find(DATA_MARKER)
    if position <= 0 or not raw.startswith(b'{"status":'):
        return None
    try:
        head = json.loads(raw[:position] + b"}")
    except ValueError:
        return None
    if not isinstance(head, dict) or not set(head) <= {"status", "message"}:
        return None
    return raw[:position] + b',"developed_by":' + json.dumps(full_name).encode() + raw[position:]


def sign_responses(blueprint, full_name=DEVELOPER):
    """Register an ``after_request`` hook on ``blueprint`` that adds ``developed_by`` to JSON bodies.

    Runs for success and error responses of the blueprint's routes (including
    401/403 rejections), because Flask calls blueprint hooks after the error
    handlers have built the response.

    :param blueprint: The service blueprint
    :type blueprint: flask.Blueprint
    :param full_name: Name to put in the ``developed_by`` field
    :type full_name: str
    """

    @blueprint.after_request
    def add_developer_to_body(response):
        if not response.is_json or response.is_streamed:
            return response
        signed = _insert_before_data(response.get_data(), full_name)
        if signed is not None:
            response.set_data(signed)
            return response
        body = response.get_json(silent=True)
        if isinstance(body, dict) and "developed_by" not in body:
            signed_body = {key: body[key] for key in ("status", "message") if key in body}
            signed_body["developed_by"] = full_name
            signed_body.update({key: value for key, value in body.items() if key not in signed_body})
            response.set_data(current_app.json.dumps(signed_body) + "\n")
        return response
