"""Adds the developer's name to the JSON body of every response of a blueprint.

``@author`` (in ``common/auth.py``) already sends the name in the
``X-Developed-By`` header; this also puts it in the body, so it is visible in
the Postman Body tab::

    {"status": "success", "message": "...", "developed_by": "Karim Zarzour", "data": ...}

Used by the services developed by Karim Zarzour (4, 5 and 6).
"""

from flask import current_app

DEVELOPER = "Karim Zarzour"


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
        body = response.get_json(silent=True) if response.is_json else None
        if isinstance(body, dict) and "developed_by" not in body:
            signed = {key: body[key] for key in ("status", "message") if key in body}
            signed["developed_by"] = full_name
            signed.update({key: value for key, value in body.items() if key not in signed})
            response.set_data(current_app.json.dumps(signed) + "\n")
        return response
