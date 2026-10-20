"""Authentication (password hashing + JWT tokens) and role-based access control.

How a protected request is checked:

1. The client sends ``Authorization: Bearer <token>`` (the token comes from ``POST /users/login``).
2. :func:`authenticate` verifies the token signature/expiry, loads the user from the
   database and makes sure the account is still ``Active``.
3. :func:`require_roles` checks the user's role against the roles allowed for the route.
4. Any failure is rejected (401/403) and recorded in the audit logs.

Usage in a route::

    @bp.route("/assets", methods=["POST"])
    @author("Full Student Name")
    @require_roles(Role.ADMIN)
    def add_asset():
        user = current_user()   # {"user_id", "username", "role", ...}
"""

import re
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import current_app, g, request
from werkzeug.security import check_password_hash, generate_password_hash

from common.audit import log_event
from common.constants import AccountStatus, LogSeverity
from common.errors import AuthenticationError, PermissionDenied
from database import get_db, row_to_dict

TOKEN_ALGORITHM = "HS256"


# --- Passwords ---------------------------------------------------------------

def hash_password(password):
    """Hash a password (salted scrypt, via Werkzeug). Plain text is never stored."""
    return generate_password_hash(password)


def verify_password(password_hash, password):
    """Return ``True`` if ``password`` matches the stored hash."""
    return check_password_hash(password_hash, password)


# --- Tokens ------------------------------------------------------------------

def create_token(user):
    """Create a signed JWT for a user.

    :param user: The user record (needs ``user_id``, ``username``, ``role``)
    :type user: dict
    :return: The encoded token
    :rtype: str
    """
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["user_id"]),
        "username": user["username"],
        "role": user["role"],
        "iat": now,
        "exp": now + timedelta(minutes=current_app.config["TOKEN_EXPIRY_MINUTES"]),
    }
    return jwt.encode(payload, current_app.config["SECRET_KEY"], algorithm=TOKEN_ALGORITHM)


def _read_bearer_token():
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def authenticate():
    """Identify the user making the request and store it in ``g.current_user``.

    :return: The authenticated user (without the password hash)
    :rtype: dict
    :raises AuthenticationError: If the token is missing/invalid/expired or the account is not active
    """
    if g.get("current_user"):
        return g.current_user

    token = _read_bearer_token()
    if token is None:
        _reject_authentication("Missing authentication token. Log in and send 'Authorization: Bearer <token>'")
    try:
        payload = jwt.decode(token, current_app.config["SECRET_KEY"], algorithms=[TOKEN_ALGORITHM])
    except jwt.ExpiredSignatureError:
        _reject_authentication("Authentication token has expired. Please log in again")
    except jwt.InvalidTokenError:
        _reject_authentication("Invalid authentication token")

    row = get_db().execute(
        "SELECT user_id, full_name, username, email, department, role, account_status"
        " FROM users WHERE user_id = ?",
        (int(payload["sub"]),),
    ).fetchone()
    user = row_to_dict(row)
    if user is None:
        _reject_authentication("User account no longer exists")
    if user["account_status"] != AccountStatus.ACTIVE:
        _reject_authentication(f"User account is {user['account_status'].lower()}", user)

    g.current_user = user
    return user


def _reject_authentication(message, user=None):
    log_event("UNAUTHENTICATED_ACCESS",
              f"{request.method} {request.path} rejected: {message}",
              severity=LogSeverity.WARNING, user=user)
    raise AuthenticationError(message)


def current_user():
    """Return the logged-in user for this request (call after :func:`login_required`)."""
    return g.get("current_user")


# --- Authorization -----------------------------------------------------------

def deny(reason="User does not have permission to perform this operation"):
    """Record a permission violation in the audit logs and reject the request (403)."""
    user = g.get("current_user")
    who = f"{user['username']} (role: {user['role']})" if user else "anonymous user"
    log_event("PERMISSION_DENIED",
              f"{who} tried {request.method} {request.path}: {reason}",
              severity=LogSeverity.WARNING)
    raise PermissionDenied(reason)


def login_required(view):
    """Decorator: the route needs any authenticated user."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        authenticate()
        return view(*args, **kwargs)

    return wrapped


def require_roles(*roles):
    """Decorator: the route needs an authenticated user whose role is in ``roles``.

    :param roles: Allowed roles, e.g. ``Role.ADMIN, Role.AUDITOR``
    """

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = authenticate()
            if user["role"] not in roles:
                deny()
            return view(*args, **kwargs)

        wrapped.allowed_roles = roles
        return wrapped

    return decorator


def permissions_for_role(role):
    """List the protected APIs a role may call, e.g. ``"DELETE /assets/{asset_id}"``.

    Built from the roles given to :func:`require_roles` on every route, so it always
    matches what is enforced. Some routes further limit non-admin roles to their own
    records (see each route's description). Public APIs (register, login) are not listed.

    :param role: One of :class:`~common.constants.Role`
    :rtype: list[str]
    """
    permissions = []
    for rule in current_app.url_map.iter_rules():
        view = current_app.view_functions[rule.endpoint]
        if role in getattr(view, "allowed_roles", ()):
            path = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", rule.rule)
            permissions.extend((path, method) for method in rule.methods - {"HEAD", "OPTIONS"})
    return [f"{method} {path}" for path, method in sorted(permissions)]


def ensure_self_or_roles(owner_user_id, *roles):
    """For "own data" rules: allow the request if the logged-in user owns the
    resource (``owner_user_id``) or has one of ``roles``; otherwise :func:`deny`.

    Example (regular users may only update themselves, admins anyone)::

        ensure_self_or_roles(user_id, Role.ADMIN)
    """
    user = current_user()
    if user["user_id"] != owner_user_id and user["role"] not in roles:
        deny("You can only access your own records")


# --- Authorship --------------------------------------------------------------

def author(full_name):
    """Decorator: record which student developed a route.

    The name is returned in the ``X-Developed-By`` response header of every
    response from that route (also error responses), so it appears in Postman
    screenshots.

    :param full_name: Full name of the student who implemented the route
    :type full_name: str
    """

    def decorator(view):
        view.developed_by = full_name
        return view

    return decorator


def register_author_header(app):
    """Add the ``X-Developed-By`` header using the name set by :func:`author`."""

    @app.after_request
    def add_author_header(response):
        view = app.view_functions.get(request.endpoint) if request.endpoint else None
        name = getattr(view, "developed_by", None)
        if name:
            response.headers["X-Developed-By"] = name
        return response
