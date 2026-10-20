"""Service 1: Users and Identity Management.

Manages user accounts, authentication and roles.
Register and login are implemented because every other service depends on them.
"""

from flask import Blueprint, request

from common.audit import log_event
from common.auth import authenticate, author, create_token, deny, hash_password, require_roles, verify_password
from common.constants import AccountStatus, LogSeverity, Role
from common.errors import AuthenticationError, Conflict, NotImplementedYet
from common.responses import get_json_body, success
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice,
                               validate_email, validate_password, validate_username)
from database import utc_now
from services.users.models import UserRepository

bp = Blueprint("users", __name__)
users = UserRepository()


@bp.route("/users/register", methods=["POST"])
@author("Ali Hammoud")
def register_user():
    """User Registration.

    Anyone may register a Regular Employee account. Creating an account with any
    other role requires a Security Administrator token.

    Request body: ``full_name, username, email, password, department, role``
    Responses: ``201`` created, ``400`` validation error, ``401``/``403`` role not allowed,
    ``409`` duplicate username or email.
    """
    data = get_json_body()
    fields = ("full_name", "username", "email", "password", "department", "role")
    reject_unknown_fields(data, fields)
    require_fields(data, fields)

    full_name = clean_string(data["full_name"], "full_name", max_length=100)
    username = validate_username(data["username"])
    email = validate_email(data["email"])
    password = validate_password(data["password"])
    department = clean_string(data["department"], "department", max_length=100)
    role = validate_choice(data["role"], "role", Role.ALL)

    if role != Role.EMPLOYEE:
        if not request.headers.get("Authorization"):
            deny(f"Only a Security Administrator can create accounts with role '{role}'")
        if authenticate()["role"] != Role.ADMIN:
            deny(f"Only a Security Administrator can create accounts with role '{role}'")

    if users.find_by_username(username):
        raise Conflict(f"Username '{username}' is already taken")
    if users.find_by_email(email):
        raise Conflict(f"Email '{email}' is already registered")

    user = users.insert({
        "full_name": full_name,
        "username": username,
        "email": email,
        "password_hash": hash_password(password),
        "department": department,
        "role": role,
        "account_status": AccountStatus.ACTIVE,
        "created_date": utc_now(),
    })
    log_event("USER_CREATED", f"User '{username}' created with role '{role}'")
    return success(UserRepository.to_public(user), "User registered successfully", 201)


@bp.route("/users/login", methods=["POST"])
@author("Ali Hammoud")
def login():
    """User Login.

    Request body: ``username`` (username or email) and ``password``.
    Returns a JWT to send as ``Authorization: Bearer <token>`` on protected APIs.
    Responses: ``200`` success, ``400`` validation error, ``401`` wrong credentials
    or inactive/suspended account.
    """
    data = get_json_body()
    reject_unknown_fields(data, ("username", "password"))
    require_fields(data, ("username", "password"))
    identifier = clean_string(data["username"], "username", max_length=254)
    password = data["password"]

    user = users.find_by_email(identifier) if "@" in identifier else users.find_by_username(identifier)
    if user is None or not isinstance(password, str) or not verify_password(user["password_hash"], password):
        log_event("LOGIN_FAILED", f"Failed login attempt for '{identifier}'",
                  severity=LogSeverity.WARNING, user=user)
        raise AuthenticationError("Invalid username or password")

    if user["account_status"] != AccountStatus.ACTIVE:
        log_event("LOGIN_FAILED", f"Login blocked: account '{user['username']}' is {user['account_status']}",
                  severity=LogSeverity.WARNING, user=user)
        raise AuthenticationError(f"Account is {user['account_status'].lower()}")

    user = users.update(user["user_id"], {"last_login_date": utc_now()})
    log_event("LOGIN_SUCCESS", f"User '{user['username']}' logged in", user=user)
    return success({
        "token": create_token(user),
        "token_type": "Bearer",
        "user": UserRepository.to_public(user),
    }, "Login successful")


# ---------------------------------------------------------------------------
# TODO (Service 1 owner): implement the routes below and put your full name in @author.
# ---------------------------------------------------------------------------

@bp.route("/users/<int:user_id>", methods=["PUT"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.EMPLOYEE)
def update_user(user_id):
    """Update User Information (full_name, email, department).

    Admin: any user. Regular employee: only their own account
    -> use ``ensure_self_or_roles(user_id, Role.ADMIN)``.
    """
    raise NotImplementedYet("Update User Information")


@bp.route("/users/<int:user_id>", methods=["DELETE"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def delete_user(user_id):
    """Delete User. Remember ``log_event("USER_DELETED", ...)``."""
    raise NotImplementedYet("Delete User")


@bp.route("/users", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_all_users():
    """Retrieve All Users (never return ``password_hash``: use ``UserRepository.to_public``)."""
    raise NotImplementedYet("Retrieve All Users")


@bp.route("/users/<username>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR, Role.EMPLOYEE)
def get_user_by_username(username):
    """Retrieve User By Username. Regular employee: only their own username."""
    raise NotImplementedYet("Retrieve User By Username")
