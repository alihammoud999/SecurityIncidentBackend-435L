"""Service 1: Users and Identity Management.

Manages user accounts, authentication and roles.
"""

from flask import Blueprint, current_app, request

from common.audit import log_event
from common.auth import (authenticate, author, create_token, current_user, deny, ensure_self_or_roles,
                         hash_password, permissions_for_role, require_roles, verify_password)
from common.constants import AccountStatus, LogSeverity, Role
from common.errors import AuthenticationError, Conflict, NotFound, ValidationError
from common.responses import get_json_body, success
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice,
                               validate_email, validate_password, validate_username)
from database import create_indexes_on_start, get_db, utc_now
from services.users.models import INDEXES_FILE, UserRepository
from services.users.rate_limit import TooManyLoginAttempts, limiter_for

bp = Blueprint("users", __name__)
users = UserRepository()

# Each change below is saved together with its audit log record(s) in ONE commit
# (commit=False, then get_db().commit()): every commit waits for the disk, and a
# change is never saved without its audit record (or the other way round).

create_indexes_on_start(bp, INDEXES_FILE)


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

    if request.headers.get("Authorization"):
        authenticate()  # a token that is sent must be valid; it identifies who is creating the account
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
    }, commit=False)
    # An account created by a logged-in administrator is logged under that administrator;
    # a self-registration (no token) is logged under the new account, since that person performed it.
    log_event("USER_CREATED", f"User '{username}' created with role '{role}'", user=current_user() or user,
              commit=False)
    get_db().commit()
    return success(UserRepository.to_public(user), "User registered successfully", 201)


@bp.route("/users/login", methods=["POST"])
@author("Ali Hammoud")
def login():
    """User Login.

    Request body: ``username`` (username or email) and ``password``.
    Returns a JWT to send as ``Authorization: Bearer <token>`` on protected APIs.
    Responses: ``200`` success, ``400`` validation error, ``401`` wrong credentials
    or inactive/suspended account, ``429`` too many attempts (see ``rate_limit.py``).
    """
    data = get_json_body()
    reject_unknown_fields(data, ("username", "password"))
    require_fields(data, ("username", "password"))
    identifier = clean_string(data["username"], "username", max_length=254)
    password = data["password"]

    limiter = limiter_for(current_app)
    client_ip = request.remote_addr or "unknown"
    if limiter is not None:
        try:
            limiter.check(client_ip, identifier)
        except TooManyLoginAttempts as error:
            log_event("LOGIN_RATE_LIMITED", f"Login for '{identifier}' from {client_ip} blocked "
                                            f"for {error.retry_after}s (too many attempts)",
                      severity=LogSeverity.WARNING)
            raise

    user = users.find_by_email(identifier) if "@" in identifier else users.find_by_username(identifier)
    if user is None or not isinstance(password, str) or not verify_password(user["password_hash"], password):
        if limiter is not None:
            limiter.record_failure(client_ip, identifier)
        log_event("LOGIN_FAILED", f"Failed login attempt for '{identifier}'",
                  severity=LogSeverity.WARNING, user=user)
        raise AuthenticationError("Invalid username or password")
    if limiter is not None:
        limiter.record_success(client_ip, identifier)

    if user["account_status"] != AccountStatus.ACTIVE:
        log_event("LOGIN_FAILED", f"Login blocked: account '{user['username']}' is {user['account_status']}",
                  severity=LogSeverity.WARNING, user=user)
        raise AuthenticationError(f"Account is {user['account_status'].lower()}")

    user = users.update(user["user_id"], {"last_login_date": utc_now()}, commit=False)
    log_event("LOGIN_SUCCESS", f"User '{user['username']}' logged in", user=user, commit=False)
    get_db().commit()
    return success({
        "token": create_token(user),
        "token_type": "Bearer",
        "user": UserRepository.to_public(user),
    }, "Login successful")


@bp.route("/users/<int:user_id>", methods=["PUT"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.EMPLOYEE)
def update_user(user_id):
    """Update User Information.

    Request body (any of): ``full_name, email, department``.
    A Security Administrator can update any user and can also change ``role``
    (assign / update a role; to remove a privileged role, set it back to ``employee``)
    and ``account_status`` (Active / Inactive / Suspended).
    A regular employee can only update their own ``full_name, email, department``.
    Responses: ``200`` updated, ``400`` validation error, ``403`` not allowed,
    ``404`` user not found, ``409`` email already used.
    """
    actor = current_user()
    ensure_self_or_roles(user_id, Role.ADMIN)

    data = get_json_body()
    profile_fields = ("full_name", "email", "department")
    admin_fields = ("role", "account_status")
    reject_unknown_fields(data, profile_fields + admin_fields)
    if actor["role"] != Role.ADMIN and any(field in data for field in admin_fields):
        deny("Only a Security Administrator can change a user's role or account status")

    user = users.find_by_id(user_id)
    if user is None:
        raise NotFound(f"User with id {user_id} not found")

    changes = {}
    if "full_name" in data:
        changes["full_name"] = clean_string(data["full_name"], "full_name", max_length=100)
    if "email" in data:
        email = validate_email(data["email"])
        existing = users.find_by_email(email)
        if existing and existing["user_id"] != user_id:
            raise Conflict(f"Email '{email}' is already registered")
        changes["email"] = email
    if "department" in data:
        changes["department"] = clean_string(data["department"], "department", max_length=100)
    if "role" in data:
        changes["role"] = validate_choice(data["role"], "role", Role.ALL)
    if "account_status" in data:
        changes["account_status"] = validate_choice(data["account_status"], "account_status", AccountStatus.ALL)
    if user_id == actor["user_id"] and any(
            field in changes and changes[field] != user[field] for field in admin_fields):
        raise ValidationError("You cannot change your own role or account status")

    updated = users.update(user_id, changes, commit=False)

    if updated["role"] != user["role"]:
        log_event("ROLE_CHANGED", f"Role of user '{user['username']}' changed from "
                                  f"'{user['role']}' to '{updated['role']}'", severity=LogSeverity.WARNING,
                  commit=False)
    if updated["account_status"] != user["account_status"]:
        log_event("ACCOUNT_STATUS_CHANGED", f"Account status of user '{user['username']}' changed from "
                                            f"'{user['account_status']}' to '{updated['account_status']}'",
                  severity=LogSeverity.WARNING, commit=False)
    log_event("USER_UPDATED", f"User '{user['username']}' updated fields: {', '.join(changes)}", commit=False)
    get_db().commit()
    return success(UserRepository.to_public(updated), "User updated successfully")


@bp.route("/users/<int:user_id>", methods=["DELETE"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN)
def delete_user(user_id):
    """Delete User (Security Administrator only).

    The user's audit logs are kept (their ``user_id`` becomes null but the
    username snapshot remains); their notifications are deleted.
    Responses: ``200`` deleted, ``400`` deleting yourself, ``403`` not admin, ``404`` not found.
    """
    if user_id == current_user()["user_id"]:
        raise ValidationError("You cannot delete your own account")
    user = users.find_by_id(user_id)
    if user is None:
        raise NotFound(f"User with id {user_id} not found")

    users.delete(user_id, commit=False)
    log_event("USER_DELETED", f"User '{user['username']}' (id {user_id}, role '{user['role']}') deleted",
              severity=LogSeverity.WARNING, commit=False)
    get_db().commit()
    return success(message=f"User '{user['username']}' deleted successfully")


@bp.route("/users", methods=["GET"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_all_users():
    """Retrieve All Users.

    Returns a list of user objects (password hashes are never returned).
    """
    all_users = users.find_all_public()
    return success(all_users, f"{len(all_users)} user(s) found")


@bp.route("/users/<username>", methods=["GET"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.AUDITOR, Role.EMPLOYEE)
def get_user_by_username(username):
    """Retrieve User By Username, including the user's role and the APIs that role may call.

    Admins and auditors can look up anyone; a regular employee only themselves.
    Responses: ``200`` found, ``403`` someone else's account, ``404`` not found.
    """
    actor = current_user()
    if actor["role"] == Role.EMPLOYEE and actor["username"].lower() != username.lower():
        deny("You can only view your own user information")
    user = users.find_by_username(username)
    if user is None:
        raise NotFound(f"User '{username}' not found")
    return success({**UserRepository.to_public(user), "permissions": permissions_for_role(user["role"])})
