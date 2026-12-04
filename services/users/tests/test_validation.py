"""Validation rules and the data layer used by the Users service (no HTTP)."""

import sqlite3

import pytest

from common.constants import Role
from common.errors import ValidationError
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice,
                               validate_email, validate_password, validate_username)
from database import SQLITE_MAX_INT, get_db, utc_now
from services.users.models import UserRepository


# --- Usernames -------------------------------------------------------------------

@pytest.mark.parametrize("username", ["abc", "a" * 30, "Ali.Hammoud", "x_1-2"])
def test_valid_usernames(username):
    assert validate_username(username) == username


def test_username_is_trimmed():
    assert validate_username("  alice  ") == "alice"


@pytest.mark.parametrize("username", [
    "ab",            # 2 characters: one under the minimum
    "a" * 31,        # one over the maximum
    "1alice",        # must start with a letter (never clashes with numeric ids in URLs)
    "_alice",
    "ali ce",        # space
    "alice!",        # special character
    "émile",         # non-ASCII letter
])
def test_invalid_usernames(username):
    with pytest.raises(ValidationError):
        validate_username(username)


# --- Emails ----------------------------------------------------------------------

def test_email_is_lowercased():
    assert validate_email("Ali.Hammoud@Example.COM") == "ali.hammoud@example.com"


@pytest.mark.parametrize("email", ["plainaddress", "no-at.example.com", "a@b", "a@b.c", "a b@example.com",
                                   "@example.com", "a@" + "b" * 250 + ".com"])
def test_invalid_emails(email):
    with pytest.raises(ValidationError):
        validate_email(email)


# --- Passwords -------------------------------------------------------------------

@pytest.mark.parametrize("password", ["Aa1!aaaa", "Aa1!" * 32])     # exactly 8 and exactly 128 characters
def test_password_length_boundaries_accepted(password):
    assert validate_password(password) == password


@pytest.mark.parametrize("password, missing", [
    ("Aa1!aaa", "at least 8 characters"),
    ("aa1!aaaa", "an upper-case letter"),
    ("AA1!AAAA", "a lower-case letter"),
    ("Aa!aaaaa", "a digit"),
    ("Aa1aaaaa", "a special character"),
])
def test_password_rules(password, missing):
    with pytest.raises(ValidationError, match=missing):
        validate_password(password)


def test_password_too_long():
    with pytest.raises(ValidationError, match="at most 128"):
        validate_password("Aa1!" * 32 + "a")


@pytest.mark.parametrize("password", [None, 12345678, ["Aa1!aaaa"]])
def test_password_must_be_a_string(password):
    with pytest.raises(ValidationError, match="must be a string"):
        validate_password(password)


# --- Generic helpers used by the routes -------------------------------------------

@pytest.mark.parametrize("value, message", [
    ("", "cannot be empty"),
    ("   ", "cannot be empty"),
    (42, "must be a string"),
    ("x" * 101, "at most 100 characters"),
    ("bad\x00name", "invalid characters"),
])
def test_clean_string_rejects(value, message):
    with pytest.raises(ValidationError, match=message):
        clean_string(value, "full_name", max_length=100)


def test_clean_string_accepts_the_maximum_length():
    assert clean_string("x" * 100, "full_name", max_length=100) == "x" * 100


def test_require_fields_lists_every_missing_field():
    with pytest.raises(ValidationError, match="email, role"):
        require_fields({"username": "bob", "email": " ", "role": None}, ("username", "email", "role"))


def test_reject_unknown_fields():
    with pytest.raises(ValidationError, match="is_admin"):
        reject_unknown_fields({"username": "bob", "is_admin": True}, ("username",))


@pytest.mark.parametrize("role", ["Admin", "root", "", None])
def test_role_must_be_one_of_the_four(role):
    with pytest.raises(ValidationError):
        validate_choice(role, "role", Role.ALL)


# --- UserRepository ----------------------------------------------------------------

def test_to_public_never_contains_the_password_hash(seeded):
    public = UserRepository.to_public(seeded["admin"])
    assert "password_hash" not in public
    assert public["username"] == "admin"
    assert UserRepository.to_public(None) is None


def test_lookups_ignore_case(app):
    with app.app_context():
        users = UserRepository()
        assert users.find_by_username("ADMIN")["username"] == "admin"
        assert users.find_by_email("Admin@Example.com")["username"] == "admin"
        assert users.find_by_username("nobody") is None


@pytest.mark.parametrize("user_id", [0, -1, 10 ** 6, SQLITE_MAX_INT, SQLITE_MAX_INT + 1, 10 ** 30])
def test_missing_or_impossible_ids_return_none(app, user_id):
    with app.app_context():
        users = UserRepository()
        assert users.find_by_id(user_id) is None
        assert users.update(user_id, {"department": "x"}) is None
        assert users.delete(user_id) is False


def test_unknown_column_is_rejected(app, seeded):
    with app.app_context(), pytest.raises(ValueError, match="Unknown column"):
        UserRepository().update(seeded["admin"]["user_id"], {"is_superuser": 1})


def test_duplicate_username_is_blocked_by_the_database(app, seeded):
    """Even if two requests pass the route's duplicate check at the same moment."""
    duplicate = {**seeded["employee"], "email": "other@example.com", "created_date": utc_now()}
    del duplicate["user_id"]
    with app.app_context(), pytest.raises(sqlite3.IntegrityError):
        UserRepository().insert(duplicate)


def test_database_rejects_an_unknown_role(app, seeded):
    with app.app_context(), pytest.raises(sqlite3.IntegrityError):
        UserRepository().update(seeded["employee"]["user_id"], {"role": "superuser"})


def test_find_all_public_never_reads_the_password_hash(app):
    with app.app_context():
        users = UserRepository()
        public = users.find_all_public()
        assert public == [UserRepository.to_public(user) for user in users.find_all()]
    assert all("password_hash" not in user for user in public)


@pytest.mark.parametrize("column, index", [("username", "idx_users_username_nocase"),
                                           ("email", "idx_users_email_nocase")])
def test_case_insensitive_lookups_use_an_index(app, column, index):
    with app.app_context():
        plan = get_db().execute(f"EXPLAIN QUERY PLAN SELECT * FROM users WHERE {column} = ? COLLATE NOCASE",
                                ("x",)).fetchall()
    assert f"USING INDEX {index}" in plan[0]["detail"]
