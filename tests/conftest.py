"""Shared test fixtures: a fresh app + database for every test, with seeded accounts."""

import pytest

from app import create_app
from config import TestConfig
from seed import SEED_PASSWORD, seed_users


@pytest.fixture
def app(tmp_path):
    app = create_app(TestConfig, DATABASE=str(tmp_path / "test.db"))
    with app.app_context():
        seed_users()
    return app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def login(client):
    """``login("admin")`` -> headers dict with that seeded user's bearer token."""

    def _login(username):
        response = client.post("/users/login", json={"username": username, "password": SEED_PASSWORD})
        assert response.status_code == 200, response.get_json()
        return {"Authorization": f"Bearer {response.get_json()['data']['token']}"}

    return _login
