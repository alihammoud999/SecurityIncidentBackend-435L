"""Enhancement: login rate limiting (services/users/rate_limit.py).

The test apps allow 3 failed logins per username and IP in 5 minutes, and
10 login attempts per IP per minute (see RATE_LIMIT_SETTINGS in conftest.py).
"""

import threading

import pytest

from seed import SEED_PASSWORD
from services.users import rate_limit
from services.users.rate_limit import LoginRateLimiter, SlidingWindow, TooManyLoginAttempts
from services.users.tests.conftest import build_app

WRONG = "Wrong!Pass1"


# --- The limiter on its own (a fake clock, no HTTP) -------------------------------

@pytest.fixture
def limiter(clock):
    return LoginRateLimiter(max_failures=3, failure_window=300, max_attempts_per_ip=10, attempt_window=60,
                            clock=clock)


def fail(limiter, ip="1.1.1.1", username="alice", times=1):
    for _ in range(times):
        limiter.check(ip, username)
        limiter.record_failure(ip, username)


def test_failures_under_the_limit_are_allowed(limiter):
    fail(limiter, times=2)
    limiter.check("1.1.1.1", "alice")          # the 3rd attempt is still allowed


def test_too_many_failures_block_the_account_from_that_ip(limiter, clock):
    fail(limiter, times=3)
    clock.advance(100)
    with pytest.raises(TooManyLoginAttempts) as blocked:
        limiter.check("1.1.1.1", "alice")
    assert blocked.value.status_code == 429
    assert blocked.value.retry_after == 200     # the first failure leaves the 300 s window in 200 s


def test_the_block_ends_when_the_window_passes(limiter, clock):
    fail(limiter, times=3)
    clock.advance(300)
    limiter.check("1.1.1.1", "alice")


def test_another_ip_is_not_blocked(limiter):
    """An attacker cannot lock the real user out of their own account."""
    fail(limiter, ip="6.6.6.6", times=3)
    with pytest.raises(TooManyLoginAttempts):
        limiter.check("6.6.6.6", "alice")
    limiter.check("1.1.1.1", "alice")


def test_usernames_are_compared_without_case_or_spaces(limiter):
    fail(limiter, username="Alice", times=2)
    fail(limiter, username=" ALICE ")
    with pytest.raises(TooManyLoginAttempts):
        limiter.check("1.1.1.1", "alice")


def test_a_successful_login_clears_the_failures(limiter):
    fail(limiter, times=2)
    limiter.record_success("1.1.1.1", "alice")
    fail(limiter, times=2)
    limiter.check("1.1.1.1", "alice")


def test_too_many_attempts_from_one_ip_block_every_username(limiter, clock):
    """Password spraying: one wrong password on many usernames."""
    for n in range(10):
        fail(limiter, username=f"user{n}")
    with pytest.raises(TooManyLoginAttempts) as blocked:
        limiter.check("1.1.1.1", "someone-new")
    assert blocked.value.retry_after == 60
    limiter.check("2.2.2.2", "someone-new")     # other clients are not affected
    clock.advance(60)
    limiter.check("1.1.1.1", "someone-new")


def test_blocked_attempts_do_not_extend_the_block(limiter, clock):
    fail(limiter, times=3)
    for _ in range(20):
        with pytest.raises(TooManyLoginAttempts):
            limiter.check("1.1.1.1", "alice")
        clock.advance(1)
    clock.advance(280)
    limiter.check("1.1.1.1", "alice")


def test_retry_after_is_rounded_up_to_whole_seconds():
    assert TooManyLoginAttempts(0.2).retry_after == 1
    assert TooManyLoginAttempts(59.01).retry_after == 60


def test_memory_stays_bounded(monkeypatch, clock):
    monkeypatch.setattr(rate_limit, "MAX_TRACKED_KEYS", 50)
    window = SlidingWindow(limit=5, window_seconds=10)
    for n in range(500):
        window.add(f"10.0.0.{n}", clock())
        clock.advance(1)
    assert len(window) <= 50


def test_the_limiter_is_thread_safe(clock):
    limiter = LoginRateLimiter(max_failures=1000, max_attempts_per_ip=100, clock=clock)
    allowed = []

    def worker():
        for _ in range(50):
            try:
                limiter.check("1.1.1.1", "alice")
                allowed.append(1)
            except TooManyLoginAttempts:
                pass

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(allowed) == 100                 # exactly the limit, never more


# --- Through POST /users/login ------------------------------------------------------

def test_login_is_blocked_after_three_wrong_passwords(login, audit_actions):
    for _ in range(3):
        assert login("admin", WRONG).status_code == 401
    response = login("admin")                  # even the right password is refused now
    retry_after = int(response.headers["Retry-After"])
    assert response.status_code == 429
    assert 290 <= retry_after <= 300           # about 5 minutes after the first failure
    assert response.get_json() == {"status": "error",
                                   "message": f"Too many login attempts. Try again in {retry_after} seconds"}
    assert response.headers["X-Developed-By"] == "Ali Hammoud"
    assert audit_actions()[-1] == "LOGIN_RATE_LIMITED"


def test_the_real_user_on_another_ip_can_still_log_in(login):
    for _ in range(3):
        login("admin", WRONG, ip="6.6.6.6")
    assert login("admin", ip="6.6.6.6").status_code == 429
    assert login("admin", ip="10.0.0.5").status_code == 200


def test_spraying_one_ip_is_blocked(login):
    for n in range(10):
        assert login(f"user{n}", WRONG).status_code == 401
    assert login("employee").status_code == 429


def test_a_blocked_attempt_does_not_check_the_password(login, monkeypatch):
    for _ in range(3):
        login("admin", WRONG)
    checked = []
    monkeypatch.setattr("services.users.routes.verify_password", lambda *args: checked.append(args))
    assert login("admin").status_code == 429
    assert checked == []                       # no scrypt work spent on blocked attempts


def test_rate_limiting_can_be_switched_off(db_path):
    client = build_app(db_path, LOGIN_RATE_LIMIT_ENABLED=0).test_client()
    for _ in range(12):
        response = client.post("/users/login", json={"username": "nobody", "password": WRONG})
        assert response.status_code == 401
    assert client.post("/users/login", json={"username": "admin", "password": SEED_PASSWORD}).status_code == 200


def test_each_app_has_its_own_counts(db_path):
    first, second = build_app(db_path).test_client(), build_app(db_path).test_client()
    for _ in range(3):
        first.post("/users/login", json={"username": "admin", "password": WRONG})
    assert first.post("/users/login", json={"username": "admin", "password": SEED_PASSWORD}).status_code == 429
    assert second.post("/users/login", json={"username": "admin", "password": SEED_PASSWORD}).status_code == 200
