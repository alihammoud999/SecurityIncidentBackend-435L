"""Enhancement: Circuit Breaker. The breaker itself (circuit_breaker.py), with a fake clock."""

import threading

import pytest

from common.errors import APIError, NotFound, ServiceUnavailable, ValidationError
from services.incidents.circuit_breaker import (CLOSED, HALF_OPEN, OPEN, CircuitBreaker, CircuitOpenError,
                                                breaker_for, counts_as_failure, setting)
from services.incidents.tests.conftest import build_app


class Service:
    """A fake remote call that succeeds, or fails with ``error``, and counts its calls."""

    def __init__(self):
        self.calls = 0
        self.error = None

    def __call__(self, value="ok"):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return value


@pytest.fixture
def changes():
    return []


@pytest.fixture
def cb(clock, changes):
    """A breaker that opens after 3 failures, for 30 s, recording its state changes."""
    return CircuitBreaker("Notification", failure_threshold=3, reset_seconds=30, clock=clock,
                          on_change=lambda old, new, breaker: changes.append((old, new)))


@pytest.fixture
def service():
    return Service()


def fail(cb, service, times):
    service.error = ServiceUnavailable("down")
    for _ in range(times):
        with pytest.raises(ServiceUnavailable):
            cb.call(service)


# --- closed --------------------------------------------------------------------------------

def test_a_new_breaker_is_closed_and_passes_calls_through(cb, service):
    assert cb.state == CLOSED
    assert cb.call(service, "result") == "result" and service.calls == 1


def test_it_opens_after_the_threshold_of_failures_in_a_row(cb, service, changes):
    fail(cb, service, 2)
    assert cb.state == CLOSED and cb.failures == 2
    fail(cb, service, 1)
    assert cb.state == OPEN and changes == [(CLOSED, OPEN)]


def test_a_success_resets_the_failure_count(cb, service):
    fail(cb, service, 2)
    service.error = None
    cb.call(service)
    fail(cb, service, 2)
    assert cb.state == CLOSED and cb.failures == 2


# --- open ------------------------------------------------------------------------------------

def test_an_open_circuit_fails_fast_without_calling(cb, service, clock):
    fail(cb, service, 3)
    clock.now += 10
    with pytest.raises(CircuitOpenError) as error:
        cb.call(service)
    assert service.calls == 3                                      # not called a 4th time
    assert error.value.status_code == 503 and error.value.retry_after == 20
    assert "circuit open, next try in 20 s" in error.value.message


def test_retry_after_is_rounded_up_and_never_zero(cb, service, clock):
    fail(cb, service, 3)
    clock.now += 29.95
    with pytest.raises(CircuitOpenError) as error:
        cb.call(service)
    assert error.value.retry_after == 1
    assert CircuitOpenError("X", 0).retry_after == 1


# --- half-open -------------------------------------------------------------------------------

def test_after_the_reset_time_one_trial_call_closes_it(cb, service, clock, changes):
    fail(cb, service, 3)
    clock.now += 30
    service.error = None
    assert cb.call(service) == "ok"
    assert cb.state == CLOSED and cb.failures == 0
    assert changes == [(CLOSED, OPEN), (OPEN, HALF_OPEN), (HALF_OPEN, CLOSED)]


def test_a_failed_trial_opens_it_again_for_a_full_period(cb, service, clock, changes):
    fail(cb, service, 3)
    clock.now += 31
    fail(cb, service, 1)                       # one failure is enough in half-open
    assert cb.state == OPEN and cb.retry_after() == 30
    assert changes[-2:] == [(OPEN, HALF_OPEN), (HALF_OPEN, OPEN)]
    with pytest.raises(CircuitOpenError):
        cb.call(service)


def test_only_one_trial_call_at_a_time(cb, service, clock):
    fail(cb, service, 3)
    clock.now += 30
    started, release, results = threading.Event(), threading.Event(), []

    def slow_trial():
        started.set()
        release.wait(5)
        return "trial ok"

    trial = threading.Thread(target=lambda: results.append(cb.call(slow_trial)))
    trial.start()
    assert started.wait(5)
    with pytest.raises(CircuitOpenError):          # a second caller does not pile onto the trial
        cb.call(service)
    release.set()
    trial.join(5)
    assert results == ["trial ok"] and cb.state == CLOSED


# --- which errors count ----------------------------------------------------------------------

@pytest.mark.parametrize("error, counts", [
    (ServiceUnavailable("unreachable"), True),
    (APIError("server error", 500), True),
    (APIError("bad gateway", 502), True),
    (ValidationError("bad data"), False),
    (NotFound("no such user"), False),
    (APIError("conflict", 409), False),
    (ValueError("not from the service"), False),
])
def test_counts_as_failure(error, counts):
    assert counts_as_failure(error) is counts


def test_a_4xx_answer_means_the_service_works(cb, service):
    fail(cb, service, 2)
    service.error = ValidationError("Invalid severity")
    with pytest.raises(ValidationError):          # the error still reaches the caller
        cb.call(service)
    assert cb.state == CLOSED and cb.failures == 0


def test_a_4xx_answer_to_the_trial_call_closes_the_circuit(cb, service, clock):
    fail(cb, service, 3)
    clock.now += 30
    service.error = APIError("refused", 400)
    with pytest.raises(APIError):
        cb.call(service)
    assert cb.state == CLOSED


# --- monitoring, threads, settings -------------------------------------------------------------

def test_status(cb, service, clock):
    assert cb.status() == {"service": "Notification", "state": "closed", "consecutive_failures": 0,
                           "failure_threshold": 3, "reset_seconds": 30, "retry_after_seconds": 0}
    fail(cb, service, 3)
    clock.now += 12.5
    status = cb.status()
    assert status["state"] == "open" and status["consecutive_failures"] == 3
    assert status["retry_after_seconds"] == 17.5


def test_retry_after_is_zero_unless_open(cb):
    assert cb.retry_after() == 0


def test_many_threads_failing_together_open_it_once(clock, changes):
    cb = CircuitBreaker("Notification", failure_threshold=3, clock=clock,
                        on_change=lambda old, new, breaker: changes.append(new))
    barrier = threading.Barrier(30)

    def down():
        raise ServiceUnavailable("down")

    def worker():
        barrier.wait()
        try:
            cb.call(down)
        except ServiceUnavailable:
            pass

    threads = [threading.Thread(target=worker) for _ in range(30)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
    assert cb.state == OPEN and changes == [OPEN]


def test_a_breaker_without_on_change_works(clock):
    cb, service = CircuitBreaker("X", failure_threshold=1, clock=clock), Service()
    fail(cb, service, 1)
    assert cb.state == OPEN


def test_settings_come_from_the_config_then_the_environment_then_the_default(db_path, monkeypatch):
    app = build_app(db_path, CIRCUIT_RESET_SECONDS=5)
    monkeypatch.setenv("CIRCUIT_FAILURE_THRESHOLD", "7")
    with app.app_context():
        app.config.pop("CIRCUIT_FAILURE_THRESHOLD")
        app.config.pop("NOTIFICATION_TIMEOUT_SECONDS")
        monkeypatch.delenv("NOTIFICATION_TIMEOUT_SECONDS", raising=False)
        assert setting("CIRCUIT_RESET_SECONDS") == 5.0           # config
        assert setting("CIRCUIT_FAILURE_THRESHOLD") == 7.0       # environment (.env)
        assert setting("NOTIFICATION_TIMEOUT_SECONDS") == 3.0    # default


def test_each_app_has_one_breaker_per_service(db_path):
    first, second = build_app(db_path, CIRCUIT_FAILURE_THRESHOLD=5), build_app(db_path)
    with first.app_context():
        breaker = breaker_for(first, "Notification")
        assert breaker_for(first, "Notification") is breaker
        assert breaker.failure_threshold == 5 and breaker.reset_seconds == 30
        assert breaker_for(first, "Reports") is not breaker
    with second.app_context():
        assert breaker_for(second, "Notification") is not breaker
