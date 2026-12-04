"""Enhancement: Circuit Breaker. How long incident assignments take when the Notification
service is healthy, stuck, stopped or broken, with and without the circuit breaker.

    python profiling/benchmark_circuit_breaker.py

Every assignment makes a real HTTP call to a stand-in Notification service
(``tests/notification_stub.py``). "Without" means the breaker never opens
(``CIRCUIT_FAILURE_THRESHOLD`` set to a huge number), so every call goes to the network.
Results are saved in ``profiling/circuit_breaker.txt``.

To see it with the real containers::

    docker compose up -d && docker compose exec users flask --app app seed-db
    docker compose pause notifications        # the service hangs: calls time out
    (assign incidents 4 times, then GET /incidents/circuit-breaker -> "open")
    docker compose unpause notifications      # after CIRCUIT_RESET_SECONDS the trial call closes it
"""

import os
import platform
import sys
import time

import workload

ASSIGNMENTS = 20
TIMEOUT = 1.0          # NOTIFICATION_TIMEOUT_SECONDS for this benchmark (the default is 3)
THRESHOLD = 3          # CIRCUIT_FAILURE_THRESHOLD (the default)
NEVER = 10 ** 9        # a threshold that is never reached: no circuit breaker

SCENARIOS = [
    ("healthy", "ok", "Notification service answers normally"),
    ("stuck", "hang", f"Notification service does not answer (timeout {TIMEOUT:g} s)"),
    ("stopped", "down", "Notification container stopped (connection refused)"),
    ("broken", "error", "Notification service answers 500"),
]


def assign_all(mode, threshold):
    """Make ``ASSIGNMENTS`` assignments. Returns (ms per assignment, slowest ms, notifications sent, state)."""
    settings = {"CIRCUIT_FAILURE_THRESHOLD": threshold, "NOTIFICATION_TIMEOUT_SECONDS": TIMEOUT}
    with workload.incidents_app(notifications=mode, **settings) as (app, client, headers):
        durations, sent = [], 0
        for incident_id in range(1, ASSIGNMENTS + 1):
            start = time.perf_counter()
            response = client.put(f"/incidents/{incident_id}/assign", headers=headers["admin"],
                                  json={"analyst_id": workload.analyst_ids()[0]})
            durations.append((time.perf_counter() - start) * 1000)
            assert response.status_code == 200, response.get_json()       # the assignment always succeeds
            sent += response.get_json()["data"]["notification"] == "sent"
        state = client.get("/incidents/circuit-breaker", headers=headers["admin"]).get_json()["data"]["state"]
    return sum(durations) / len(durations), max(durations), sent, state


def main():
    lines = ["Enhancement: Circuit Breaker (Incident service -> Notification service)",
             f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
             f"{ASSIGNMENTS} assignments per case; timeout {TIMEOUT:g} s; the circuit opens after "
             f"{THRESHOLD} failures in a row", "",
             f"{'Service':<10}{'breaker':>9}{'per assignment':>17}{'slowest':>11}{'total':>10}"
             f"{'sent':>6}  circuit"]
    for name, mode, description in SCENARIOS:
        for label, threshold in (("without", NEVER), ("with", THRESHOLD)):
            if mode == "ok" and label == "without":
                continue
            average, slowest, sent, state = assign_all(mode, threshold)
            lines.append(f"{name:<10}{label:>9}{average:>14.1f} ms{slowest:>8.0f} ms{average * ASSIGNMENTS / 1000:>8.2f} s"
                         f"{sent:>6}  {state if label == 'with' else '-'}")
            print(lines[-1], flush=True)
    lines += ["", "Scenarios:"] + [f"  {name:<8} {description}" for name, _, description in SCENARIOS]
    lines += ["", "With the breaker, only the first failed calls wait; after that, assignments answer",
              "at once and say 'not sent: ... circuit open' until a trial call succeeds."]
    report = "\n".join(lines)
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "circuit_breaker.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(report + "\n")
    print(report)
    print(f"\nSaved to {path}")


if __name__ == "__main__":
    sys.exit(main())
