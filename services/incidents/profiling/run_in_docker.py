"""Run the index and circuit breaker benchmarks and all three profilers inside a Linux container
(python:3.12-slim), like the deployed service.

    python profiling/run_in_docker.py before     (or: after)
    make profile-docker STAGE=before

Use this when a profiler cannot run on your own machine (for example, Windows
Smart App Control blocks line_profiler's compiled module), or to measure in the
same environment the service is deployed in. The project folder is mounted into
the container, so the reports land in ``profiling/<before|after>/`` as usual.
Always compare a "before" and an "after" that were measured in the same place.
"""

import os
import subprocess
import sys

IMAGE = "python:3.12-slim"
SERVICE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECT_ROOT = os.path.abspath(os.path.join(SERVICE_DIR, "..", ".."))
SERVICE = os.path.basename(SERVICE_DIR)
PACKAGES = "line_profiler memory_profiler"


def main():
    stage = sys.argv[1] if len(sys.argv) > 1 else "before"
    if stage not in ("before", "after"):
        sys.exit("Usage: python profiling/run_in_docker.py [before|after]")

    steps = " && ".join([
        f"pip install --quiet --root-user-action=ignore -r requirements.txt {PACKAGES}",
        "python profiling/benchmark_indexes.py",
        "python profiling/benchmark_circuit_breaker.py",
        f"python profiling/run_cprofile.py {stage}",
        f"python profiling/run_line_profiler.py {stage}",
        f"python profiling/run_memory_profiler.py {stage}",
    ])
    command = ["docker", "run", "--rm",
               "-v", f"{PROJECT_ROOT}:/app",
               "-v", "secsys-pip-cache:/root/.cache/pip",     # packages are downloaded only once
               "-w", f"/app/services/{SERVICE}",
               "-e", "PYTHONDONTWRITEBYTECODE=1",
               IMAGE, "sh", "-c", steps]
    print("Running:", " ".join(command[:-1]), f'"{steps}"', flush=True)
    sys.exit(subprocess.call(command))


if __name__ == "__main__":
    main()
