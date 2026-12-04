"""Run this service's pytest suite with coverage and save the report.

    python profiling/run_coverage.py           # writes profiling/before/coverage.txt
    python profiling/run_coverage.py after
"""

import os
import subprocess
import sys

from _common import HERE, header, phase_dir, save

SERVICE_DIR = os.path.dirname(HERE)
PACKAGE = "services." + os.path.basename(SERVICE_DIR)


def main():
    phase, folder = phase_dir()
    command = [sys.executable, "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider", f"--cov={PACKAGE}",
               "--cov-config=.coveragerc", "--cov-report=term-missing"]
    env = dict(os.environ, COVERAGE_FILE=os.path.join(folder, ".coverage"))
    completed = subprocess.run(command, cwd=SERVICE_DIR, env=env, capture_output=True, text=True)
    save(folder, "coverage.txt", header(phase) + "$ " + " ".join(command[2:]) + "\n" + completed.stdout)
    sys.exit(completed.returncode)


if __name__ == "__main__":
    main()
