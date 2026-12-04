"""Coverage of the service's code by its test suite (pytest --cov).

    python profiling/run_coverage.py before     (or: after)

Saves ``profiling/<before|after>/coverage.txt`` (the terminal report with the missing lines).
"""

import os
import subprocess
import sys

import workload


def main():
    stage, folder = workload.output_folder(sys.argv)
    service_dir = os.path.dirname(workload.PROFILING_DIR)
    command = [sys.executable, "-m", "pytest", os.path.join(service_dir, "tests"), "-q", "-p", "no:cacheprovider",
               f"--cov=services.{workload.SERVICE}", f"--cov-config={os.path.join(service_dir, '.coveragerc')}",
               "--cov-report=term-missing"]
    result = subprocess.run(command, cwd=workload.PROJECT_ROOT, capture_output=True, text=True)
    output = result.stdout + result.stderr
    path = os.path.join(folder, "coverage.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(f"Coverage of services/{workload.SERVICE} by its tests ({stage})\n\n{output}")
    print(output)
    print(f"coverage report saved to {path}")
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
