"""PyBuilder configuration for Service 9: Security Playbook and Response Automation (Taha Ramadan).

Run from this folder (``services/playbooks``)::

    pyb                 # clean, install dependencies, run the pytest suite with coverage, package
    pyb source_archive  # only build target/dist/<name>-<version>.tar.gz
    pyb run_tests       # only the tests
    pyb clean           # delete target/

The service imports the shared code (``common/``, ``config.py``, ``database.py``) from the
project root, so the tests run with the project root on ``PYTHONPATH``.
"""

import os
import subprocess
import sys
import tarfile

from pybuilder.core import Author, depends, init, task, use_plugin
from pybuilder.errors import BuildFailedException

use_plugin("python.core")
use_plugin("python.install_dependencies")

name = "playbook-service"
version = "2.0.0"
summary = "Service 9 - Security Playbook and Response Automation (Security Incident Detection and Response System)"
description = ("Flask REST service that manages incident response playbooks and their ordered steps, "
               "alerts owners of stalled workflows and recommends playbooks for incidents.")
authors = [Author("Taha Ramadan", "")]
license = "Educational use (EECE 435L)"
url = "https://github.com/alihammoud999/SecurityIncidentBackend-435L"

default_task = ["clean", "install_dependencies", "run_tests", "coverage_report", "source_archive"]

SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(SERVICE_DIR, "..", ".."))
SERVICE_PACKAGE = "services/" + os.path.basename(SERVICE_DIR)


@init
def set_properties(project):
    # Build inside the project's own virtual environment (.venv) instead of creating two new
    # ones under target/ on every build (same as running "pyb --no-venvs").
    project.no_venvs = True
    # The service code sits directly in this folder (no src/main/python layout).
    project.set_property("dir_source_main_python", ".")
    project.set_property("dir_source_unittest_python", "tests")
    project.set_property("install_dependencies_upgrade", False)
    project.depends_on_requirements("requirements.txt")
    project.build_depends_on("pytest")
    project.build_depends_on("pytest-cov")


def _run_pytest(logger, extra_args):
    """Run this service's pytest suite with the project root on the path."""
    env = dict(os.environ, PYTHONPATH=PROJECT_ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""),
               COVERAGE_FILE=os.path.join(SERVICE_DIR, "target", ".coverage"))
    command = [sys.executable, "-m", "pytest", os.path.join(SERVICE_PACKAGE, "tests"),
               "-p", "no:cacheprovider", "-q", *extra_args]
    logger.info("Running: %s", " ".join(command))
    completed = subprocess.run(command, cwd=PROJECT_ROOT, env=env, capture_output=True, text=True)
    for line in (completed.stdout + completed.stderr).strip().splitlines():
        logger.info("  %s", line)
    if completed.returncode != 0:
        raise BuildFailedException(f"pytest failed with exit code {completed.returncode}")


@task("run_tests", description="Runs the service's pytest suite")
@depends("prepare")
def run_tests(logger):
    _run_pytest(logger, [])


@task("coverage_report", description="Runs the tests with coverage and writes target/coverage-html")
@depends("run_tests")
def coverage_report(project, logger):
    html_dir = os.path.join(SERVICE_DIR, "target", "coverage-html")
    _run_pytest(logger, [f"--cov={SERVICE_PACKAGE.replace('/', '.')}",
                         f"--cov-config={SERVICE_PACKAGE}/.coveragerc", "--cov-report=term",
                         f"--cov-report=html:{html_dir}"])
    logger.info("HTML coverage report: %s", html_dir)


#: What goes into the source distribution (the service code, not tests, profiling or build output).
PACKAGE_EXCLUDES = ("tests", "profiling", "target", "__pycache__", ".pytest_cache", ".pybuilder")


@task("source_archive", description="Builds target/dist/<name>-<version>.tar.gz with the service's source")
@depends("prepare")
def source_archive(project, logger):
    dist_dir = os.path.join(SERVICE_DIR, "target", "dist")
    os.makedirs(dist_dir, exist_ok=True)
    archive_name = f"{project.name}-{project.version}"
    archive = os.path.join(dist_dir, archive_name + ".tar.gz")
    files = []
    for folder, subfolders, names in os.walk(SERVICE_DIR):
        subfolders[:] = [d for d in subfolders if d not in PACKAGE_EXCLUDES]
        files += [os.path.join(folder, n) for n in names if not n.endswith((".pyc", ".lprof", ".prof"))]
    with tarfile.open(archive, "w:gz") as tar:
        for path in sorted(files):
            relative = os.path.relpath(path, SERVICE_DIR)
            tar.add(path, arcname=os.path.join(archive_name, relative))
            logger.info("  added %s", relative)
    logger.info("Built %s (%d files, %.1f KB)", archive, len(files), os.path.getsize(archive) / 1024)
