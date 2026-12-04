"""PyBuilder configuration for the Security Reports service (Service 6, Karim Zarzour).

Run from this folder (``services/reports``)::

    pyb                       clean, check the code, run the tests with coverage, package
    pyb -t                    list the tasks
    pyb install_dependencies  install the runtime packages (requirements.txt)
    pyb clean                 delete target/

What ``pyb`` does, in order:

1. ``clean``            delete ``target/``
2. ``compile_sources``  byte-compile the service and the shared code it imports (catches syntax errors)
3. ``run_unit_tests``   run ``tests/`` with pytest and coverage; fails under ``coverage_threshold``
4. ``package``          copy everything the service needs to run into ``target/dist/<name>-<version>/``
                        and zip it (``target/dist/<name>-<version>.zip``)
5. ``publish``          print where the package and the reports are

Reports go to ``target/reports/``: ``pytest.txt``, ``junit.xml``, ``coverage.xml`` and ``htmlcov/``.
"""

import os
import shutil
import subprocess
import sys

from pybuilder.core import Author, after, init, task, use_plugin
from pybuilder.errors import BuildFailedException

use_plugin("core")

name = "reports-service"
version = "1.0.0"
summary = "Service 6 of the Security Incident Detection and Response Management System: security reports"
authors = [Author("Karim Zarzour", "kbz03@mail.aub.edu")]
default_task = ["clean", "publish"]

#: This service's folder name and Python package.
SERVICE = "reports"
SERVICE_PACKAGE = "services.reports"

#: Shared files of the project that the service needs at run time (the same files the Dockerfile copies).
SHARED_FILES = ("app.py", "config.py", "database.py", "schema.sql", "seed.py", "serve.py", ".env.example",
                "common", "services/__init__.py", "services/users/__init__.py", "services/users/models.py",
                "services/threats/__init__.py", "services/threats/signature.py")
#: Files and folders of this service that are part of the package (tests and profiling are not).
SERVICE_FILES = ("__init__.py", "routes.py", "report_builder.py", "cache.py", "analytics.py", "run.py",
                 "requirements.txt")


@init
def initialize(project):
    project.depends_on_requirements("requirements.txt")
    for tool in ("pytest", "pytest-cov", "coverage", "line_profiler", "memory_profiler"):
        project.build_depends_on(tool)

    project.set_property("project_root", os.path.abspath(os.path.join(project.basedir, "..", "..")))
    project.set_property("coverage_threshold", 90)
    project.set_property("dir_dist", "$dir_target/dist/%s-%s" % (name, version))


def _root(project, *parts):
    return os.path.join(project.get_property("project_root"), *parts)


def _python_files(project):
    """Every .py file of the service (tests included) and of the shared code it imports."""
    folders = [project.basedir, _root(project, "common")]
    files = [_root(project, shared) for shared in SHARED_FILES if shared.endswith(".py")]
    for folder in folders:
        for current, dirs, names in os.walk(folder):
            dirs[:] = [d for d in dirs
                       if not d.startswith(".") and d not in ("target", "__pycache__", "before", "after")]
            files.extend(os.path.join(current, n) for n in names if n.endswith(".py"))
    return sorted(set(files))


def _run(command, project, logger, report=None):
    """Run a command from the project root, log its output and optionally save it to a report."""
    logger.info("Running: %s", " ".join(command))
    result = subprocess.run(command, cwd=project.get_property("project_root"),
                            capture_output=True, text=True)
    output = result.stdout + result.stderr
    for line in output.splitlines():
        logger.info("  %s", line)
    if report:
        with open(project.expand_path("$dir_reports", report), "w", encoding="utf-8") as report_file:
            report_file.write(output)
    return result.returncode


@task(description="Install the service's runtime packages (requirements.txt) with pip")
def install_dependencies(project, logger):
    command = [sys.executable, "-m", "pip", "install", "-r", os.path.join(project.basedir, "requirements.txt")]
    if _run(command, project, logger):
        raise BuildFailedException("pip could not install the requirements")


@after("compile_sources")
def compile_python_files(project, logger):
    files = _python_files(project)
    for path in files:
        with open(path, encoding="utf-8") as source:
            try:
                compile(source.read(), path, "exec")      # checks the code without writing .pyc files
            except SyntaxError as error:
                raise BuildFailedException("Syntax error in %s, line %s: %s" % (path, error.lineno, error.msg))
    logger.info("Compiled %d Python files without errors", len(files))


@after("run_unit_tests")
def run_pytest_with_coverage(project, logger):
    reports = project.expand_path("$dir_reports")
    os.makedirs(reports, exist_ok=True)
    tests = os.path.relpath(os.path.join(project.basedir, "tests"), project.get_property("project_root"))
    command = [sys.executable, "-m", "pytest", tests, "-p", "no:cacheprovider", "-q",
               "--cov=" + SERVICE_PACKAGE, "--cov-config=" + os.path.join(project.basedir, ".coveragerc"),
               "--cov-report=term-missing",
               "--cov-report=xml:" + os.path.join(reports, "coverage.xml"),
               "--cov-report=html:" + os.path.join(reports, "htmlcov"),
               "--cov-fail-under=%d" % project.get_property("coverage_threshold"),
               "--junitxml=" + os.path.join(reports, "junit.xml")]
    if _run(command, project, logger, report="pytest.txt"):
        raise BuildFailedException("Tests failed or coverage is under %d%% (see target/reports/pytest.txt)"
                                   % project.get_property("coverage_threshold"))


@after("package")
def package_service(project, logger):
    dist = project.expand_path("$dir_dist")
    shutil.rmtree(dist, ignore_errors=True)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc")

    for shared in SHARED_FILES:
        source, target = _root(project, shared), os.path.join(dist, shared)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.isdir(source):
            shutil.copytree(source, target, ignore=ignore)
        else:
            shutil.copy2(source, target)
    service_dist = os.path.join(dist, "services", SERVICE)
    os.makedirs(service_dist, exist_ok=True)
    for item in SERVICE_FILES:
        source = os.path.join(project.basedir, item)
        if os.path.isdir(source):
            shutil.copytree(source, os.path.join(service_dist, item), ignore=ignore)
        else:
            shutil.copy2(source, service_dist)

    archive = shutil.make_archive(dist, "zip", root_dir=dist)
    logger.info("Packaged the service into %s", archive)


@after("publish")
def show_results(project, logger):
    logger.info("Package:  %s.zip", project.expand_path("$dir_dist"))
    logger.info("Reports:  %s", project.expand_path("$dir_reports"))
    logger.info("Start the packaged service with:  python services/%s/run.py  (from inside the package)", SERVICE)
