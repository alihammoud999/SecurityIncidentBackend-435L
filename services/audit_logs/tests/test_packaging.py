"""The Docker image and the PyBuilder package contain every file the service needs to run."""

import os
import re

import pytest

SERVICE = "audit_logs"
SERVICE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
#: Files in the service folder that are only for development, never needed at run time.
DEV_ONLY = {"build.py", "Makefile", "Dockerfile", ".coveragerc"}
#: Folders that are never part of the image or the package.
DEV_FOLDERS = {"tests", "profiling", "target", "__pycache__"}


def runtime_items():
    return sorted(name for name in os.listdir(SERVICE_DIR)
                  if name not in DEV_ONLY and name not in DEV_FOLDERS and not name.startswith("."))


def read(name):
    with open(os.path.join(SERVICE_DIR, name), encoding="utf-8") as file:
        return file.read()


@pytest.mark.parametrize("name", runtime_items())
def test_the_docker_image_contains(name):
    dockerfile = read("Dockerfile")
    if name == "requirements.txt":
        assert f"COPY services/{SERVICE}/requirements.txt" in dockerfile
    else:
        assert re.search(rf"services/{SERVICE}/{re.escape(name)}\b", dockerfile), f"Dockerfile does not copy {name}"


@pytest.mark.parametrize("name", runtime_items())
def test_the_pybuilder_package_contains(name):
    service_files = re.search(r"SERVICE_FILES = \(([^)]*)\)", read("build.py")).group(1)
    assert f'"{name}"' in service_files, f"build.py SERVICE_FILES does not include {name}"


def test_the_image_runs_as_a_normal_user_and_has_no_secrets():
    dockerfile = read("Dockerfile")
    assert "USER appuser" in dockerfile
    assert "SECRET_KEY=" not in dockerfile          # the key is never baked into the image
    assert "COPY . ." not in dockerfile
