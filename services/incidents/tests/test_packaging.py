"""The Docker image and the PyBuilder package contain every file the service needs to run."""

import os
import re

import pytest

SERVICE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
#: Files in the service folder that are only for development, never needed at run time.
#: Hidden files (.coveragerc, and .coverage written by `make coverage`) are never needed either.
DEV_ONLY = {"build.py", "Makefile", "Dockerfile"}


def runtime_files():
    return sorted(name for name in os.listdir(SERVICE_DIR)
                  if os.path.isfile(os.path.join(SERVICE_DIR, name))
                  and name not in DEV_ONLY and not name.startswith("."))


def read(name):
    with open(os.path.join(SERVICE_DIR, name), encoding="utf-8") as file:
        return file.read()


@pytest.mark.parametrize("name", runtime_files())
def test_the_docker_image_contains(name):
    if name == "requirements.txt":
        assert "COPY services/incidents/requirements.txt" in read("Dockerfile")
    else:
        assert re.search(rf"services/incidents/{re.escape(name)}\b", read("Dockerfile")), f"Dockerfile does not copy {name}"


@pytest.mark.parametrize("name", runtime_files())
def test_the_pybuilder_package_contains(name):
    service_files = re.search(r"SERVICE_FILES = \(([^)]*)\)", read("build.py")).group(1)
    assert f'"{name}"' in service_files, f"build.py SERVICE_FILES does not include {name}"
