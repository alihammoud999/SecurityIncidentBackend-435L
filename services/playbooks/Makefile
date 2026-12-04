# Makefile for Service 9: Security Playbook and Response Automation (Taha Ramadan, Sprint 2)
#
# Run every target from this folder (services/playbooks). The commands only use
# python -m ..., pyb and docker, so the same file works in PowerShell, cmd and Git Bash.
#
#   make install        install runtime + development packages
#   make build          PyBuilder build (clean, tests, coverage, source archive)
#   make test           pytest suite of this service
#   make coverage       tests with a coverage report (terminal + target/coverage-html)
#   make profile        cProfile, line_profiler, memory_profiler and coverage (PHASE=before|after)
#   make docker-build   build the Docker image
#   make docker-run     start this service (and what it needs) with Docker Compose
#   make docker-stop    stop this service's container
#   make clean          delete build output and caches

SERVICE  := playbooks
PORT     := 5009
IMAGE    := secsys-$(SERVICE):2.0
ROOT     := ../..
COMPOSE  := docker compose -f $(ROOT)/docker-compose.taha.yml

# Use the project's virtual environment when it exists, otherwise the python on PATH.
# (Quoted absolute paths work in cmd, PowerShell and sh alike.)
VENV_PY  := $(abspath $(ROOT)/.venv/Scripts/python.exe)
VENV_PYB := $(abspath $(ROOT)/.venv/Scripts/pyb.exe)
PYTHON   ?= $(if $(wildcard $(VENV_PY)),"$(VENV_PY)",python)
PYB      ?= $(if $(wildcard $(VENV_PYB)),"$(VENV_PYB)",pyb)

.PHONY: install build test coverage profile docker-build docker-run docker-stop clean

install:
	$(PYTHON) -m pip install -r requirements.txt -r requirements-dev.txt

build:
	$(PYB)

test:
	$(PYTHON) -m pytest tests -v -p no:cacheprovider

coverage:
	$(PYTHON) -m pytest tests -q -p no:cacheprovider --cov=services.$(SERVICE) --cov-config=.coveragerc --cov-report=term-missing --cov-report=html:target/coverage-html

# make profile PHASE=after  -> saves to profiling/after instead of profiling/before
PHASE    ?= before

profile:
	$(PYTHON) profiling/run_cprofile.py $(PHASE)
	$(PYTHON) profiling/run_line_profiler.py $(PHASE)
	$(PYTHON) profiling/run_memory_profiler.py $(PHASE)
	$(PYTHON) profiling/run_coverage.py $(PHASE)

docker-build:
	docker build -f Dockerfile -t $(IMAGE) $(ROOT)

docker-run:
	$(COMPOSE) up -d --build $(SERVICE)

docker-stop:
	$(COMPOSE) stop $(SERVICE)

clean:
	$(PYTHON) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in ['target', '.pybuilder', *map(str, pathlib.Path('.').rglob('__pycache__'))]]; print('cleaned target/, .pybuilder/ and __pycache__/')"
