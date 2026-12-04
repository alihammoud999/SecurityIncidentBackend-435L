# Incident Management service (Service 3). Run every target from this folder (services/incidents),
# with the project's virtual environment activated:
#
#   make install        install the runtime and development packages
#   make build          PyBuilder build: check code, tests + coverage, package (target/)
#   make test           run this service's tests
#   make coverage       tests with a coverage report (terminal + target/htmlcov/index.html)
#   make profile        cProfile, line_profiler and memory_profiler   (make profile STAGE=after)
#   make profile-docker the same three, inside a Linux container       (make profile-docker STAGE=after)
#   make benchmark      Database Indexing and Circuit Breaker enhancements: with vs without
#   make run            start only this service on http://127.0.0.1:5003
#   make docker-build   build the secsys-incidents image
#   make docker-run     start the container with Docker Compose (shared network and volume)
#   make docker-logs    show the container's logs
#   make docker-stop    stop the container
#   make clean          delete everything generated (target/, .pybuilder/, caches, coverage data)
#
# Only `python ...` and `docker` commands are used, so this file works the
# same from PowerShell, cmd and Git Bash.

PYTHON ?= python
# PyBuilder is started through Python rather than pyb.exe: Windows Smart App Control
# can block pyb.exe ("An Application Control policy has blocked this file"), while python.exe runs normally.
PYB ?= $(PYTHON) -c "import sys; from pybuilder.cli import main; sys.exit(main())"
ROOT = ../..
SERVICE = incidents
IMAGE = secsys-incidents
COMPOSE = docker compose -f $(ROOT)/docker-compose.yml
STAGE ?= before

.PHONY: help install build test coverage profile profile-docker benchmark run docker-build docker-run docker-logs docker-stop clean

help:
	@echo Targets: install build test coverage profile profile-docker benchmark run docker-build docker-run docker-logs docker-stop clean

install:
	$(PYTHON) -m pip install -r requirements.txt
	$(PYTHON) -m pip install -r $(ROOT)/requirements-dev.txt

build:
	$(PYB)

test:
	$(PYTHON) -m pytest tests -v -p no:cacheprovider

coverage:
	$(PYTHON) -m pytest tests -p no:cacheprovider --cov=services.$(SERVICE) --cov-config=.coveragerc --cov-report=term-missing --cov-report=html:target/htmlcov

profile:
	$(PYTHON) profiling/run_cprofile.py $(STAGE)
	$(PYTHON) profiling/run_line_profiler.py $(STAGE)
	$(PYTHON) profiling/run_memory_profiler.py $(STAGE)

profile-docker:
	$(PYTHON) profiling/run_in_docker.py $(STAGE)

benchmark:
	$(PYTHON) profiling/benchmark_indexes.py
	$(PYTHON) profiling/benchmark_circuit_breaker.py

run:
	$(PYTHON) run.py

docker-build:
	docker build -f Dockerfile -t $(IMAGE) $(ROOT)

docker-run:
	$(COMPOSE) up -d $(SERVICE)

docker-logs:
	$(COMPOSE) logs --tail 50 $(SERVICE)

docker-stop:
	$(COMPOSE) stop $(SERVICE)

clean:
	$(PYTHON) -c "import pathlib, shutil; [shutil.rmtree(p, ignore_errors=True) for p in ['target', '.pybuilder', *pathlib.Path('.').rglob('__pycache__')]]; pathlib.Path('.coverage').unlink(missing_ok=True)"
