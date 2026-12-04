# Image of the Incident Management service (Service 3), listening on port 5003.
#
# The build context is the project root, because the service uses the shared code there:
#   docker build -f services/incidents/Dockerfile -t secsys-incidents .   (from the project root)
#   make docker-build                                                    (from services/incidents)
#
# Nothing secret is inside the image: SECRET_KEY and the other settings come from
# the environment at run time (docker compose reads them from .env).

FROM python:3.12-slim

ENV SERVICE_NAME=incidents \
    PORT=5003 \
    HOST=0.0.0.0 \
    DATABASE_PATH=/data/security_system.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Runtime packages first, so code changes do not reinstall them on every build.
COPY services/incidents/requirements.txt services/incidents/requirements.txt
RUN pip install --no-cache-dir -r services/incidents/requirements.txt

# Only what the Incidents service needs: the shared code, its own package and the
# Users and Assets models it uses to check analysts and affected assets
# (no tests, profiling or other services). The Notification service is called over HTTP.
COPY app.py config.py database.py schema.sql seed.py serve.py ./
COPY common/ common/
COPY services/__init__.py services/
COPY services/users/__init__.py services/users/models.py services/users/
COPY services/assets/__init__.py services/assets/models.py services/assets/
COPY services/incidents/__init__.py services/incidents/circuit_breaker.py services/incidents/models.py \
     services/incidents/routes.py services/incidents/run.py services/incidents/indexes.sql services/incidents/

# Run as a normal user. /data is where the shared database volume is mounted.
RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /data && chown appuser:appuser /data
USER appuser

EXPOSE 5003

# Docker marks the container "unhealthy" if the service stops answering.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['PORT'] + '/', timeout=3)"]

# docker stop sends SIGINT (like Ctrl+C), which Python handles at once. The default
# SIGTERM is ignored by a Python process running as PID 1, so Docker would wait 10 s
# and then kill it ("Exited (137)").
STOPSIGNAL SIGINT

CMD ["python", "services/incidents/run.py"]
