# Image of the Security Reports service (Service 6), listening on port 5006 (Karim Zarzour).
#
# The build context is the project root, because the service uses the shared code there:
#   docker build -f services/reports/Dockerfile -t secsys-reports .      (from the project root)
#   make docker-build                                             (from services/reports)
#
# Nothing secret is inside the image: SECRET_KEY and the other settings come from
# the environment at run time (docker compose reads them from .env).

FROM python:3.12-slim

ENV SERVICE_NAME=reports \
    PORT=5006 \
    HOST=0.0.0.0 \
    DATABASE_PATH=/data/security_system.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Runtime packages first, so code changes do not reinstall them on every build.
COPY services/reports/requirements.txt services/reports/requirements.txt
RUN pip install --no-cache-dir -r services/reports/requirements.txt

# Only what this service needs: the shared code, the few modules it imports from
# other services, and its own package (no tests, profiling scripts or build files).
COPY app.py config.py database.py schema.sql seed.py serve.py ./
COPY common/ common/
COPY services/__init__.py services/
# seed.py uses the users model; the developer signature is shared with Services 4 and 5.
COPY services/users/__init__.py services/users/models.py services/users/
COPY services/threats/__init__.py services/threats/signature.py services/threats/
COPY services/reports/__init__.py services/reports/routes.py services/reports/report_builder.py \
     services/reports/cache.py services/reports/analytics.py services/reports/run.py services/reports/

# Run as a normal user. /data is where the shared database volume is mounted.
RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /data && chown appuser:appuser /data
USER appuser

EXPOSE 5006

# Docker marks the container "unhealthy" if the service stops answering.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['PORT'] + '/', timeout=3)"]

# "docker stop" sends SIGINT, which Flask handles as Ctrl+C: a clean shutdown instead of a kill after 10 s.
STOPSIGNAL SIGINT
CMD ["python", "services/reports/run.py"]
