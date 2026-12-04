# Image of the Security Audit Logging service (Service 5), listening on port 5005 (Karim Zarzour).
#
# The build context is the project root, because the service uses the shared code there:
#   docker build -f services/audit_logs/Dockerfile -t secsys-audit-logs .      (from the project root)
#   make docker-build                                             (from services/audit_logs)
#
# Nothing secret is inside the image: SECRET_KEY and the other settings come from
# the environment at run time (docker compose reads them from .env).

FROM python:3.12-slim

ENV SERVICE_NAME=audit_logs \
    PORT=5005 \
    HOST=0.0.0.0 \
    DATABASE_PATH=/data/security_system.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Runtime packages first, so code changes do not reinstall them on every build.
COPY services/audit_logs/requirements.txt services/audit_logs/requirements.txt
RUN pip install --no-cache-dir -r services/audit_logs/requirements.txt

# Only what this service needs: the shared code, the few modules it imports from
# other services, and its own package (no tests, profiling scripts or build files).
COPY app.py config.py database.py schema.sql seed.py serve.py ./
COPY common/ common/
COPY services/__init__.py services/
# Logs are linked to users; the developer signature is shared with Services 4 and 6.
COPY services/users/__init__.py services/users/models.py services/users/
COPY services/threats/__init__.py services/threats/signature.py services/threats/
COPY services/audit_logs/__init__.py services/audit_logs/models.py services/audit_logs/routes.py \
     services/audit_logs/run.py services/audit_logs/indexes.sql services/audit_logs/

# Run as a normal user. /data is where the shared database volume is mounted.
RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /data && chown appuser:appuser /data
USER appuser

EXPOSE 5005

# Docker marks the container "unhealthy" if the service stops answering.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['PORT'] + '/', timeout=3)"]

# "docker stop" sends SIGINT, which Flask handles as Ctrl+C: a clean shutdown instead of a kill after 10 s.
STOPSIGNAL SIGINT
CMD ["python", "services/audit_logs/run.py"]
