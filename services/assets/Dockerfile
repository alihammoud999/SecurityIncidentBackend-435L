# Image of the Asset Management service (Service 2), listening on port 5002.
#
# The build context is the project root, because the service uses the shared code there:
#   docker build -f services/assets/Dockerfile -t secsys-assets .      (from the project root)
#   make docker-build                                                 (from services/assets)
#
# Nothing secret is inside the image: SECRET_KEY and the other settings come from
# the environment at run time (docker compose reads them from .env).

FROM python:3.12-slim

ENV SERVICE_NAME=assets \
    PORT=5002 \
    HOST=0.0.0.0 \
    DATABASE_PATH=/data/security_system.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Runtime packages first, so code changes do not reinstall them on every build.
COPY services/assets/requirements.txt services/assets/requirements.txt
RUN pip install --no-cache-dir -r services/assets/requirements.txt

# Only what the Assets service needs: the shared code, its own package and the
# Users model it uses to check asset owners (no tests, profiling or other services).
COPY app.py config.py database.py schema.sql seed.py serve.py ./
COPY common/ common/
COPY services/__init__.py services/
COPY services/users/__init__.py services/users/models.py services/users/
COPY services/assets/__init__.py services/assets/models.py services/assets/routes.py \
     services/assets/run.py services/assets/indexes.sql services/assets/

# Run as a normal user. /data is where the shared database volume is mounted.
RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /data && chown appuser:appuser /data
USER appuser

EXPOSE 5002

# Docker marks the container "unhealthy" if the service stops answering.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['PORT'] + '/', timeout=3)"]

# docker stop sends SIGINT (like Ctrl+C), which Python handles at once. The default
# SIGTERM is ignored by a Python process running as PID 1, so Docker would wait 10 s
# and then kill it ("Exited (137)").
STOPSIGNAL SIGINT

CMD ["python", "services/assets/run.py"]
