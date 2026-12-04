# Image of Service 7: Vulnerability Management (Taha Ramadan, Sprint 2).
#
# Build from the project root, because the service uses the shared code (common/, config.py,
# database.py, schema.sql):
#     docker build -f services/vulnerabilities/Dockerfile -t secsys-vulnerabilities:2.0 .
# (or "make docker-build" from services/vulnerabilities)

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=5007 \
    DATABASE_PATH=/data/security_system.db

WORKDIR /app

# Runtime packages only (no pytest, profilers or build tools); this layer is cached.
COPY services/vulnerabilities/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Unprivileged user; /data is the mount point of the shared SQLite volume. Same uid (1000) as
# the other services' images, so every container can write the shared database file.
RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /data \
    && chown appuser:appuser /data

COPY common/ common/
COPY config.py database.py schema.sql seed.py app.py ./
COPY services/ services/

USER appuser
EXPOSE 5007
VOLUME ["/data"]

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['PORT'] + '/', timeout=2)"

# Flask's server, running as PID 1, stops cleanly on SIGINT (docker stop sends SIGTERM by default).
STOPSIGNAL SIGINT

# SECRET_KEY is not baked into the image: it must come from the environment at run time.
CMD ["python", "services/vulnerabilities/run.py"]
