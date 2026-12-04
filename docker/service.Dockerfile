# Shared starting-point image for any one service.
#
# Every service owner replaces this with their own services/<service>/Dockerfile
# (Sprint II, requirement 3) and points their entry in docker-compose.yml at it.
#
# Build one service by hand, e.g. Users:
#   docker build -f docker/service.Dockerfile --build-arg SERVICE=users -t secsys-users .

FROM python:3.12-slim

# Which service this image runs (users, assets, incidents, ...) and its port.
ARG SERVICE
ARG PORT=5000
ENV SERVICE_NAME=${SERVICE} \
    PORT=${PORT} \
    HOST=0.0.0.0 \
    DATABASE_PATH=/data/security_system.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Dependencies first, so code changes don't reinstall them on every build.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# The code. Services import each other's models, so all packages are copied,
# but the container serves only $SERVICE_NAME. No secrets are copied (.dockerignore).
COPY . .

# Run as a normal user; /data is where the shared database volume is mounted.
RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /data && chown appuser:appuser /data
USER appuser

EXPOSE ${PORT}
CMD ["python", "serve.py"]
