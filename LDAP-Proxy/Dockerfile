# ─────────────────────── stage 1: build wheels ───────────────────────
FROM python:3.14-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

# Build deps for the few wheels that need to compile (cryptography, etc.).
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      libffi-dev \
      libssl-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt ./
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt


# ─────────────────────── stage 2: runtime ───────────────────────────
FROM python:3.14-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    APP_ENV=production \
    PROXY_LISTEN_HOST=0.0.0.0 \
    PROXY_LISTEN_PORT=389 \
    ADMIN_HOST=0.0.0.0 \
    ADMIN_PORT=4000 \
    DB_PATH=/data/broker.db \
    LOG_DIR=/data/logs \
    LOG_FORMAT=json

# Runtime libs only — keep the image lean and CVE-surface small.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      tini \
      wget \
 && rm -rf /var/lib/apt/lists/*

# Non-root account.
RUN groupadd --system --gid 10001 app \
 && useradd  --system --uid 10001 --gid 10001 --home /app --shell /usr/sbin/nologin app

WORKDIR /app

# Install Python wheels from the builder stage.
COPY --from=builder /wheels /wheels
COPY requirements.txt ./
RUN pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt \
 && rm -rf /wheels

# Application source. Keep paths consistent with module imports (``app.*``).
COPY app ./app
COPY src ./src
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
 && mkdir -p /data/logs \
 && chown -R app:app /app /data

USER app

EXPOSE 389 4000

# Liveness probe — readiness is exposed at /api/readyz once the proxy listener
# is healthy, which is what we want a load balancer to gate on. The Docker
# healthcheck stays cheap and only verifies the admin process responds.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD wget -q --spider --tries=1 --timeout=4 \
        "http://127.0.0.1:${ADMIN_PORT:-4000}/api/healthz" || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
