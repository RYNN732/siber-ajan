# syntax=docker/dockerfile:1

# --- Stage 1: Dependency Builder ---
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY requirements.txt ./
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt


# --- Stage 2: Hardened Non-Root Runtime ---
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app"

# Install lightweight DejaVu TrueType fonts for Turkish PDF generation
RUN DEBIAN_FRONTEND=noninteractive apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core=2.37* \
    && rm -rf /var/lib/apt/lists/*

# Create dedicated unprivileged system user and group
RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --home-dir /app --shell /usr/sbin/nologin appuser

WORKDIR /app

# Copy isolated virtualenv and read-only application source
COPY --from=builder --chown=root:appuser /opt/venv /opt/venv
COPY --chown=root:appuser src ./src
COPY --chown=root:appuser knowledge_base ./knowledge_base
COPY --chown=root:appuser kali_bridge.py kali_router.py ./

# Grant write permissions strictly to /app/logs and /app/reports
RUN mkdir -p /app/logs /app/reports \
    && chmod -R a-w /app/src /app/knowledge_base /app/kali_bridge.py /app/kali_router.py \
    && chown -R appuser:appuser /app/logs /app/reports \
    && chmod 750 /app/logs /app/reports

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3); sys.exit(0 if r.status == 200 else 1)"]

CMD ["uvicorn", "src.web.app:app", "--host", "0.0.0.0", "--port", "8000"]
