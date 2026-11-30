FROM python:3.11-slim

# Python ko unbuffered + no .pyc mode me chalao
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Minimum system deps (SSL + curl for healthcheck)
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Pehle requirements copy karo (layer caching ke liye)
COPY requirements.txt .

RUN pip install --upgrade pip && \
    pip install -r requirements.txt

# Baaki code copy karo
COPY server.py .

# Tasks persistence ke liye volume mount point
VOLUME ["/app"]

# Flask default port
ENV PORT=3000
EXPOSE 3000

# Healthcheck (Flask /ping endpoint)
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT}/ping || exit 1

# Non-root user (security best practice)
RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

CMD ["python", "server.py"]
