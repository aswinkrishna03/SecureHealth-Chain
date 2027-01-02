# SecureHealth Chain - Central Platform Service Container (Production WSGI)
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DISABLE_DEMO_SEED=1 \
    SECUREHEALTH_ENABLE_TAMPER_DEMO=false \
    SHC_JSON_LOGS=1

WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
COPY backend/requirements-prod.txt ./backend/requirements-prod.txt
COPY backend/requirements-linux.lock ./backend/requirements-linux.lock
RUN python -m pip install --no-cache-dir --no-deps --only-binary=:all: --require-hashes -r backend/requirements-linux.lock \
    && python -m pip check

COPY backend ./backend
COPY fl_core ./fl_core
COPY blockchain/build ./blockchain/build

# Run as non-root user
RUN mkdir -p /app/fl_core/pending_artifacts /app/backend/data/keystore /app/backend/data/hospitals /app/backend/static/qrcodes /app/fl_core/models /app/fl_core/certs \
    && useradd -m -r securehealth && chown -R securehealth:securehealth /app
USER securehealth

EXPOSE 5000 8085

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=3)" || exit 1

# Single worker with thread pool preserves one in-process SQLite writer and one anchor worker.
CMD ["gunicorn", "--workers", "1", "--threads", "8", "--timeout", "120", "--graceful-timeout", "30", "--bind", "0.0.0.0:5000", "--error-logfile", "-", "backend.wsgi:application"]
