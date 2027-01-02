# SecureHealth Chain - Central Platform Service Container
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DISABLE_DEMO_SEED=1 \
    SECUREHEALTH_ENABLE_TAMPER_DEMO=false

WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend ./backend
COPY fl_core ./fl_core
COPY blockchain/build ./blockchain/build

# Run as non-root user
RUN mkdir -p /app/backend/data/keystore /app/backend/data/hospitals /app/backend/static/qrcodes /app/fl_core/models /app/fl_core/certs \
    && useradd -m -r securehealth && chown -R securehealth:securehealth /app
USER securehealth

EXPOSE 5000 8085

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=3)" || exit 1

CMD ["python", "backend/server.py"]
