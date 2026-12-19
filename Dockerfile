FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

RUN groupadd -r quantguard && useradd -r -g quantguard quantguard

WORKDIR /app
COPY pyproject.toml LICENSE NOTICE README.md ./
COPY config ./config
COPY src ./src
COPY scripts ./scripts

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir cryptography httpx PyYAML \
    && mkdir -p /app/.runtime \
    && chown -R quantguard:quantguard /app

USER quantguard
EXPOSE 8790

CMD ["python", "-m", "quant_guard.gateway.http_server", "--host", "0.0.0.0", "--port", "8790", "--db", "/app/.runtime/quant_guard.db"]
