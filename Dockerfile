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
COPY docs/evidence ./docs/evidence

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir cryptography httpx PyYAML \
    && mkdir -p /app/.runtime /app/anchors /app/keys \
    && chown -R quantguard:quantguard /app

USER quantguard
EXPOSE 8790

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8790/healthz', timeout=2)" || exit 1

CMD [ \
    "python", "-m", "quant_guard.gateway.http_server", \
    "--host", "0.0.0.0", \
    "--port", "8790", \
    "--db", "/app/.runtime/quant_guard.db", \
    "--anchor-path", "/app/anchors/audit_anchors.jsonl", \
    "--executor", "paper", \
    "--market-data", "public" \
]
