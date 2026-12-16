FROM python:3.11-alpine3.22

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apk upgrade --no-cache

RUN addgroup -g 10001 appgroup && \
    adduser -D -H -u 10001 \
    -G appgroup -s /sbin/nologin appuser

COPY requirements.txt ./

RUN pip install --no-cache-dir -r requirements.txt && \
    python -m pip uninstall -y setuptools wheel pip

COPY src ./src

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=3)"]

CMD ["python", "-m", "uvicorn", "src.app:app", "--host", "0.0.0.0", "--port", "8000"]