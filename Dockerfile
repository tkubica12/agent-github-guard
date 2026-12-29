# syntax=docker/dockerfile:1
FROM python:3.12-slim

WORKDIR /app
COPY requirements-sdk.txt requirements-local.txt ./
RUN python -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: -r requirements-local.txt \
    && mkdir -p /data \
    && chown 10001:10001 /data

COPY approval_kit ./approval_kit
COPY github_guard ./github_guard
COPY local_server.py LICENSE ./

ENV GITHUB_GUARD_BIND=0.0.0.0 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001
EXPOSE 8080
CMD ["python", "local_server.py"]
