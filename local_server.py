"""Unified WSGI HTTP server for Azure Container Apps and local/Docker deployments."""

import logging
import os
from typing import Mapping

from waitress import serve

from github_guard.app import MAX_EGRESS_BODY, create_wsgi_app
from github_guard.config import load_config
from github_guard.service import GitHubGuardService

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
WAITRESS_THREADS = 8


def resolve_bind_host(env: Mapping[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    return source.get("GITHUB_GUARD_BIND", "").strip() or DEFAULT_BIND_HOST


def resolve_port(env: Mapping[str, str] | None = None) -> int:
    source = os.environ if env is None else env
    raw = source.get("GITHUB_GUARD_PORT", "").strip() or source.get("PORT", "").strip()
    if not raw:
        return DEFAULT_PORT
    if not (raw.isascii() and raw.isdecimal()):
        raise ValueError("GITHUB_GUARD_PORT / PORT must be an integer between 1 and 65535")
    port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError("GITHUB_GUARD_PORT / PORT must be an integer between 1 and 65535")
    return port


def main() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "WARNING").upper())
    config = load_config()
    service = GitHubGuardService.from_config(config)
    wsgi_app = create_wsgi_app(service)
    host = resolve_bind_host()
    port = resolve_port()
    serve(
        wsgi_app,
        host=host,
        port=port,
        threads=WAITRESS_THREADS,
        max_request_body_size=MAX_EGRESS_BODY,
        expose_tracebacks=False,
        log_socket_errors=False,
    )


if __name__ == "__main__":
    main()
