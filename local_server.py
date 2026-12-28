"""Portable WSGI HTTP server for Docker and local SQLite deployments."""

import logging
import os

from waitress import serve

from github_guard.app import MAX_EGRESS_BODY, create_wsgi_app
from github_guard.config import load_config
from github_guard.service import GitHubGuardService


def main() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "WARNING").upper())
    config = load_config()
    if config.mode != "local":
        raise ValueError("local_server.py is intended for GITHUB_GUARD_MODE=local")
    service = GitHubGuardService.from_config(config)
    wsgi_app = create_wsgi_app(service)
    host = os.getenv("GITHUB_GUARD_BIND", "127.0.0.1")
    port = int(os.getenv("GITHUB_GUARD_PORT", "8080"))
    serve(
        wsgi_app,
        host=host,
        port=port,
        max_request_body_size=MAX_EGRESS_BODY,
        expose_tracebacks=False,
        log_socket_errors=False,
    )


if __name__ == "__main__":
    main()
