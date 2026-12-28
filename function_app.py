"""Azure Functions Flex Consumption entry point."""

import json
import logging
import threading
from io import BytesIO, StringIO
from urllib.parse import unquote_to_bytes, urlsplit

import azure.functions as func

from github_guard.app import create_wsgi_app
from github_guard.config import load_config
from github_guard.service import GitHubGuardService

LOGGER = logging.getLogger(__name__)
app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

_init_lock = threading.Lock()
_wsgi_app = None
_init_failed = False


def _get_wsgi_app():
    global _wsgi_app, _init_failed
    if _wsgi_app is not None or _init_failed:
        return _wsgi_app
    with _init_lock:
        if _wsgi_app is not None or _init_failed:
            return _wsgi_app
        try:
            config = load_config()
            service = GitHubGuardService.from_config(config)
            _wsgi_app = create_wsgi_app(service)
        except Exception:
            LOGGER.error("Agent GitHub Guard configuration invalid")
            _init_failed = True
            return None
        return _wsgi_app


def bridge(wsgi_app, req: func.HttpRequest) -> func.HttpResponse:
    url = urlsplit(req.url)
    body = req.get_body() or b""
    environ = {
        "REQUEST_METHOD": req.method,
        "SCRIPT_NAME": "",
        "PATH_INFO": unquote_to_bytes(url.path).decode("latin-1"),
        "QUERY_STRING": url.query.encode().decode("latin-1"),
        "SERVER_NAME": url.hostname or "",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "SERVER_PORT": str(url.port or 443),
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": url.scheme or "https",
        "wsgi.input": BytesIO(body),
        "wsgi.errors": StringIO(),
        "wsgi.multithread": True,
        "wsgi.multiprocess": True,
        "wsgi.run_once": False,
    }
    # Preserve absence of Content-Length (e.g. Transfer-Encoding: chunked) so the WSGI layer
    # reads the stream with its per-route byte cap rather than requiring Content-Length.
    for name, value in req.headers.items():
        key = name.upper().replace("-", "_")
        if key == "CONTENT_LENGTH":
            environ["CONTENT_LENGTH"] = value.encode().decode("latin-1")
        elif key == "CONTENT_TYPE":
            environ["CONTENT_TYPE"] = value.encode().decode("latin-1")
        else:
            environ["HTTP_" + key] = value.encode().decode("latin-1")

    started: list = []

    def start_response(status, headers, exc_info=None):
        started[:] = [int(status.split(" ", 1)[0]), dict(headers)]

    result = wsgi_app(environ, start_response)
    try:
        content = b"".join(result)
    finally:
        if hasattr(result, "close"):
            result.close()
    status_code, headers = started
    return func.HttpResponse(
        content,
        status_code=status_code,
        headers=headers,
        mimetype=headers.get("Content-Type", "application/json"),
    )


def _dispatch(req: func.HttpRequest) -> func.HttpResponse:
    wsgi_app = _get_wsgi_app()
    if wsgi_app is None:
        return func.HttpResponse(
            json.dumps({"error": "Service unavailable."}),
            status_code=503,
            mimetype="application/json",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )
    return bridge(wsgi_app, req)


@app.route(route="owner_enrollment", methods=["POST"])
def owner_enrollment(req: func.HttpRequest) -> func.HttpResponse:
    return _dispatch(req)


@app.route(route="egress/github", methods=["POST"])
def egress_github(req: func.HttpRequest) -> func.HttpResponse:
    return _dispatch(req)


@app.route(route="policy", methods=["GET"])
def policy(req: func.HttpRequest) -> func.HttpResponse:
    return _dispatch(req)


@app.route(route="write-grants/request", methods=["POST"])
def write_grants_request(req: func.HttpRequest) -> func.HttpResponse:
    return _dispatch(req)


@app.route(route="write-grants/claim", methods=["POST"])
def write_grants_claim(req: func.HttpRequest) -> func.HttpResponse:
    return _dispatch(req)


@app.route(route="write-grants/revoke", methods=["POST"])
def write_grants_revoke(req: func.HttpRequest) -> func.HttpResponse:
    return _dispatch(req)


@app.route(route="healthz", methods=["GET"])
def healthz(req: func.HttpRequest) -> func.HttpResponse:
    return _dispatch(req)
