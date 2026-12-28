"""Framework-independent WSGI application shared by Azure Functions and Docker/Waitress."""

import json
from http import HTTPStatus

from .auth import AuthError
from .service import GitHubGuardService

MAX_STANDARD_BODY = 16 * 1024
MAX_EGRESS_BODY = 64 * 1024


def _strict_json_object(raw: bytes) -> dict:
    def _unique_pairs(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("Duplicate JSON key")
        return obj

    def _reject_constant(_):
        raise ValueError("Invalid JSON constant")

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    if not isinstance(data, dict):
        raise ValueError("JSON object required")
    return data


def _read_bounded_stream(stream, max_bytes: int, declared_length: int | None = None) -> bytes | None:
    """Read at most max_bytes from a WSGI input stream, supporting Transfer-Encoding: chunked."""
    buf = bytearray()
    target = declared_length if declared_length is not None else max_bytes + 1
    while len(buf) < target:
        chunk = stream.read(target - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None
    if len(buf) > max_bytes:
        return None
    return bytes(buf)


def _read_json_body(environ, max_bytes: int) -> tuple[int | None, dict]:
    content_type = environ.get("CONTENT_TYPE", "").partition(";")[0].strip().lower()
    if content_type != "application/json":
        return 415, {"error": "Content-Type application/json required."}

    length_hdr = "" if environ.get("HTTP_TRANSFER_ENCODING") else environ.get("CONTENT_LENGTH", "").strip()
    declared_length: int | None = None
    if length_hdr:
        if not length_hdr.isdecimal() or len(length_hdr) > 8:
            return 400, {"error": "Invalid Content-Length header."}
        declared_length = int(length_hdr)
        if declared_length > max_bytes:
            return 413, {"error": "Request body too large."}

    raw = _read_bounded_stream(environ["wsgi.input"], max_bytes, declared_length=declared_length)
    if raw is None:
        return 413, {"error": "Request body too large."}

    try:
        return None, _strict_json_object(raw)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return 400, {"error": "Malformed JSON body."}


# Route table: path -> (allowed_method, caller_class, max_body_bytes)
ROUTES: dict[str, tuple[str, str, int]] = {
    "/api/owner_enrollment": ("POST", "enrollment", MAX_STANDARD_BODY),
    "/api/egress/github": ("POST", "egress", MAX_EGRESS_BODY),
    "/api/policy": ("GET", "agent", 0),
    "/api/write-grants/request": ("POST", "agent", MAX_STANDARD_BODY),
    "/api/write-grants/claim": ("POST", "agent", MAX_STANDARD_BODY),
    "/api/write-grants/revoke": ("POST", "agent", MAX_STANDARD_BODY),
}


def create_wsgi_app(service: GitHubGuardService):
    def application(environ, start_response):
        path = environ.get("PATH_INFO", "")
        method = environ.get("REQUEST_METHOD", "")

        def respond(status: int, payload: dict, extra_headers: list[tuple[str, str]] | None = None):
            body = json.dumps(payload, allow_nan=False).encode("utf-8")
            headers = [
                ("Content-Type", "application/json"),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
                ("Content-Length", str(len(body))),
            ]
            if extra_headers:
                headers.extend(extra_headers)
            start_response(f"{status} {HTTPStatus(status).phrase}", headers)
            return [body]

        if path in {"/healthz", "/api/healthz"}:
            if method != "GET":
                return respond(405, {"error": "Method not allowed."})
            return respond(200, {"status": "ok"})

        route = ROUTES.get(path)
        if route is None:
            return respond(404, {"error": "Not found."})

        expected_method, caller_class, max_body = route
        if method != expected_method:
            return respond(405, {"error": f"Use {expected_method}."})

        try:
            caller = service.authenticator.authenticate(
                environ.get("HTTP_AUTHORIZATION"),
                caller_class,
                remote_addr=environ.get("REMOTE_ADDR"),
                has_origin="HTTP_ORIGIN" in environ,
            )
        except AuthError as exc:
            extra = [("WWW-Authenticate", "Bearer")] if exc.status_code == 401 else None
            return respond(exc.status_code, {"error": exc.message}, extra)

        if expected_method == "GET":
            status, payload = service.get_policy()
            return respond(status, payload)

        err_status, body_or_err = _read_json_body(environ, max_body)
        if err_status is not None:
            return respond(err_status, body_or_err)

        if path == "/api/owner_enrollment":
            status, payload = service.owner_enrollment(body_or_err)
        elif path == "/api/egress/github":
            status, payload = service.evaluate_egress(body_or_err)
        elif path == "/api/write-grants/request":
            status, payload = service.request_write_grant(caller, body_or_err)
        elif path == "/api/write-grants/claim":
            status, payload = service.claim_write_grant(caller, body_or_err)
        elif path == "/api/write-grants/revoke":
            status, payload = service.revoke_write_grant(body_or_err)
        else:
            status, payload = 404, {"error": "Not found."}
        return respond(status, payload)

    return application
