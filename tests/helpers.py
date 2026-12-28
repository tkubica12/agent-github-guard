"""Offline cryptographic, WebAuthn, Entra JWT, Approval Kit, and GitHub API test fixtures."""

import hashlib
import io
import json
import secrets
import time
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import urlsplit

import cbor2
import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from approval_kit.proof import (
    GOOGLE,
    challenge_for,
    digest,
    encode,
    timestamp,
    verify_proof,
)

ORIGIN = "https://approvals.example.org"
GOOGLE_CLIENT_ID = "test-client.apps.googleusercontent.com"
OWNER_EMAIL = "owner@example.org"
ALLOWED_OWNER = "example-owner"
TENANT_ID = "00000000-0000-0000-0000-000000000001"
ENTRA_AUDIENCE = "api://00000000-0000-0000-0000-000000000005"
AGENT_OID = "00000000-0000-0000-0000-000000000011"
EGRESS_OID = "00000000-0000-0000-0000-000000000012"
ENROLLMENT_OID = "00000000-0000-0000-0000-000000000013"


def generate_rsa_pem() -> tuple[rsa.RSAPrivateKey, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return key, pem


class FakeClock:
    def __init__(self, initial: float | None = None):
        self.now = float(int(time.time()) if initial is None else initial)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeResponse:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None):
        self.status = status
        self._body = body
        self.headers = headers or {}
        self._stream = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeGoogleIssuer:
    def __init__(self, clock=time.time):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._clock = clock
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        self.keys = {"keys": [dict(jwk, kid="google-test-kid", alg="RS256")]}

    def token(self, nonce: str, **overrides) -> str:
        now = int(self._clock())
        claims = {
            "iss": GOOGLE,
            "aud": GOOGLE_CLIENT_ID,
            "sub": "google-sub-123",
            "iat": now,
            "exp": now + 300,
            "email": OWNER_EMAIL,
            "email_verified": True,
            "nonce": nonce,
        }
        claims.update(overrides)
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "google-test-kid"})


class FakeEntraIssuer:
    def __init__(self, tenant_id: str = TENANT_ID, audience: str = ENTRA_AUDIENCE):
        self.tenant_id = tenant_id.lower()
        # Real Entra ID v2.0 tokens carry the application's bare client ID GUID in 'aud'.
        cleaned = audience.strip()
        self.audience = (cleaned[6:] if cleaned.startswith("api://") else cleaned).lower()
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = jwt.PyJWK(
            dict(
                jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True),
                kid="entra-test-kid",
                alg="RS256",
            )
        )

    def get_signing_key(self, kid: str):
        if kid != "entra-test-kid":
            raise jwt.PyJWKClientError("Unknown kid")
        return self.jwk

    def token(self, *, oid: str, roles: list[str], **overrides) -> str:
        now = int(datetime.now(timezone.utc).timestamp())
        claims = {
            "iss": f"https://login.microsoftonline.com/{self.tenant_id}/v2.0",
            "aud": self.audience,
            "sub": oid,
            "tid": self.tenant_id,
            "oid": oid,
            "ver": "2.0",
            "idtyp": "app",
            "roles": roles,
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
        }
        for key, value in overrides.items():
            if value is None:
                claims.pop(key, None)
            else:
                claims[key] = value
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "entra-test-kid"})


class SoftwareAuthenticator:
    """In-memory WebAuthn P-256 authenticator for end-to-end tests."""

    def __init__(self, origin: str = ORIGIN):
        self.origin = origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = secrets.token_bytes(32)

    def credential(self, challenge: str, *, register: bool = False, uv: bool = True, rp: str | None = None, origin: str | None = None) -> dict:
        effective_origin = origin or self.origin
        client_json = json.dumps(
            {
                "type": "webauthn.create" if register else "webauthn.get",
                "challenge": challenge,
                "origin": effective_origin,
            }
        ).encode("utf-8")
        rp_id = rp or urlsplit(effective_origin).hostname
        auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest()
        flags = 1 | (4 if uv else 0) | (64 if register else 0)
        auth_data += bytes([flags]) + bytes(4)
        response: dict[str, str] = {"clientDataJSON": encode(client_json)}
        if register:
            point = self.key.public_key().public_numbers()
            cose = cbor2.dumps(
                {
                    1: 2,
                    3: -7,
                    -1: 1,
                    -2: point.x.to_bytes(32, "big"),
                    -3: point.y.to_bytes(32, "big"),
                }
            )
            auth_data += bytes(16) + len(self.id).to_bytes(2, "big") + self.id + cose
            response["attestationObject"] = encode(
                cbor2.dumps({"fmt": "none", "authData": auth_data, "attStmt": {}})
            )
        else:
            message = auth_data + hashlib.sha256(client_json).digest()
            signature = self.key.sign(message, ec.ECDSA(hashes.SHA256()))
            response["authenticatorData"] = encode(auth_data)
            response["signature"] = encode(signature)
        encoded_id = encode(self.id)
        return {"id": encoded_id, "rawId": encoded_id, "type": "public-key", "response": response}


class FakeApprovalKitServer:
    """In-memory AuthZEN + ARAP server matching approval_kit.Client protocol."""

    def __init__(self, *, origin: str = ORIGIN, expected_token: str, clock=time.time):
        self.origin = origin
        self.expected_token = expected_token
        self._clock = clock
        self.requests: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []

    def fetch(self, url: str, *, data=None, headers=None, status: int = 200) -> dict:
        headers = headers or {}
        if headers.get("Authorization") != "Bearer " + self.expected_token:
            raise AssertionError("Unauthorized Approval Kit call")
        path = urlsplit(url).path
        method = "GET" if data is None else "POST"
        self.calls.append((method, path))

        if method == "POST" and path == "/access/v1/evaluation":
            assert status == 200
            body = json.loads(data.decode("utf-8"))
            ctx = body["context"]
            req_id = ctx["request_id"]
            if "approval" in ctx:
                item = self.requests.get(req_id)
                if not item or item["status"] != "approved":
                    return {"decision": False, "context": {"reason": "policy_denied"}}
                if ctx["approval"]["id"] != item["approval_id"]:
                    return {"decision": False, "context": {"reason": "policy_denied"}}
                return {"decision": True, "context": {"proof": item["proof"]}}

            item = self.requests.get(req_id)
            if not item:
                item = {
                    "id": req_id,
                    "evaluation": body,
                    "evaluation_id": secrets.token_urlsafe(24),
                    "expires": ctx["expires"],
                    "status": "evaluated",
                }
                self.requests[req_id] = item
            return {
                "decision": False,
                "context": {
                    "evaluation_id": item["evaluation_id"],
                    "reason": "approval_required",
                    "access_request": {
                        "expires_at": timestamp(item["expires"]),
                        "endpoint": self.origin + "/access/v1/requests",
                    },
                },
            }

        if method == "POST" and path == "/access/v1/requests":
            assert status == 202
            body = json.loads(data.decode("utf-8"))
            denial = body.pop("denial")
            req_id = body["context"]["request_id"]
            assert headers.get("Idempotency-Key") == req_id
            item = self.requests[req_id]
            assert denial["evaluation_id"] == item["evaluation_id"]
            if item["status"] == "evaluated":
                code = "".join(secrets.choice("23456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(8))
                item["code"] = code
                item["status"] = "pending"
            return self._task_reply(item)

        if method == "GET" and path.startswith("/access/v1/requests/"):
            assert status == 200
            req_id = path.rsplit("/", 1)[1]
            item = self.requests[req_id]
            return self._task_reply(item)

        raise AssertionError(f"Unhandled Approval Kit route: {method} {path}")

    def _task_reply(self, item: dict) -> dict:
        reply: dict = {
            "task": {
                "id": item["id"],
                "status": item["status"],
                "expires_at": timestamp(item["expires"]),
                "status_endpoint": self.origin + "/access/v1/requests/" + item["id"],
            }
        }
        if item["status"] != "denied":
            code = item["code"]
            reply["task"]["display"] = {"user_code": code[:4] + "-" + code[4:]}
        if item["status"] == "approved":
            reply["result"] = {
                "mode": "reevaluate",
                "approval": {
                    "id": item["approval_id"],
                    "approved_until": timestamp(item["expires"]),
                },
            }
        return reply

    def approve(self, request_id: str, authenticator: SoftwareAuthenticator, anchor: dict | None = None) -> None:
        item = self.requests[request_id]
        nonce = secrets.token_urlsafe(32)
        challenge = encode(challenge_for(self.origin, item["evaluation"], nonce))
        assertion = authenticator.credential(challenge)
        proof = {"nonce": nonce, "assertion": assertion}
        if anchor is not None:
            verify_proof(self.origin, item["evaluation"], proof, anchor)
        item["proof"] = proof
        item["approval_id"] = secrets.token_urlsafe(24)
        item["status"] = "approved"

    def deny(self, request_id: str) -> None:
        self.requests[request_id]["status"] = "denied"


class FakeGitHubAppAPI:
    """In-memory mock for POST /app/installations/{id}/access_tokens."""

    def __init__(self, *, expected_app_id: int, public_key, clock=time.time, token_ttl: int = 3600):
        self.expected_app_id = expected_app_id
        self.public_key = public_key
        self._clock = clock
        self.token_ttl = token_ttl
        self.minted: list[dict] = []
        self.override_response = None

    def open(self, req, timeout: int = 15):
        auth = req.headers.get("Authorization", "")
        assert auth.startswith("Bearer ")
        app_jwt = auth[7:]
        claims = jwt.decode(
            app_jwt,
            self.public_key,
            algorithms=["RS256"],
            options={"verify_exp": False, "verify_iat": False},
        )
        assert claims["iss"] == str(self.expected_app_id)
        assert claims["exp"] - claims["iat"] <= 600

        body = json.loads(req.data.decode("utf-8"))
        self.minted.append({"url": req.full_url, "body": body})

        if self.override_response is not None:
            return self.override_response(body)

        is_write = "repositories" in body
        counter = len(self.minted)
        if is_write:
            repo = body["repositories"][0]
            token = f"ghs_write_{repo}_{counter}"
        else:
            token = f"ghs_read_{counter}"

        exp_dt = datetime.fromtimestamp(self._clock() + self.token_ttl, timezone.utc)
        resp_payload = {
            "token": token,
            "expires_at": exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "permissions": body["permissions"],
        }
        if is_write:
            resp_payload["repository_selection"] = "selected"
        return FakeResponse(201, json.dumps(resp_payload).encode("utf-8"))


class ChunkedStream:
    """Simulates a Transfer-Encoding: chunked WSGI input stream returning small chunks."""

    def __init__(self, data: bytes, chunk_size: int = 7):
        self._data = data
        self._offset = 0
        self._chunk_size = chunk_size

    def read(self, n: int = -1) -> bytes:
        if self._offset >= len(self._data):
            return b""
        limit = self._chunk_size if n is None or n < 0 else min(n, self._chunk_size)
        chunk = self._data[self._offset : self._offset + limit]
        self._offset += len(chunk)
        return chunk


def wsgi_call(
    wsgi_app,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    remote_addr: str = "127.0.0.1",
    chunked: bool = False,
    chunk_size: int = 11,
) -> tuple[int, dict[str, str], dict]:
    raw_body = b"" if body is None else body
    environ = {
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": "",
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "REMOTE_ADDR": remote_addr,
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "8080",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": ChunkedStream(raw_body, chunk_size=chunk_size) if chunked else io.BytesIO(raw_body),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": True,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    if chunked:
        environ["HTTP_TRANSFER_ENCODING"] = "chunked"
    elif body is not None:
        environ["CONTENT_LENGTH"] = str(len(raw_body))

    for k, v in (headers or {}).items():
        key = k.upper().replace("-", "_")
        if key == "CONTENT_TYPE":
            environ["CONTENT_TYPE"] = v
        elif key == "CONTENT_LENGTH":
            environ["CONTENT_LENGTH"] = v
        else:
            environ["HTTP_" + key] = v

    captured: list = []

    def start_response(status_line, resp_headers, exc_info=None):
        captured[:] = [int(status_line.split(" ", 1)[0]), dict(resp_headers)]

    chunks = wsgi_app(environ, start_response)
    resp_bytes = b"".join(chunks)
    status_code, resp_headers = captured
    return status_code, resp_headers, json.loads(resp_bytes.decode("utf-8"))
