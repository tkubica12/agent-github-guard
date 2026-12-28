"""Shared wire encoding, OIDC identity and WebAuthn checks. No service dependencies."""

import base64
import hashlib
import hmac
import json
import re
import time
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import jwt
from webauthn import verify_authentication_response, verify_registration_response
from webauthn.helpers import decode_credential_public_key, decoded_public_key_to_cryptography
from webauthn.helpers.exceptions import WebAuthnException

TTL = 300
ID = r"[A-Za-z0-9_-]{32}"
NONCE = r"[A-Za-z0-9_-]{43}"
GOOGLE = "https://accounts.google.com"
GOOGLE_KEYS = "https://www.googleapis.com/oauth2/v3/certs"


class Unavailable(Exception):
    """The operation, identity or evidence could not be verified."""


class Busy(Exception):
    """Another request is still active."""


class SlowDown(Exception):
    """Back off before retrying."""


def require(condition):
    if not condition:
        raise Unavailable()


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value):
        raise ValueError("Invalid identifier")
    return value


def site_origin(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}|http://localhost(?::[1-9]\d{0,4})?", value
    ):
        raise ValueError("Expected a fixed HTTPS origin or local development origin")
    return value


def service_url(value, local=False):
    if not isinstance(value, str) or not re.fullmatch(
        r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}"
        + (r"|http://(?:127\.0\.0\.1|localhost|[a-z][a-z0-9-]*):[1-9]\d{0,4}" if local else ""),
        value,
    ):
        raise ValueError("Invalid service base URL")
    return value


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,16384}", value))
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        raise Unavailable() from None
    require(encode(raw) == value)
    return raw


def loads(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj

    try:
        obj = json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: require(False))
    except (ValueError, RecursionError):
        raise Unavailable() from None
    require(isinstance(obj, dict))
    return obj


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def fetch(url, *, data=None, headers=None, status=200):
    try:
        with build_opener(_NoRedirect).open(Request(url, data, headers or {}), timeout=10) as response:
            require(response.status == status)
            raw = response.read(65537)
            require(len(raw) <= 65536)
            return loads(raw)
    except HTTPError as exc:
        exc.close()
        if exc.code == 429:
            raise SlowDown() from None
        if exc.code == 409:
            raise Busy() from None
        raise Unavailable() from None
    except (OSError, HTTPException, ValueError):
        raise Unavailable() from None


def signed_claims(token, keys_url, issuer, audience):
    require(isinstance(token, str) and 0 < len(token) <= 16384)
    try:
        header = jwt.get_unverified_header(token)
        require(header.get("alg") == "RS256" and isinstance(header.get("kid"), str))
        keys = jwt.PyJWKSet.from_dict(fetch(keys_url))
        key = next((k for k in keys.keys if k.key_id == header["kid"] and k.key_type == "RSA"), None)
        require(key is not None)
        claims = jwt.decode(
            token, key.key, algorithms=["RS256"], issuer=issuer, audience=audience,
            options={"strict_aud": True, "require": ["iat", "exp", "iss", "aud", "sub"]},
        )
    except (jwt.PyJWTError, ValueError, TypeError, KeyError):
        raise Unavailable() from None
    require(type(claims["iat"]) is int and type(claims["exp"]) is int)
    require(isinstance(claims["sub"], str) and 0 < len(claims["sub"].strip()) <= 255)
    return claims


def google_claims(token, client_id, nonce):
    claims = signed_claims(token, GOOGLE_KEYS, [GOOGLE, "accounts.google.com"], client_id)
    require(claims["iat"] > time.time() - TTL and claims.get("azp", client_id) == client_id)
    require(claims.get("email_verified") is True and isinstance(claims.get("email"), str))
    require(claims.get("nonce") == nonce)
    return dict(iss=GOOGLE, sub=claims["sub"], email=claims["email"].lower(),
                expires=min(claims["exp"], claims["iat"] + TTL))


def login_nonce(origin, challenge):
    return digest(["approval-kit/login/v1", origin, challenge])


def enrollment_nonce(binding, issuer, credential, challenge):
    return digest(["approval-kit/enroll/v1", binding, issuer, credential, challenge])


def challenge_for(origin, evaluation, nonce):
    require(isinstance(nonce, str) and re.fullmatch(NONCE, nonce))
    return bytes.fromhex(digest(["approval-kit/approve/v1", origin, urlsplit(origin).hostname, evaluation, nonce]))


def _credential(value, field):
    require(isinstance(value, dict) and len(json.dumps(value)) <= 16384)
    try:
        require(value["id"] == value["rawId"] and value["type"] == "public-key")
        require(len(decode(value["id"])) <= 1023)
        response = value["response"]
        require(isinstance(response, dict))
        client_data = loads(decode(response["clientDataJSON"]))
        require(client_data.get("crossOrigin", False) is False and "topOrigin" not in client_data)
        decode(response[field])
    except (KeyError, TypeError):
        raise Unavailable() from None


def registered(registration, challenge, origin):
    _credential(registration, "attestationObject")
    try:
        result = verify_registration_response(
            credential=registration, expected_challenge=decode(challenge),
            expected_origin=origin, expected_rp_id=urlsplit(origin).hostname, require_user_verification=True,
        )
        decoded_public_key_to_cryptography(decode_credential_public_key(result.credential_public_key))
    except (WebAuthnException, ValueError, TypeError, KeyError, IndexError, OverflowError):
        raise Unavailable() from None
    require(encode(result.credential_id) == registration["id"])
    return dict(credential_id=registration["id"], public_key=encode(result.credential_public_key))


def verify_proof(origin, evaluation, proof, anchor):
    require(isinstance(proof, dict) and isinstance(anchor, dict))
    assertion = proof.get("assertion")
    _credential(assertion, "signature")
    require(assertion["id"] == anchor.get("credential_id"))
    try:
        result = verify_authentication_response(
            credential=assertion, expected_challenge=challenge_for(origin, evaluation, proof.get("nonce")),
            expected_origin=origin, expected_rp_id=urlsplit(origin).hostname,
            credential_public_key=decode(anchor["public_key"]), credential_current_sign_count=0,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, TypeError, KeyError, IndexError, OverflowError):
        raise Unavailable() from None
    require(result.user_verified and hmac.compare_digest(result.credential_id, decode(anchor["credential_id"])))
