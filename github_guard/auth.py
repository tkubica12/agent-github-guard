"""Authentication and strict caller-class separation for Entra JWT v2 and local token modes."""

import hashlib
import hmac
import re
from dataclasses import dataclass

import jwt

GUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
AUDIENCE_RE = re.compile(r"^(?:api://)?([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$")
ROLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
LOCAL_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
CALLER_CLASSES = frozenset({"agent", "egress", "enrollment"})


class AuthError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


@dataclass(frozen=True)
class Caller:
    principal_id: str
    caller_class: str
    subject: str
    role: str | None = None


def _extract_bearer(auth_header: str | None) -> str:
    if not isinstance(auth_header, str) or not auth_header.startswith("Bearer "):
        raise AuthError(401, "Authentication required.")
    token = auth_header[7:]
    if not token or len(token) > 16384 or any(c.isspace() for c in token):
        raise AuthError(401, "Authentication required.")
    return token


def _validate_oid_set(values, name: str) -> frozenset[str]:
    result = frozenset(v.strip().lower() for v in values if isinstance(v, str) and v.strip())
    if not result:
        raise ValueError(f"{name} must contain at least one object ID")
    for oid in result:
        if not GUID_RE.fullmatch(oid):
            raise ValueError(f"Invalid object ID in {name}")
    return result


def _validate_role(role: str, name: str) -> str:
    if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
        raise ValueError(f"Invalid role name for {name}")
    return role


class EntraAuthenticator:
    """Validates Microsoft Entra ID v2.0 app-only JWTs with tenant, audience, role, and OID checks."""

    def __init__(
        self,
        *,
        tenant_id: str,
        audience: str,
        agent_object_ids,
        egress_object_ids,
        enrollment_object_ids,
        agent_role: str = "GitHubGuard.Agent",
        egress_role: str = "GitHubGuard.EgressHook",
        enrollment_role: str = "GitHubGuard.OwnerEnrollment",
        jwks_client=None,
    ):
        if not isinstance(tenant_id, str) or not GUID_RE.fullmatch(tenant_id):
            raise ValueError("Invalid ENTRA_TENANT_ID")
        if not isinstance(audience, str):
            raise ValueError("Invalid ENTRA_AUDIENCE")
        aud_match = AUDIENCE_RE.fullmatch(audience.strip())
        if not aud_match:
            raise ValueError("Invalid ENTRA_AUDIENCE; expected '<guid>' or 'api://<guid>'")

        self.tenant_id = tenant_id.lower()
        # Entra ID v2.0 tokens carry the application's client ID GUID in 'aud' without the 'api://' prefix.
        self.audience = aud_match.group(1).lower()
        self.issuer = f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"

        self.agent_object_ids = _validate_oid_set(agent_object_ids, "ENTRA_AGENT_OBJECT_IDS")
        self.egress_object_ids = _validate_oid_set(egress_object_ids, "ENTRA_EGRESS_OBJECT_IDS")
        self.enrollment_object_ids = _validate_oid_set(enrollment_object_ids, "ENTRA_ENROLLMENT_OBJECT_IDS")

        self.agent_role = _validate_role(agent_role, "ENTRA_AGENT_ROLE")
        self.egress_role = _validate_role(egress_role, "ENTRA_EGRESS_ROLE")
        self.enrollment_role = _validate_role(enrollment_role, "ENTRA_ENROLLMENT_ROLE")

        # Hard separation: the enrollment caller (Agent Approval Kit) must NEVER overlap agent or egress callers.
        if self.enrollment_object_ids & (self.agent_object_ids | self.egress_object_ids):
            raise ValueError("Enrollment object IDs must be disjoint from agent and egress object IDs")
        if self.enrollment_role in {self.agent_role, self.egress_role}:
            raise ValueError("Enrollment role must be distinct from agent and egress roles")

        self._class_policy = {
            "agent": (self.agent_object_ids, self.agent_role),
            "egress": (self.egress_object_ids, self.egress_role),
            "enrollment": (self.enrollment_object_ids, self.enrollment_role),
        }
        self._jwks_client = jwks_client or jwt.PyJWKClient(
            f"https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys",
            timeout=3,
            lifespan=300,
            cache_keys=False,
            cooldown_duration=5,
        )

    def authenticate(
        self,
        auth_header: str | None,
        caller_class: str,
        *,
        remote_addr: str | None = None,
        has_origin: bool = False,
    ) -> Caller:
        if caller_class not in CALLER_CLASSES:
            raise ValueError(f"Unknown caller class: {caller_class}")
        token = _extract_bearer(auth_header)

        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str) or not header["kid"]:
                raise AuthError(401, "Authentication required.")
            signing_key = self._jwks_client.get_signing_key(header["kid"])
            if signing_key.key_type != "RSA":
                raise AuthError(401, "Authentication required.")
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                options={
                    "strict_aud": True,
                    "require": ["iat", "exp", "iss", "aud", "sub", "tid", "oid", "ver"],
                },
            )
        except AuthError:
            raise
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, OSError):
            raise AuthError(401, "Authentication required.") from None

        if claims.get("ver") != "2.0":
            raise AuthError(401, "Authentication required.")
        if not isinstance(claims.get("tid"), str) or claims["tid"].lower() != self.tenant_id:
            raise AuthError(401, "Authentication required.")
        if "scp" in claims or claims.get("idtyp", "app") != "app":
            raise AuthError(403, "Caller not allowed.")

        oid = claims.get("oid")
        if not isinstance(oid, str) or not GUID_RE.fullmatch(oid):
            raise AuthError(403, "Caller not allowed.")
        oid_lower = oid.lower()

        roles = claims.get("roles")
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            raise AuthError(403, "Caller not allowed.")

        allowed_oids, required_role = self._class_policy[caller_class]
        if caller_class == "enrollment" and oid_lower in (self.agent_object_ids | self.egress_object_ids):
            raise AuthError(403, "Caller not allowed.")
        if caller_class != "enrollment" and oid_lower in self.enrollment_object_ids:
            raise AuthError(403, "Caller not allowed.")
        if oid_lower not in allowed_oids or required_role not in roles:
            raise AuthError(403, "Caller not allowed.")

        return Caller(
            principal_id=f"entra:{self.tenant_id}:{oid_lower}",
            caller_class=caller_class,
            subject=oid_lower,
            role=required_role,
        )


class LocalTokenAuthenticator:
    """Separates agent, egress, and enrollment callers via distinct ASCII bearer tokens."""

    def __init__(
        self,
        *,
        agent_token: str,
        egress_token: str,
        enrollment_token: str,
        enrollment_loopback_only: bool = True,
    ):
        tokens = {
            "agent": agent_token,
            "egress": egress_token,
            "enrollment": enrollment_token,
        }
        for name, value in tokens.items():
            if not isinstance(value, str) or not LOCAL_TOKEN_RE.fullmatch(value):
                raise ValueError(f"Invalid local bearer token for {name}; expected 32-128 URL-safe ASCII chars")

        encoded = {name: value.encode("ascii") for name, value in tokens.items()}
        if (
            hmac.compare_digest(encoded["agent"], encoded["egress"])
            or hmac.compare_digest(encoded["agent"], encoded["enrollment"])
            or hmac.compare_digest(encoded["egress"], encoded["enrollment"])
        ):
            raise ValueError("Agent, egress, and enrollment local tokens must all be distinct")

        self._tokens = encoded
        self._enrollment_loopback_only = bool(enrollment_loopback_only)

    def authenticate(
        self,
        auth_header: str | None,
        caller_class: str,
        *,
        remote_addr: str | None = None,
        has_origin: bool = False,
    ) -> Caller:
        if caller_class not in CALLER_CLASSES:
            raise ValueError(f"Unknown caller class: {caller_class}")
        raw_token = _extract_bearer(auth_header)
        try:
            presented = raw_token.encode("ascii")
        except UnicodeEncodeError:
            raise AuthError(401, "Authentication required.") from None

        if caller_class == "enrollment":
            if has_origin:
                raise AuthError(403, "Caller not allowed.")
            if self._enrollment_loopback_only and remote_addr not in {"127.0.0.1", "::1"}:
                raise AuthError(403, "Caller not allowed.")

        expected = self._tokens[caller_class]
        if hmac.compare_digest(presented, expected):
            digest = hashlib.sha256(presented).hexdigest()
            return Caller(
                principal_id=f"local:{caller_class}:{digest}",
                caller_class=caller_class,
                subject=digest[:16],
                role=caller_class,
            )

        for other_class, other_secret in self._tokens.items():
            if other_class != caller_class and hmac.compare_digest(presented, other_secret):
                raise AuthError(403, "Caller not allowed.")

        raise AuthError(401, "Authentication required.")
