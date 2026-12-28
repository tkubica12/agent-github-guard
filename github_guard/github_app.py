"""GitHub App RS256 JWT signing, short-lived installation token minting, and safe in-memory caching."""

import json
import threading
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from .azure import open_request
from .config import ALLOWED_READ_PERMISSIONS, DEFAULT_READ_PERMISSIONS, REQUIRED_READ_PERMISSIONS
from .leases import VALID_SCOPES, validate_repo_name

FORBIDDEN_PERMISSIONS = frozenset(
    {
        "workflows",
        "secrets",
        "administration",
        "environments",
        "packages",
        "pages",
        "dependabot_secrets",
        "codespaces_secrets",
        "repository_hooks",
        "members",
    }
)

WRITE_SCOPE_PERMISSIONS: dict[str, dict[str, str]] = {
    "contents_write": {
        "contents": "write",
        "metadata": "read",
    },
    "contents_and_pr_write": {
        "contents": "write",
        "metadata": "read",
        "pull_requests": "write",
    },
}


class TokenMintError(RuntimeError):
    """Raised when a GitHub App installation access token cannot be safely minted."""


def _parse_iso_epoch(value: str) -> float:
    if not isinstance(value, str) or not value:
        raise TokenMintError("Missing token expiration timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise TokenMintError("Malformed token expiration timestamp") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class GitHubAppTokenProvider:
    """Mints short-lived, least-privilege GitHub App installation access tokens."""

    def __init__(
        self,
        *,
        app_id: int,
        installation_id: int,
        private_key_pem: str,
        read_permissions: dict[str, str] | None = None,
        api_base_url: str = "https://api.github.com",
        expiry_margin_seconds: int = 120,
        opener=None,
        clock=time.time,
    ):
        if type(app_id) is not int or app_id <= 0:
            raise ValueError("app_id must be a positive integer")
        if type(installation_id) is not int or installation_id <= 0:
            raise ValueError("installation_id must be a positive integer")
        if type(expiry_margin_seconds) is not int or expiry_margin_seconds < 0:
            raise ValueError("expiry_margin_seconds must be a non-negative integer")

        try:
            key = load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
        except Exception as exc:
            raise ValueError("Invalid GitHub App RSA private key PEM") from exc
        if not isinstance(key, RSAPrivateKey):
            raise ValueError("GitHub App private key must be an RSA key")

        if read_permissions is None:
            perms = {name: "read" for name in DEFAULT_READ_PERMISSIONS}
        else:
            if not isinstance(read_permissions, dict) or not read_permissions:
                raise ValueError("read_permissions must be a non-empty dict")
            perms = {}
            for k, v in read_permissions.items():
                if k not in ALLOWED_READ_PERMISSIONS or k in FORBIDDEN_PERMISSIONS or v != "read":
                    raise ValueError(f"Disallowed read permission: {k}={v}")
                perms[k] = "read"
            if not REQUIRED_READ_PERMISSIONS <= perms.keys():
                raise ValueError("read_permissions must include contents and metadata")

        self._app_id = app_id
        self._installation_id = installation_id
        self._private_key = key
        self._read_permissions = dict(perms)
        self._api_base_url = api_base_url.rstrip("/")
        self._expiry_margin = expiry_margin_seconds
        self._opener = opener or open_request
        self._clock = clock

        self._lock = threading.Lock()
        self._cache: dict[tuple, tuple[str, float]] = {}

    @property
    def read_permissions(self) -> dict[str, str]:
        return dict(self._read_permissions)

    def create_app_jwt(self) -> str:
        now = int(self._clock())
        payload = {
            "iat": now - 60,
            "exp": now + 540,
            "iss": str(self._app_id),
        }
        return jwt.encode(payload, self._private_key, algorithm="RS256")

    def _mint_installation_token(
        self,
        *,
        permissions: dict[str, str],
        repositories: list[str] | None = None,
    ) -> tuple[str, float]:
        # Hard guard: never request forbidden permissions under any code path.
        if FORBIDDEN_PERMISSIONS & permissions.keys():
            raise TokenMintError("Refusing to request forbidden GitHub permission")

        body: dict = {"permissions": dict(permissions)}
        if repositories is not None:
            if len(repositories) != 1:
                raise TokenMintError("Write token must target exactly one repository")
            body["repositories"] = [validate_repo_name(repositories[0])]

        url = f"{self._api_base_url}/app/installations/{self._installation_id}/access_tokens"
        headers = {
            "Authorization": "Bearer " + self.create_app_jwt(),
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "agent-github-guard",
            "Content-Type": "application/json",
        }
        req = Request(url, data=json.dumps(body, allow_nan=False).encode("utf-8"), headers=headers, method="POST")

        try:
            with self._opener(req, timeout=15) as response:
                if response.status != 201:
                    raise TokenMintError(f"Unexpected GitHub token status: {response.status}")
                data = json.loads(response.read(65536).decode("utf-8"))
        except HTTPError as exc:
            exc.close()
            raise TokenMintError(f"GitHub token API error ({exc.code})") from None
        except (URLError, OSError, ValueError) as exc:
            raise TokenMintError("GitHub token API request failed") from exc

        token = data.get("token")
        if not isinstance(token, str) or not token.strip():
            raise TokenMintError("GitHub token API returned empty token")
        expires_epoch = _parse_iso_epoch(data.get("expires_at", ""))

        # Defense-in-depth: validate returned permissions never exceed requested ceiling.
        returned_perms = data.get("permissions")
        if isinstance(returned_perms, dict):
            if FORBIDDEN_PERMISSIONS & returned_perms.keys():
                raise TokenMintError("GitHub returned forbidden permission on installation token")
            for perm_name, perm_level in returned_perms.items():
                expected_level = permissions.get(perm_name)
                if expected_level is None or perm_level != expected_level:
                    raise TokenMintError("GitHub returned unexpected permission level")

        return token, expires_epoch

    def get_read_token(self) -> str:
        cache_key = ("read",)
        now = self._clock()
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached and now < cached[1] - self._expiry_margin:
                return cached[0]

        token, expires_epoch = self._mint_installation_token(permissions=self._read_permissions)
        with self._lock:
            self._cache[cache_key] = (token, expires_epoch)
        return token

    def get_write_token(self, *, repo: str, scope: str, grant_id: str, lease_expires_at: int) -> str:
        repo = validate_repo_name(repo)
        if scope not in VALID_SCOPES:
            raise ValueError("Invalid write scope")
        if not isinstance(grant_id, str) or not grant_id:
            raise ValueError("Invalid grant_id")
        now = self._clock()
        if now >= lease_expires_at:
            raise TokenMintError("Write lease has expired")

        cache_key = ("write", repo.lower(), scope, grant_id)
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached and now < min(cached[1] - self._expiry_margin, float(lease_expires_at)):
                return cached[0]

        permissions = WRITE_SCOPE_PERMISSIONS[scope]
        token, expires_epoch = self._mint_installation_token(permissions=permissions, repositories=[repo])
        effective_expiry = min(expires_epoch, float(lease_expires_at))
        with self._lock:
            # Re-verify clock after network call so an expired lease is never cached.
            if self._clock() >= lease_expires_at:
                raise TokenMintError("Write lease expired during token minting")
            self._cache[cache_key] = (token, effective_expiry)
        return token

    def invalidate_write_tokens(
        self,
        *,
        repo: str | None = None,
        grant_id: str | None = None,
        all_write: bool = False,
    ) -> int:
        target_repo = repo.lower() if repo is not None else None
        removed = 0
        with self._lock:
            for key in list(self._cache.keys()):
                if key[0] != "write":
                    continue
                if (
                    all_write
                    or (target_repo is not None and key[1] == target_repo)
                    or (grant_id is not None and key[3] == grant_id)
                ):
                    del self._cache[key]
                    removed += 1
        return removed

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()
