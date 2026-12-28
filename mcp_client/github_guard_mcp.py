"""Lightweight local stdio MCP client for Agent GitHub Guard.

Run inside the agent sandbox with agent credentials only. Never give this process
GitHub App private keys, installation tokens, enrollment credentials, or store access.
"""

import json
import os
import re
import threading
import time
from http.client import HTTPException
from pathlib import Path
from typing import Annotated, Literal
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

REPO_PATTERN = r"^[A-Za-z0-9._-]{1,100}$"
REQUEST_ID_PATTERN = r"^[A-Za-z0-9_-]{32}$"
GRANT_ID_PATTERN = r"^[A-Za-z0-9_-]{16,64}$"
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")

REVIEW_GUIDANCE = (
    "Display user_code, verification_uri, and expires_at to the user. Never claim that a push "
    "notification was delivered. On a separate trusted device, the user can either open an optional "
    "Approval Kit notification and visually compare the displayed user_code with the code shown here, "
    "or enter user_code manually at the bookmarked verification_uri. They must check the exact "
    "repository, scope, duration, and reason before confirming with a passkey. Never sign in or "
    "approve on the user's behalf."
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _open_outbound(request: Request, timeout: int = 30):
    return build_opener(_NoRedirect()).open(request, timeout=timeout)


def _open_local_msi(request: Request, timeout: int = 10):
    return build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=timeout)


class _ManagedIdentityTokenCache:
    def __init__(self, resource: str, client_id: str | None = None, opener=None):
        self._resource = resource
        self._client_id = client_id or ""
        if self._client_id and not GUID_RE.fullmatch(self._client_id):
            raise ValueError("Invalid AZURE_CLIENT_ID")
        self._opener = opener or _open_local_msi
        self._lock = threading.Lock()
        self._token: str | None = None
        self._expires_on: float = 0.0

    def __call__(self) -> str:
        with self._lock:
            if self._token and self._expires_on > time.time() + 300:
                return self._token

        params = {"resource": self._resource, "api-version": "2019-08-01"}
        if self._client_id:
            params["client_id"] = self._client_id
        endpoint = os.environ["IDENTITY_ENDPOINT"]
        header = os.environ["IDENTITY_HEADER"]
        req = Request(f"{endpoint}?{urlencode(params)}", headers={"X-IDENTITY-HEADER": header})
        with self._opener(req, timeout=10) as response:
            if response.status != 200:
                raise RuntimeError("Managed identity token request failed")
            data = json.loads(response.read(65536).decode("utf-8"))
        token = data.get("access_token")
        expires_on = float(data.get("expires_on", 0))
        if not isinstance(token, str) or not token:
            raise RuntimeError("Malformed managed identity token response")
        with self._lock:
            self._token = token
            self._expires_on = expires_on
        return token


class GuardHttpClient:
    """HTTP client calling Agent GitHub Guard agent endpoints."""

    def __init__(
        self,
        base_url: str,
        *,
        token_provider=None,
        egress_proxy: bool = False,
        opener=None,
        timeout: int = 30,
    ):
        cleaned = base_url.rstrip("/")
        parts = urlsplit(cleaned)
        if parts.username is not None or not parts.hostname or parts.query or parts.fragment:
            raise ValueError("Invalid GITHUB_GUARD_URL")
        if egress_proxy:
            if parts.scheme != "https":
                raise ValueError("HTTPS GITHUB_GUARD_URL is required in egress_proxy auth mode")
            if token_provider is not None:
                raise ValueError("Cannot combine egress_proxy mode with a local token_provider")
        else:
            if parts.scheme != "https" and not (
                parts.scheme == "http" and parts.hostname in {"127.0.0.1", "localhost", "::1"}
            ):
                raise ValueError("GITHUB_GUARD_URL must use HTTPS (or loopback HTTP for local development)")
            if not callable(token_provider):
                raise ValueError("A callable token_provider is required unless egress_proxy=True")
        self._base_url = cleaned
        self._token_provider = token_provider
        self._egress_proxy = bool(egress_proxy)
        self._opener = opener or _open_outbound
        self._timeout = timeout

    @classmethod
    def from_env(cls, env=None) -> "GuardHttpClient":
        env = os.environ if env is None else env
        base_url = env.get("GITHUB_GUARD_URL", "").strip()
        if not base_url:
            raise ValueError("Missing GITHUB_GUARD_URL")

        auth_mode = env.get("GITHUB_GUARD_AUTH_MODE", "").strip().lower()
        if auth_mode == "egress_proxy":
            return cls(base_url, egress_proxy=True)
        if auth_mode not in {"", "token", "managed_identity"}:
            raise ValueError(
                "Invalid GITHUB_GUARD_AUTH_MODE; expected 'egress_proxy', 'token', or 'managed_identity'"
            )

        token_file = env.get("GITHUB_GUARD_AGENT_TOKEN_FILE", "").strip()
        token_raw = env.get("GITHUB_GUARD_AGENT_TOKEN", "").strip()
        resource = env.get("GITHUB_GUARD_RESOURCE", "").strip()

        if auth_mode != "managed_identity" and token_file:
            path = Path(token_file)
            if not path.is_absolute() or path.is_symlink():
                raise ValueError("GITHUB_GUARD_AGENT_TOKEN_FILE must be an absolute non-symlink path")
            token = path.read_text(encoding="ascii").strip()
            token_provider = lambda: token
        elif auth_mode != "managed_identity" and token_raw:
            token_provider = lambda: token_raw
        elif auth_mode != "token" and resource:
            if not base_url.startswith("https://"):
                raise ValueError("HTTPS GITHUB_GUARD_URL is required with Managed Identity")
            token_provider = _ManagedIdentityTokenCache(resource, env.get("AZURE_CLIENT_ID", "").strip() or None)
        else:
            raise ValueError(
                "Configure GITHUB_GUARD_AUTH_MODE=egress_proxy, GITHUB_GUARD_AGENT_TOKEN_FILE, "
                "GITHUB_GUARD_AGENT_TOKEN, or GITHUB_GUARD_RESOURCE"
            )

        return cls(base_url, token_provider=token_provider)

    def _call(self, method: str, path: str, payload: dict | None = None) -> dict:
        try:
            headers = {
                "Accept": "application/json",
            }
            if not self._egress_proxy and self._token_provider is not None:
                headers["Authorization"] = "Bearer " + self._token_provider()
            data = None
            if payload is not None:
                headers["Content-Type"] = "application/json"
                data = json.dumps(payload, allow_nan=False).encode("utf-8")
            req = Request(f"{self._base_url}{path}", data=data, headers=headers, method=method)
            with self._opener(req, timeout=self._timeout) as response:
                raw = response.read(131073)
                if len(raw) > 131072:
                    raise ToolError("Agent GitHub Guard response exceeded size limit.")
                result = json.loads(raw.decode("utf-8"))
                if not isinstance(result, dict):
                    raise ToolError("Invalid response from Agent GitHub Guard.")
                return result
        except ToolError:
            raise
        except HTTPError as exc:
            detail = None
            try:
                with exc:
                    err_raw = exc.read(1024)
                parsed = json.loads(err_raw.decode("utf-8"))
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
                    detail = parsed["error"]
            except Exception:
                detail = None
            fallback = {
                400: "Invalid request parameters.",
                401: "Agent authentication failed.",
                403: "Action rejected by Agent GitHub Guard policy.",
                409: "Another approval request is still active.",
                429: "Rate limit reached. Wait before retrying.",
                503: "Agent GitHub Guard temporarily unavailable.",
            }.get(exc.code, f"Agent GitHub Guard request failed ({exc.code}).")
            raise ToolError(detail or fallback) from None
        except (OSError, HTTPException, URLError, ValueError, KeyError):
            raise ToolError("Agent GitHub Guard unavailable.") from None

    def get_policy(self) -> dict:
        return self._call("GET", "/api/policy")

    def request_write_access(self, *, repo: str, duration_hours: int, scope: str, reason: str) -> dict:
        return self._call(
            "POST",
            "/api/write-grants/request",
            {
                "repo": repo,
                "duration_hours": duration_hours,
                "scope": scope,
                "reason": reason,
            },
        )

    def check_write_access(self, *, request_id: str) -> dict:
        return self._call("POST", "/api/write-grants/claim", {"request_id": request_id})

    def revoke_write_grant(
        self,
        *,
        repo: str | None = None,
        grant_id: str | None = None,
        revoke_all: bool = False,
    ) -> dict:
        payload: dict = {}
        if repo is not None:
            payload["repo"] = repo
        if grant_id is not None:
            payload["grant_id"] = grant_id
        if revoke_all:
            payload["all"] = True
        return self._call("POST", "/api/write-grants/revoke", payload)


def create_server(client: GuardHttpClient, *, policy_hint: dict | None = None) -> MCPServer:
    policy = policy_hint or {}
    owner = policy.get("allowed_owner")
    max_hours = policy.get("max_grant_hours", 24)
    if type(max_hours) is not int or not 1 <= max_hours <= 24:
        max_hours = 24

    owner_note = f" Allowed GitHub owner: '{owner}'." if isinstance(owner, str) and owner else ""
    limits_note = (
        f" Default access is read-only everywhere (public & private repos under the allowed owner)."
        f"{owner_note} Write access requires explicit per-repository human approval (1-{max_hours} hours). "
        "Denied git push or API calls never auto-request approval. "
        "Workflows (.github/workflows/*), secrets, variables, hooks, keys, environments, pages, "
        "collaborators, branch protection, and rulesets are permanently blocked."
    )

    server = MCPServer(
        "Agent GitHub Guard",
        log_level="ERROR",
        instructions=(
            "GitHub credentials stay outside the sandbox and are injected by the egress guard."
            + limits_note
        ),
    )

    @server.tool(
        name="github_policy",
        description=(
            "Inspect current GitHub Guard policy, allowed owner, read-only permissions, permanently "
            "blocked write paths, max grant duration, and active temporary write leases. "
            "Read-only; never starts an approval or notifies anyone."
        ),
    )
    def github_policy() -> dict:
        return client.get_policy()

    @server.tool(
        name="github_request_write_access",
        description=(
            f"Request temporary write access (1-{max_hours} hours) to ONE repository under the allowed owner. "
            "Scopes: 'contents_write' (git push and contents/git REST writes) or 'contents_and_pr_write' "
            "(also permits REST pull request writes; GraphQL stays read-only). "
            "Permanently blocked even with a grant: .github/workflows/*, /actions/workflows, /actions/secrets, "
            "/actions/variables, /hooks, /keys, /environments, /pages, /transfer, /collaborators, "
            "/branches/*/protection, /rulesets. "
            "Only call intentionally when write access is needed; denied git pushes never auto-request approval. "
            + REVIEW_GUIDANCE
        ),
    )
    def github_request_write_access(
        repo: Annotated[
            str,
            Field(
                pattern=REPO_PATTERN,
                description="Single repository name under the allowed owner (without owner prefix or .git suffix).",
            ),
        ],
        duration_hours: Annotated[
            int,
            Field(
                ge=1,
                le=max_hours,
                strict=True,
                description=f"Requested lease duration in whole hours (1 to {max_hours}).",
            ),
        ],
        scope: Annotated[
            Literal["contents_write", "contents_and_pr_write"],
            Field(
                description=(
                    "'contents_write' grants contents:write + metadata:read; "
                    "'contents_and_pr_write' additionally grants pull_requests:write (REST only, never workflows)."
                )
            ),
        ],
        reason: Annotated[
            str,
            Field(
                min_length=3,
                max_length=240,
                description="Short human-reviewable reason shown to the owner during passkey approval.",
            ),
        ],
    ) -> dict:
        if repo in {".", ".."}:
            raise ToolError("Invalid repository name.")
        return client.request_write_access(
            repo=repo,
            duration_hours=duration_hours,
            scope=scope,
            reason=reason,
        )

    @server.tool(
        name="github_check_write_access",
        description=(
            "Check or claim an approval request returned by github_request_write_access. "
            "Wait at least the returned interval (5 seconds) between polls, never overlap polls, "
            "and stop on error, denial, or expiry. When approved, activates the single-repo write lease immediately."
        ),
    )
    def github_check_write_access(
        request_id: Annotated[
            str,
            Field(
                pattern=REQUEST_ID_PATTERN,
                description="Exact 32-character request_id returned by github_request_write_access.",
            ),
        ],
    ) -> dict:
        return client.check_write_access(request_id=request_id)

    @server.tool(
        name="github_revoke_write_grant",
        description=(
            "Immediately revoke active write lease(s) and purge cached write tokens. "
            "Specify exactly ONE selector: repo, grant_id, or revoke_all=true. "
            "Takes effect immediately (egress decisions use cacheTtlSeconds=0)."
        ),
    )
    def github_revoke_write_grant(
        repo: Annotated[
            str | None,
            Field(pattern=REPO_PATTERN, description="Revoke the active lease for this single repository."),
        ] = None,
        grant_id: Annotated[
            str | None,
            Field(pattern=GRANT_ID_PATTERN, description="Revoke the active lease with this exact grant_id."),
        ] = None,
        revoke_all: Annotated[
            bool,
            Field(description="Set true (without repo or grant_id) to revoke all active write leases."),
        ] = False,
    ) -> dict:
        selectors = int(repo is not None) + int(grant_id is not None) + int(revoke_all is True)
        if selectors != 1:
            raise ToolError("Specify exactly one of repo, grant_id, or revoke_all=true.")
        if repo in {".", ".."}:
            raise ToolError("Invalid repository name.")
        return client.revoke_write_grant(repo=repo, grant_id=grant_id, revoke_all=revoke_all)

    return server


def main() -> None:
    client = GuardHttpClient.from_env()
    try:
        policy_hint = client.get_policy()
    except ToolError:
        policy_hint = None
    server = create_server(client, policy_hint=policy_hint)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
