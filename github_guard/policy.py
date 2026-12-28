"""ACA Sandbox Egress Webhook (adc.egress.hook/v1) normalization and authorization policy."""

import base64
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote

from .github_app import TokenMintError
from .leases import validate_repo_name

HOOK_API_VERSION = "adc.egress.hook/v1"

METHOD_RE = re.compile(r"^[A-Z]{1,16}$")
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

MAX_PATH_LEN = 4096
MAX_QUERY_LEN = 2048

# Percent-encoded bytes forbidden inside paths: %, ., /, @, \, control chars.
FORBIDDEN_ENCODED_PATH_BYTES = frozenset({0x25, 0x2E, 0x2F, 0x40, 0x5C})
# Percent-encoded bytes forbidden inside queries: %, \, control chars.
FORBIDDEN_ENCODED_QUERY_BYTES = frozenset({0x25, 0x5C})

BLOCKED_WRITE_PATHS_SUMMARY = (
    ".github/workflows/*",
    "/actions/workflows",
    "/actions/secrets",
    "/actions/variables",
    "/hooks",
    "/keys",
    "/environments",
    "/pages",
    "/transfer",
    "/collaborators",
    "/branches/*/protection",
    "/rulesets",
)

BLOCKED_REPO_TOP_SEGMENTS = frozenset(
    {
        "hooks",
        "keys",
        "environments",
        "pages",
        "transfer",
        "collaborators",
        "invitations",
        "rulesets",
        "autolinks",
        "security-advisories",
        "automated-security-fixes",
        "vulnerability-alerts",
        "private-vulnerability-reporting",
    }
)

BLOCKED_ACTIONS_SEGMENTS = frozenset({"workflows", "secrets", "variables", "permissions", "oidc"})

# Owner-neutral read-only REST roots on api.github.com where our read-only token is safe.
SAFE_NEUTRAL_API_READ_ROOTS = frozenset(
    {
        "installation",
        "rate_limit",
        "search",
        "meta",
        "licenses",
        "gitignore",
        "zen",
        "octocat",
    }
)


class NormalizationError(ValueError):
    """Raised when an outbound request fails strict host, scheme, path, or query validation."""


@dataclass(frozen=True)
class NormalizedRequest:
    scheme: str
    host: str
    method: str
    segments: tuple[str, ...]
    query_params: tuple[tuple[str, str], ...]
    decoded_query: str


def basic_git_auth(token: str) -> str:
    raw = f"x-access-token:{token}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def bearer_auth(token: str) -> str:
    return f"Bearer {token}"


def allow_decision(reason: str) -> dict:
    return {
        "decision": {"type": "Allow"},
        "reason": reason,
        "cacheTtlSeconds": 0,
    }


def deny_decision(reason: str) -> dict:
    return {
        "decision": {"type": "Deny"},
        "reason": reason,
        "cacheTtlSeconds": 0,
    }


def transform_auth_decision(header_value: str, reason: str) -> dict:
    return {
        "decision": {
            "type": "Transform",
            "headers": [
                {
                    "operation": "Set",
                    "name": "Authorization",
                    "value": header_value,
                }
            ],
        },
        "reason": reason,
        "cacheTtlSeconds": 0,
    }


def _has_raw_control_or_ws(text: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text)


def _has_control_char(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _scan_percent_escapes(text: str, forbidden_bytes: frozenset[int]) -> None:
    i = 0
    length = len(text)
    while i < length:
        if text[i] == "%":
            if i + 2 >= length or text[i + 1] not in HEX_DIGITS or text[i + 2] not in HEX_DIGITS:
                raise NormalizationError("Malformed percent-encoding")
            byte_val = int(text[i + 1 : i + 3], 16)
            if byte_val < 0x20 or byte_val == 0x7F or byte_val in forbidden_bytes:
                raise NormalizationError("Prohibited percent-encoded character")
            i += 3
        else:
            i += 1


def normalize_host(host) -> str:
    if not isinstance(host, str) or not host or len(host) > 255:
        raise NormalizationError("Invalid host")
    if _has_raw_control_or_ws(host) or any(ch in host for ch in "@\\/?#%"):
        raise NormalizationError("Prohibited character in host")

    lowered = host.lower()
    if ":" in lowered:
        name, sep, port = lowered.partition(":")
        if ":" in port or port != "443":
            raise NormalizationError("Non-443 port rejected")
        lowered = name

    if not HOST_RE.fullmatch(lowered):
        raise NormalizationError("Invalid hostname syntax")
    return lowered


def normalize_path_and_query(path, extra_query=None) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...], str]:
    if not isinstance(path, str) or not path.startswith("/") or len(path) > MAX_PATH_LEN:
        raise NormalizationError("Invalid request path")
    if _has_raw_control_or_ws(path) or "\\" in path or "#" in path:
        raise NormalizationError("Prohibited character in path")

    raw_path, has_query, path_query = path.partition("?")
    if extra_query is not None:
        if not isinstance(extra_query, str) or len(extra_query) > MAX_QUERY_LEN:
            raise NormalizationError("Invalid query field")
        cleaned_extra = extra_query[1:] if extra_query.startswith("?") else extra_query
        if _has_raw_control_or_ws(cleaned_extra) or "\\" in cleaned_extra or "#" in cleaned_extra:
            raise NormalizationError("Prohibited character in query")
        if has_query and cleaned_extra and cleaned_extra != path_query:
            raise NormalizationError("Conflicting query parameters")
        raw_query = path_query if has_query else cleaned_extra
    else:
        raw_query = path_query

    if len(raw_query) > MAX_QUERY_LEN:
        raise NormalizationError("Query string too long")

    if "@" in raw_path or "//" in raw_path:
        raise NormalizationError("Prohibited sequence in path")
    _scan_percent_escapes(raw_path, FORBIDDEN_ENCODED_PATH_BYTES)

    try:
        decoded_path = unquote(raw_path, errors="strict")
    except UnicodeDecodeError as exc:
        raise NormalizationError("Invalid UTF-8 in path") from exc

    if not decoded_path.startswith("/") or _has_control_char(decoded_path) or "\\" in decoded_path or "@" in decoded_path or "//" in decoded_path:
        raise NormalizationError("Prohibited decoded character in path")

    trimmed = decoded_path[1:]
    if trimmed.endswith("/"):
        trimmed = trimmed[:-1]
    if not trimmed:
        segments: tuple[str, ...] = ()
    else:
        parts = trimmed.split("/")
        for seg in parts:
            if not seg or seg in {".", ".."}:
                raise NormalizationError("Path traversal segment rejected")
        segments = tuple(parts)

    _scan_percent_escapes(raw_query, FORBIDDEN_ENCODED_QUERY_BYTES)
    try:
        decoded_query = unquote(raw_query, errors="strict")
    except UnicodeDecodeError as exc:
        raise NormalizationError("Invalid UTF-8 in query") from exc
    if _has_control_char(decoded_query) or "\\" in decoded_query or "#" in decoded_query:
        raise NormalizationError("Prohibited decoded character in query")

    params = tuple(parse_qsl(raw_query, keep_blank_values=True))
    return segments, params, decoded_query


def normalize_hook_request(payload) -> NormalizedRequest:
    if not isinstance(payload, dict) or payload.get("apiVersion") != HOOK_API_VERSION:
        raise NormalizationError("Unsupported egress hook apiVersion")
    req = payload.get("request")
    if not isinstance(req, dict):
        raise NormalizationError("Missing request object")

    protocol = req.get("protocol")
    if not isinstance(protocol, str) or protocol.lower() != "http":
        raise NormalizationError("Only HTTP protocol is supported")

    scheme = req.get("scheme")
    if not isinstance(scheme, str) or scheme.lower() != "https":
        raise NormalizationError("Only HTTPS scheme is permitted")

    method = req.get("method")
    if not isinstance(method, str) or not METHOD_RE.fullmatch(method):
        raise NormalizationError("Invalid HTTP method")

    host = normalize_host(req.get("host"))
    segments, params, decoded_query = normalize_path_and_query(req.get("path"), req.get("query"))
    return NormalizedRequest(
        scheme="https",
        host=host,
        method=method,
        segments=segments,
        query_params=params,
        decoded_query=decoded_query,
    )


def _is_blocked_repo_write_subpath(subpath: tuple[str, ...]) -> str | None:
    if not subpath:
        return "Repository root modification is blocked."
    s0 = subpath[0].lower()
    s1 = subpath[1].lower() if len(subpath) > 1 else ""
    s2 = subpath[2].lower() if len(subpath) > 2 else ""

    if s0 == "contents" and len(subpath) >= 3 and s1 == ".github" and s2 == "workflows":
        return "Writing to .github/workflows/* is permanently blocked."
    if s0 == "actions" and s1 in BLOCKED_ACTIONS_SEGMENTS:
        return f"Writing to /actions/{s1} is permanently blocked."
    if s0 in {"dependabot", "codespaces"} and s1 == "secrets":
        return f"Writing to /{s0}/secrets is permanently blocked."
    if s0 in BLOCKED_REPO_TOP_SEGMENTS:
        return f"Writing to /{s0} is permanently blocked."
    if s0 == "branches" and any(seg.lower() == "protection" for seg in subpath[2:]):
        return "Modifying branch protection is permanently blocked."
    return None


def _required_write_scope(method: str, subpath: tuple[str, ...]) -> str | None:
    """Return 'contents_write' or 'contents_and_pr_write' for allowlisted REST write endpoints, else None."""
    if not subpath:
        return None
    s0 = subpath[0]

    # Contents & Git database writes (contents_write).
    if s0 == "contents" and len(subpath) >= 2 and method in {"PUT", "DELETE"}:
        return "contents_write"
    if s0 == "git":
        if method == "POST" and subpath in {
            ("git", "blobs"),
            ("git", "trees"),
            ("git", "commits"),
            ("git", "refs"),
            ("git", "tags"),
        }:
            return "contents_write"
        if method in {"PATCH", "DELETE"} and len(subpath) >= 3 and subpath[1] == "refs":
            return "contents_write"
    if method == "POST" and subpath == ("merges",):
        return "contents_write"

    # Pull Request writes (contents_and_pr_write).
    if s0 == "pulls":
        if method == "POST" and len(subpath) == 1:
            return "contents_and_pr_write"
        if len(subpath) == 2 and subpath[1].isdigit() and method == "PATCH":
            return "contents_and_pr_write"
        if len(subpath) == 3 and subpath[1].isdigit():
            if method == "PUT" and subpath[2] in {"update-branch", "merge"}:
                return "contents_and_pr_write"
            if method == "POST" and subpath[2] in {"comments", "reviews", "requested_reviewers"}:
                return "contents_and_pr_write"
            if method == "DELETE" and subpath[2] == "requested_reviewers":
                return "contents_and_pr_write"
        if len(subpath) == 3 and subpath[1] == "comments" and subpath[2].isdigit() and method in {"PATCH", "DELETE"}:
            return "contents_and_pr_write"
        if len(subpath) == 4 and subpath[1].isdigit() and subpath[2] == "reviews" and subpath[3].isdigit() and method == "PUT":
            return "contents_and_pr_write"
        if len(subpath) == 5 and subpath[1].isdigit() and subpath[2] == "reviews" and subpath[3].isdigit():
            if method == "POST" and subpath[4] == "events":
                return "contents_and_pr_write"
            if method == "PUT" and subpath[4] == "dismissals":
                return "contents_and_pr_write"

    return None


class EgressPolicyEngine:
    """Evaluates adc.egress.hook/v1 requests. Never triggers approvals or notifications."""

    def __init__(
        self,
        *,
        allowed_owner: str,
        lease_store,
        token_provider,
        enable_copilot_mcp_readonly: bool = False,
    ):
        self._allowed_owner = allowed_owner
        self._allowed_owner_lower = allowed_owner.lower()
        self._leases = lease_store
        self._tokens = token_provider
        self._enable_copilot_mcp_readonly = bool(enable_copilot_mcp_readonly)

    def evaluate(self, payload) -> dict:
        try:
            req = normalize_hook_request(payload)
        except NormalizationError as exc:
            return deny_decision(f"Request rejected: {exc}")

        try:
            if req.host == "github.com":
                return self._evaluate_github_web(req)
            if req.host == "api.github.com":
                return self._evaluate_github_api(req)
            if req.host == "api.githubcopilot.com":
                return self._evaluate_copilot_mcp(req)
            return deny_decision("Destination host is not allowed.")
        except TokenMintError:
            return deny_decision("GitHub token minting unavailable.")
        except Exception:
            return deny_decision("Policy evaluation unavailable.")

    def _mentions_receive_pack(self, req: NormalizedRequest) -> bool:
        if any("git-receive-pack" in seg.lower() for seg in req.segments):
            return True
        if "git-receive-pack" in req.decoded_query.lower():
            return True
        return any("git-receive-pack" in k.lower() or "git-receive-pack" in v.lower() for k, v in req.query_params)

    def _authorize_repo_write(self, repo: str, required_scope: str) -> tuple[dict | None, str | None]:
        lease = self._leases.get_active(repo)
        if lease is None:
            return None, "No active write lease for repository."
        if required_scope == "contents_and_pr_write" and lease["scope"] != "contents_and_pr_write":
            return None, "Active write lease does not grant pull request write scope."
        return lease, None

    def _evaluate_github_web(self, req: NormalizedRequest) -> dict:
        receive_pack = self._mentions_receive_pack(req)
        segments = req.segments

        if len(segments) == 0:
            if req.method in {"GET", "HEAD"} and not receive_pack:
                return allow_decision("Public github.com root read allowed without credentials.")
            return deny_decision("Method not allowed on github.com root.")

        owner = segments[0]
        if owner.lower() != self._allowed_owner_lower:
            if receive_pack:
                return deny_decision("Push to foreign owner is denied.")
            if req.method in {"GET", "HEAD"}:
                return allow_decision("Foreign owner read allowed without credentials.")
            if req.method == "POST" and len(segments) == 3 and segments[2] == "git-upload-pack":
                return allow_decision("Foreign owner git-upload-pack allowed without credentials.")
            return deny_decision("Write method to foreign owner is denied.")

        if len(segments) == 1:
            if req.method in {"GET", "HEAD"} and not receive_pack:
                return allow_decision("Owner profile read allowed without credentials.")
            return deny_decision("Method not allowed on owner root.")

        repo_raw = segments[1]
        repo = repo_raw[:-4] if repo_raw.lower().endswith(".git") else repo_raw
        try:
            repo = validate_repo_name(repo)
        except ValueError:
            return deny_decision("Invalid repository name.")

        subpath = segments[2:]

        if subpath == ("info", "refs"):
            if req.method not in {"GET", "HEAD"}:
                return deny_decision("Only GET/HEAD allowed on /info/refs.")
            services = [v for k, v in req.query_params if k.lower() == "service"]
            if len(services) > 1:
                return deny_decision("Ambiguous git service parameter.")
            service = services[0] if services else ""
            if service == "git-receive-pack" or receive_pack:
                lease, err = self._authorize_repo_write(repo, "contents_write")
                if err is not None:
                    return deny_decision(err)
                token = self._tokens.get_write_token(
                    repo=lease["repo"],
                    scope=lease["scope"],
                    grant_id=lease["grant_id"],
                    lease_expires_at=lease["expires_at"],
                )
                return transform_auth_decision(basic_git_auth(token), "Approved write lease for git-receive-pack.")
            if service == "git-upload-pack":
                token = self._tokens.get_read_token()
                return transform_auth_decision(basic_git_auth(token), "Read-only git discovery.")
            if service == "":
                # ACA egress webhook strips query strings from request.path; use a repo-scoped write
                # token when an active write lease exists, otherwise fall back to a read-only token
                # (GitHub rejects git-receive-pack with 403 on read-only tokens).
                lease = self._leases.get_active(repo)
                if lease is not None:
                    token = self._tokens.get_write_token(
                        repo=lease["repo"],
                        scope=lease["scope"],
                        grant_id=lease["grant_id"],
                        lease_expires_at=lease["expires_at"],
                    )
                    return transform_auth_decision(
                        basic_git_auth(token),
                        "Approved write lease for repository git discovery.",
                    )
                token = self._tokens.get_read_token()
                return transform_auth_decision(basic_git_auth(token), "Read-only git discovery.")
            return deny_decision("Unsupported git service parameter.")

        if subpath == ("git-upload-pack",):
            if req.method == "POST" and not receive_pack:
                token = self._tokens.get_read_token()
                return transform_auth_decision(basic_git_auth(token), "Read-only git-upload-pack.")
            return deny_decision("Invalid git-upload-pack request.")

        if subpath == ("git-receive-pack",):
            if req.method != "POST":
                return deny_decision("Only POST allowed on git-receive-pack.")
            lease, err = self._authorize_repo_write(repo, "contents_write")
            if err is not None:
                return deny_decision(err)
            token = self._tokens.get_write_token(
                repo=lease["repo"],
                scope=lease["scope"],
                grant_id=lease["grant_id"],
                lease_expires_at=lease["expires_at"],
            )
            return transform_auth_decision(basic_git_auth(token), "Approved write lease for git-receive-pack.")

        if receive_pack:
            return deny_decision("Unexpected git-receive-pack path.")

        if req.method in {"GET", "HEAD"}:
            token = self._tokens.get_read_token()
            return transform_auth_decision(basic_git_auth(token), "Read-only repository access.")

        return deny_decision("Write operation on github.com is denied.")

    def _evaluate_github_api(self, req: NormalizedRequest) -> dict:
        segments = req.segments

        # GraphQL is strictly read-only: always inject read-only token, never write token.
        if segments == ("graphql",):
            if req.method == "POST":
                token = self._tokens.get_read_token()
                return transform_auth_decision(bearer_auth(token), "Read-only GraphQL query.")
            return deny_decision("Only POST is allowed on /graphql.")

        # Reject numeric repository ID endpoints to prevent owner/path bypass.
        if segments and segments[0].lower() == "repositories":
            return deny_decision("Numeric /repositories endpoints are denied; use /repos/{owner}/{repo}.")

        # Repository-scoped REST endpoints.
        if segments and segments[0] == "repos":
            if len(segments) < 3:
                return deny_decision("Incomplete /repos path.")
            owner, repo = segments[1], segments[2]
            subpath = segments[3:]
            if owner.lower() != self._allowed_owner_lower:
                if req.method in {"GET", "HEAD"}:
                    return allow_decision("Foreign owner API read allowed without credentials.")
                return deny_decision("Write to foreign owner repository is denied.")

            try:
                repo = validate_repo_name(repo)
            except ValueError:
                return deny_decision("Invalid repository name.")

            if req.method in {"GET", "HEAD"}:
                token = self._tokens.get_read_token()
                return transform_auth_decision(bearer_auth(token), "Read-only repository API access.")

            if req.method in {"POST", "PUT", "PATCH", "DELETE"}:
                blocked_reason = _is_blocked_repo_write_subpath(subpath)
                if blocked_reason is not None:
                    return deny_decision(blocked_reason)

                required_scope = _required_write_scope(req.method, subpath)
                if required_scope is None:
                    return deny_decision("API write endpoint is not permitted.")

                lease, err = self._authorize_repo_write(repo, required_scope)
                if err is not None:
                    return deny_decision(err)
                token = self._tokens.get_write_token(
                    repo=lease["repo"],
                    scope=lease["scope"],
                    grant_id=lease["grant_id"],
                    lease_expires_at=lease["expires_at"],
                )
                return transform_auth_decision(bearer_auth(token), "Approved write lease for repository API write.")

            return deny_decision("HTTP method not allowed on repository API.")

        # Owner-scoped user/org endpoints.
        if segments and segments[0] in {"users", "orgs"}:
            if len(segments) < 2:
                if req.method in {"GET", "HEAD"}:
                    return allow_decision("Unscoped directory read allowed without credentials.")
                return deny_decision("Write method denied.")
            if segments[1].lower() != self._allowed_owner_lower:
                if req.method in {"GET", "HEAD"}:
                    return allow_decision("Foreign user/org read allowed without credentials.")
                return deny_decision("Write to foreign user/org is denied.")
            if req.method in {"GET", "HEAD"}:
                token = self._tokens.get_read_token()
                return transform_auth_decision(bearer_auth(token), "Read-only allowed-owner API access.")
            return deny_decision("Write method on user/org endpoint is denied.")

        # Safe owner-neutral read endpoints.
        if req.method in {"GET", "HEAD"}:
            if not segments or segments[0] in SAFE_NEUTRAL_API_READ_ROOTS:
                token = self._tokens.get_read_token()
                return transform_auth_decision(bearer_auth(token), "Read-only GitHub API access.")
            return allow_decision("Unauthenticated read-only API access allowed without credentials.")

        return deny_decision("Write operation on api.github.com is denied.")

    def _evaluate_copilot_mcp(self, req: NormalizedRequest) -> dict:
        if not self._enable_copilot_mcp_readonly:
            return deny_decision("Copilot read-only MCP egress is disabled.")
        if req.segments == ("mcp", "readonly") and req.method in {"GET", "HEAD", "POST", "DELETE"}:
            token = self._tokens.get_read_token()
            return transform_auth_decision(bearer_auth(token), "Read-only Copilot MCP access.")
        return deny_decision("Only /mcp/readonly is permitted on api.githubcopilot.com.")
