"""Fail-closed configuration loader for Azure Container Apps, Azure Functions, and local/Docker runtimes."""

import base64
import binascii
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from .azure import key_vault_secret

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
RESOURCE_RE = re.compile(r"^(?:api://)?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
LOCAL_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

ALLOWED_READ_PERMISSIONS = frozenset({"contents", "metadata", "issues", "pull_requests", "actions"})
DEFAULT_READ_PERMISSIONS = ("contents", "metadata", "issues", "pull_requests", "actions")
REQUIRED_READ_PERMISSIONS = frozenset({"contents", "metadata"})


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None or not value.strip():
        return default
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes"}:
        return True
    if lowered in {"0", "false", "no"}:
        return False
    raise ValueError(f"Invalid boolean setting: {value!r}")


def _read_secret_file(path_value: str, name: str) -> str:
    path = Path(path_value)
    if not path.is_absolute() or path.is_symlink():
        raise ValueError(f"{name} must be an absolute non-symlink path")
    return path.read_text(encoding="utf-8").strip()


def _load_secret(env: Mapping[str, str], name: str, *, required: bool = True) -> str | None:
    file_var = name + "_FILE"
    if env.get(file_var):
        return _read_secret_file(env[file_var], file_var)
    val = env.get(name)
    if val is not None and val.strip():
        return val.strip()
    if required:
        raise ValueError(f"Missing required setting: {name} or {file_var}")
    return None


def _parse_positive_int(env: Mapping[str, str], name: str) -> int:
    raw = env.get(name, "").strip()
    if not raw.isdigit() or int(raw) <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return int(raw)


def _parse_read_permissions(raw: str | None) -> dict[str, str]:
    if raw is None or not raw.strip():
        names = list(DEFAULT_READ_PERMISSIONS)
    else:
        names = [item.strip().lower() for item in raw.split(",") if item.strip()]
    if not names:
        raise ValueError("GITHUB_READ_PERMISSIONS cannot be empty")
    invalid = set(names) - ALLOWED_READ_PERMISSIONS
    if invalid:
        raise ValueError(f"Disallowed read permissions: {sorted(invalid)}")
    missing_required = REQUIRED_READ_PERMISSIONS - set(names)
    if missing_required:
        raise ValueError(f"GITHUB_READ_PERMISSIONS must include: {sorted(missing_required)}")
    return {name: "read" for name in sorted(set(names))}


def _normalize_pem(raw: str) -> str:
    pem = raw.strip()
    if "\\n" in pem and "\n" not in pem:
        pem = pem.replace("\\n", "\n")
    if "-----BEGIN " not in pem or "-----END " not in pem:
        raise ValueError("Invalid GitHub App PEM private key")
    return pem


def _decode_base64_pem(raw: str) -> str:
    compact = "".join(raw.split())
    if not compact:
        raise ValueError("Invalid GITHUB_APP_PRIVATE_KEY_BASE64")
    try:
        decoded = base64.b64decode(compact, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise ValueError("Invalid GITHUB_APP_PRIVATE_KEY_BASE64") from None
    return _normalize_pem(decoded)


@dataclass(frozen=True)
class ApprovalConfig:
    origin: str
    audience: str
    app_id: str
    owner: str
    google_client_id: str
    owner_email: str
    resource_type: str
    resource_id: str
    api_resource: str | None = None
    api_token: str | None = None
    base_url: str | None = None


@dataclass(frozen=True)
class EntraConfig:
    tenant_id: str
    audience: str
    agent_object_ids: tuple[str, ...]
    egress_object_ids: tuple[str, ...]
    enrollment_object_ids: tuple[str, ...]
    agent_role: str
    egress_role: str
    enrollment_role: str


@dataclass(frozen=True)
class LocalAuthConfig:
    agent_token: str
    egress_token: str
    enrollment_token: str
    enrollment_loopback_only: bool


@dataclass(frozen=True)
class GuardConfig:
    mode: str
    allowed_owner: str
    github_app_id: int
    github_installation_id: int
    github_private_key_pem: str
    github_api_base_url: str
    read_permissions: dict[str, str]
    max_grant_hours: int
    enable_copilot_mcp_readonly: bool
    approval: ApprovalConfig
    store_blob_url: str | None = None
    store_sqlite_path: str | None = None
    entra: EntraConfig | None = None
    local_auth: LocalAuthConfig | None = None


def load_config(env: Mapping[str, str] | None = None) -> GuardConfig:
    env = os.environ if env is None else env
    raw_mode = env.get("GITHUB_GUARD_MODE", "").strip().lower()
    if not raw_mode:
        mode = "azure" if (env.get("WEBSITE_HOSTNAME") or env.get("CONTAINER_APP_NAME")) else "local"
    elif raw_mode in {"azure", "local"}:
        mode = raw_mode
    else:
        raise ValueError("GITHUB_GUARD_MODE must be 'azure' or 'local'")

    azure = mode == "azure"

    allowed_owner = env.get("GITHUB_ALLOWED_OWNER", "").strip()
    if not OWNER_RE.fullmatch(allowed_owner):
        raise ValueError("Invalid GITHUB_ALLOWED_OWNER")

    app_id = _parse_positive_int(env, "GITHUB_APP_ID")
    installation_id = _parse_positive_int(env, "GITHUB_INSTALLATION_ID")

    max_grant_hours_raw = env.get("GITHUB_MAX_GRANT_HOURS", "24").strip()
    if not max_grant_hours_raw.isdigit() or not 1 <= int(max_grant_hours_raw) <= 24:
        raise ValueError("GITHUB_MAX_GRANT_HOURS must be an integer between 1 and 24")
    max_grant_hours = int(max_grant_hours_raw)

    read_permissions = _parse_read_permissions(env.get("GITHUB_READ_PERMISSIONS"))
    enable_copilot_mcp_readonly = _parse_bool(env.get("GITHUB_ENABLE_COPILOT_MCP_READONLY"), default=False)

    github_api_base_url = env.get("GITHUB_API_BASE_URL", "https://api.github.com").strip().rstrip("/")
    if azure and github_api_base_url != "https://api.github.com":
        raise ValueError("GITHUB_API_BASE_URL must be https://api.github.com in Azure mode")
    if not azure and not re.fullmatch(
        r"https://api\.github\.com|http://(?:127\.0\.0\.1|localhost):[1-9]\d{0,4}",
        github_api_base_url,
    ):
        raise ValueError("Invalid GITHUB_API_BASE_URL")

    # Load GitHub App private key from inline PEM / file, base64 env / file (e.g. ACA secretRef), or Key Vault API.
    pem_raw = _load_secret(env, "GITHUB_APP_PRIVATE_KEY", required=False)
    if pem_raw is not None:
        github_private_key_pem = _normalize_pem(pem_raw)
    else:
        pem_b64 = _load_secret(env, "GITHUB_APP_PRIVATE_KEY_BASE64", required=False)
        if pem_b64 is not None:
            github_private_key_pem = _decode_base64_pem(pem_b64)
        elif azure and env.get("GITHUB_APP_PRIVATE_KEY_VAULT_URL") and env.get("GITHUB_APP_PRIVATE_KEY_SECRET_NAME"):
            kv_raw = key_vault_secret(
                env["GITHUB_APP_PRIVATE_KEY_VAULT_URL"].strip(),
                env["GITHUB_APP_PRIVATE_KEY_SECRET_NAME"].strip(),
            )
            if "-----BEGIN " in kv_raw:
                github_private_key_pem = _normalize_pem(kv_raw)
            else:
                try:
                    github_private_key_pem = _decode_base64_pem(kv_raw)
                except ValueError:
                    raise ValueError("Invalid GitHub App PEM private key") from None
        else:
            raise ValueError("Missing GitHub App private key configuration")

    # Approval Kit consumer configuration.
    approval_origin = env.get("APPROVAL_ORIGIN", "").strip()
    if not approval_origin:
        raise ValueError("Missing APPROVAL_ORIGIN")
    if azure and not approval_origin.startswith("https://"):
        raise ValueError("APPROVAL_ORIGIN must use HTTPS in Azure mode")

    approval_audience = env.get("APPROVAL_AUDIENCE", "").strip()
    approval_app_id = env.get("APPROVAL_APP_ID", "").strip()
    approval_owner = env.get("APPROVAL_OWNER", "").strip()
    approval_google_client_id = env.get("APPROVAL_GOOGLE_CLIENT_ID", "").strip()
    approval_owner_email = env.get("APPROVAL_OWNER_EMAIL", "").strip()
    approval_resource_type = env.get("APPROVAL_RESOURCE_TYPE", "github_owner").strip()
    approval_resource_id = env.get("APPROVAL_RESOURCE_ID", allowed_owner).strip()

    for key_name, val in (
        ("APPROVAL_AUDIENCE", approval_audience),
        ("APPROVAL_APP_ID", approval_app_id),
        ("APPROVAL_OWNER", approval_owner),
        ("APPROVAL_GOOGLE_CLIENT_ID", approval_google_client_id),
        ("APPROVAL_OWNER_EMAIL", approval_owner_email),
    ):
        if not val:
            raise ValueError(f"Missing required setting: {key_name}")

    if azure:
        api_resource = env.get("APPROVAL_API_RESOURCE", "").strip()
        if not RESOURCE_RE.fullmatch(api_resource):
            raise ValueError("Invalid APPROVAL_API_RESOURCE")
        approval = ApprovalConfig(
            origin=approval_origin,
            audience=approval_audience,
            app_id=approval_app_id,
            owner=approval_owner,
            google_client_id=approval_google_client_id,
            owner_email=approval_owner_email,
            resource_type=approval_resource_type,
            resource_id=approval_resource_id,
            api_resource=api_resource,
        )
        store_blob_url = env.get("GUARD_STORE_BLOB_URL", "").strip()
        if not store_blob_url:
            raise ValueError("Missing GUARD_STORE_BLOB_URL")
        entra_audience = env.get("ENTRA_AUDIENCE", "").strip()
        if not RESOURCE_RE.fullmatch(entra_audience):
            raise ValueError("Invalid ENTRA_AUDIENCE")
        entra = EntraConfig(
            tenant_id=env.get("ENTRA_TENANT_ID", "").strip(),
            audience=entra_audience,
            agent_object_ids=tuple(v.strip() for v in env.get("ENTRA_AGENT_OBJECT_IDS", "").split(",") if v.strip()),
            egress_object_ids=tuple(v.strip() for v in env.get("ENTRA_EGRESS_OBJECT_IDS", "").split(",") if v.strip()),
            enrollment_object_ids=tuple(
                v.strip() for v in env.get("ENTRA_ENROLLMENT_OBJECT_IDS", "").split(",") if v.strip()
            ),
            agent_role=env.get("ENTRA_AGENT_ROLE", "GitHubGuard.Agent").strip(),
            egress_role=env.get("ENTRA_EGRESS_ROLE", "GitHubGuard.EgressHook").strip(),
            enrollment_role=env.get("ENTRA_ENROLLMENT_ROLE", "GitHubGuard.OwnerEnrollment").strip(),
        )
        return GuardConfig(
            mode=mode,
            allowed_owner=allowed_owner,
            github_app_id=app_id,
            github_installation_id=installation_id,
            github_private_key_pem=github_private_key_pem,
            github_api_base_url=github_api_base_url,
            read_permissions=read_permissions,
            max_grant_hours=max_grant_hours,
            enable_copilot_mcp_readonly=enable_copilot_mcp_readonly,
            approval=approval,
            store_blob_url=store_blob_url,
            entra=entra,
        )

    api_token = _load_secret(env, "APPROVAL_API_TOKEN", required=True)
    if not LOCAL_TOKEN_RE.fullmatch(api_token):
        raise ValueError("Invalid APPROVAL_API_TOKEN")
    base_url = env.get("APPROVAL_BASE_URL", "").strip() or None
    approval = ApprovalConfig(
        origin=approval_origin,
        audience=approval_audience,
        app_id=approval_app_id,
        owner=approval_owner,
        google_client_id=approval_google_client_id,
        owner_email=approval_owner_email,
        resource_type=approval_resource_type,
        resource_id=approval_resource_id,
        api_token=api_token,
        base_url=base_url,
    )
    store_sqlite_path = env.get("GUARD_STORE_DB", "").strip()
    if not store_sqlite_path:
        raise ValueError("Missing GUARD_STORE_DB")
    local_auth = LocalAuthConfig(
        agent_token=_load_secret(env, "GITHUB_GUARD_AGENT_TOKEN", required=True),
        egress_token=_load_secret(env, "GITHUB_GUARD_EGRESS_TOKEN", required=True),
        enrollment_token=_load_secret(env, "GITHUB_GUARD_ENROLLMENT_TOKEN", required=True),
        enrollment_loopback_only=_parse_bool(env.get("GITHUB_GUARD_ENROLLMENT_LOOPBACK_ONLY"), default=True),
    )
    if api_token in {local_auth.agent_token, local_auth.egress_token, local_auth.enrollment_token}:
        raise ValueError("APPROVAL_API_TOKEN must be distinct from local guard bearer tokens")
    return GuardConfig(
        mode=mode,
        allowed_owner=allowed_owner,
        github_app_id=app_id,
        github_installation_id=installation_id,
        github_private_key_pem=github_private_key_pem,
        github_api_base_url=github_api_base_url,
        read_permissions=read_permissions,
        max_grant_hours=max_grant_hours,
        enable_copilot_mcp_readonly=enable_copilot_mcp_readonly,
        approval=approval,
        store_sqlite_path=store_sqlite_path,
        local_auth=local_auth,
    )
