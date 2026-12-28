"""Core Agent GitHub Guard service combining approval flows, leases, and egress policy."""

import logging
import re
import sqlite3
import time
from http.client import HTTPException

from approval_kit import Busy, Client, SlowDown, Trust, Unavailable

from .auth import Caller, EntraAuthenticator, LocalTokenAuthenticator
from .azure import managed_identity_token
from .config import GuardConfig
from .github_app import GitHubAppTokenProvider
from .leases import (
    VALID_SCOPES,
    LeaseStore,
    validate_duration_hours,
    validate_grant_id,
    validate_reason,
    validate_repo_name,
    validate_scope,
)
from .policy import BLOCKED_WRITE_PATHS_SUMMARY, EgressPolicyEngine
from .store import BlobStore, SQLiteStore

LOGGER = logging.getLogger(__name__)
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{32}$")
APPROVAL_OPERATION = "repo_write"
APPROVAL_PURPOSE = "github_write"


class GitHubGuardService:
    """Application service for all HTTP routes."""

    def __init__(
        self,
        *,
        config: GuardConfig,
        store,
        leases: LeaseStore,
        token_provider: GitHubAppTokenProvider,
        policy_engine: EgressPolicyEngine,
        trust: Trust,
        approval_client: Client,
        authenticator,
        clock=time.time,
    ):
        self.config = config
        self.store = store
        self.leases = leases
        self.token_provider = token_provider
        self.policy_engine = policy_engine
        self.trust = trust
        self.approval_client = approval_client
        self.authenticator = authenticator
        self._clock = clock

    @classmethod
    def from_config(cls, config: GuardConfig, *, clock=time.time) -> "GitHubGuardService":
        if config.mode == "azure":
            store = BlobStore(config.store_blob_url)
            entra = config.entra
            authenticator = EntraAuthenticator(
                tenant_id=entra.tenant_id,
                audience=entra.audience,
                agent_object_ids=entra.agent_object_ids,
                egress_object_ids=entra.egress_object_ids,
                enrollment_object_ids=entra.enrollment_object_ids,
                agent_role=entra.agent_role,
                egress_role=entra.egress_role,
                enrollment_role=entra.enrollment_role,
            )
            approval_resource = config.approval.api_resource
            backend_token = lambda: managed_identity_token(approval_resource)
            approval_base_url = None
        else:
            store = SQLiteStore(config.store_sqlite_path)
            local = config.local_auth
            authenticator = LocalTokenAuthenticator(
                agent_token=local.agent_token,
                egress_token=local.egress_token,
                enrollment_token=local.enrollment_token,
                enrollment_loopback_only=local.enrollment_loopback_only,
            )
            backend_token = config.approval.api_token
            approval_base_url = config.approval.base_url

        leases = LeaseStore(
            store,
            allowed_owner=config.allowed_owner,
            max_grant_hours=config.max_grant_hours,
            clock=clock,
        )
        token_provider = GitHubAppTokenProvider(
            app_id=config.github_app_id,
            installation_id=config.github_installation_id,
            private_key_pem=config.github_private_key_pem,
            read_permissions=config.read_permissions,
            api_base_url=config.github_api_base_url,
            clock=clock,
        )
        policy_engine = EgressPolicyEngine(
            allowed_owner=config.allowed_owner,
            lease_store=leases,
            token_provider=token_provider,
            enable_copilot_mcp_readonly=config.enable_copilot_mcp_readonly,
        )
        trust = Trust(
            store,
            origin=config.approval.origin,
            audience=config.approval.audience,
            app_id=config.approval.app_id,
            owner=config.approval.owner,
            client_id=config.approval.google_client_id,
            email=config.approval.owner_email,
        )
        approval_client = Client(
            trust,
            token=backend_token,
            resource_type=config.approval.resource_type,
            resource_id=config.approval.resource_id,
            base_url=approval_base_url,
        )
        return cls(
            config=config,
            store=store,
            leases=leases,
            token_provider=token_provider,
            policy_engine=policy_engine,
            trust=trust,
            approval_client=approval_client,
            authenticator=authenticator,
            clock=clock,
        )

    def owner_enrollment(self, args: dict) -> tuple[int, dict]:
        if (
            not isinstance(args, dict)
            or args.keys() - {"challenge", "id_token", "registration"}
            or not {"challenge", "id_token"} <= args.keys()
            or not isinstance(args["challenge"], str)
            or not isinstance(args["id_token"], str)
            or ("registration" in args and not isinstance(args["registration"], dict))
        ):
            return 400, {"error": "Invalid enrollment request."}

        try:
            if "registration" in args:
                result = self.trust.sync(args["challenge"], args["id_token"], args["registration"])
            else:
                result = self.trust.sync(args["challenge"], args["id_token"])
            if not isinstance(result, dict):
                return 503, {"error": "Enrollment unavailable."}
            return 200, result
        except SlowDown:
            return 429, {"error": "Enrollment rate limited."}
        except Unavailable:
            return 403, {"error": "Enrollment rejected."}
        except (OSError, HTTPException, sqlite3.Error, Busy):
            return 503, {"error": "Enrollment unavailable."}
        except Exception:
            LOGGER.warning("Unexpected enrollment failure")
            return 503, {"error": "Enrollment unavailable."}

    def evaluate_egress(self, payload: dict) -> tuple[int, dict]:
        decision = self.policy_engine.evaluate(payload)
        return 200, decision

    def get_policy(self) -> tuple[int, dict]:
        return 200, {
            "allowed_owner": self.config.allowed_owner,
            "default_access": "read_only",
            "read_permissions": self.token_provider.read_permissions,
            "allowed_write_scopes": sorted(VALID_SCOPES),
            "max_grant_hours": self.config.max_grant_hours,
            "copilot_mcp_readonly_enabled": self.config.enable_copilot_mcp_readonly,
            "approval_required_for_writes": True,
            "auto_request_on_deny": False,
            "blocked_write_paths": list(BLOCKED_WRITE_PATHS_SUMMARY),
            "active_write_grants": self.leases.list_active(),
        }

    def request_write_grant(self, caller: Caller, args: dict) -> tuple[int, dict]:
        if not isinstance(args, dict) or args.keys() != {"repo", "duration_hours", "scope", "reason"}:
            return 400, {"error": "Expected exact fields: repo, duration_hours, scope, reason."}

        try:
            repo = validate_repo_name(args["repo"])
            duration_hours = validate_duration_hours(args["duration_hours"], self.config.max_grant_hours)
            scope = validate_scope(args["scope"])
            reason = validate_reason(args["reason"])
        except ValueError as exc:
            return 400, {"error": str(exc)}

        params = {
            "owner": self.config.allowed_owner,
            "repo": repo,
            "scope": scope,
            "duration_hours": duration_hours,
            "reason": reason,
        }
        try:
            pending = self.approval_client.prepare(
                caller.principal_id,
                params,
                operation=APPROVAL_OPERATION,
                purpose=APPROVAL_PURPOSE,
            )
        except Busy:
            return 409, {"error": "Another approval request is still active."}
        except SlowDown:
            return 429, {"error": "Approval request rate limit reached. Wait before retrying."}
        except Unavailable:
            return 403, {"error": "Approval request rejected or approval service unavailable."}
        except (OSError, HTTPException, sqlite3.Error):
            return 503, {"error": "Approval service temporarily unavailable."}

        return 200, {
            **pending,
            "owner": self.config.allowed_owner,
            "repo": repo,
            "scope": scope,
            "duration_hours": duration_hours,
        }

    def claim_write_grant(self, caller: Caller, args: dict) -> tuple[int, dict]:
        if not isinstance(args, dict) or args.keys() != {"request_id"}:
            return 400, {"error": "Expected exact field: request_id."}
        request_id = args["request_id"]
        if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
            return 400, {"error": "Invalid request_id."}

        try:
            result, expires = self.approval_client.claim(
                caller.principal_id,
                request_id,
                operation=APPROVAL_OPERATION,
                purpose=APPROVAL_PURPOSE,
            )
        except Busy:
            return 409, {"error": "Approval request busy."}
        except SlowDown:
            return 429, {"error": "Polling too quickly. Wait at least the advertised interval."}
        except Unavailable:
            return 403, {"error": "Approval verification failed or request unavailable."}
        except (OSError, HTTPException, sqlite3.Error):
            return 503, {"error": "Approval service temporarily unavailable."}

        if isinstance(result, str):
            return 200, {"status": result, "request_id": request_id}

        if not isinstance(result, dict) or type(expires) is not int or self._clock() >= expires:
            return 403, {"error": "Approval proof expired or malformed."}

        # Re-validate approved parameters against current policy immediately before granting lease.
        if result.keys() != {"owner", "repo", "scope", "duration_hours", "reason"}:
            return 403, {"error": "Approved scope does not match policy schema."}
        if not isinstance(result["owner"], str) or result["owner"].lower() != self.config.allowed_owner.lower():
            return 403, {"error": "Approved owner does not match allowed owner."}
        try:
            repo = validate_repo_name(result["repo"])
            scope = validate_scope(result["scope"])
            duration_hours = validate_duration_hours(result["duration_hours"], self.config.max_grant_hours)
            reason = validate_reason(result["reason"])
            grant = self.leases.grant(
                repo=repo,
                scope=scope,
                duration_hours=duration_hours,
                reason=reason,
                granted_to=caller.principal_id,
                request_id=request_id,
            )
            self.token_provider.invalidate_write_tokens(repo=repo)
        except ValueError:
            return 403, {"error": "Approved parameters violate current policy."}
        except SlowDown:
            return 429, {"error": "Storage contention; retry shortly."}
        except (OSError, sqlite3.Error):
            return 503, {"error": "Lease storage temporarily unavailable."}

        return 200, {
            "status": "approved",
            "request_id": request_id,
            "grant": grant,
        }

    def revoke_write_grant(self, args: dict) -> tuple[int, dict]:
        if not isinstance(args, dict) or not args or (args.keys() - {"repo", "grant_id", "all"}):
            return 400, {"error": "Specify exactly one of repo, grant_id, or all=true."}

        repo = args.get("repo")
        grant_id = args.get("grant_id")
        revoke_all = args.get("all", False)
        if "all" in args and type(revoke_all) is not bool:
            return 400, {"error": "'all' must be a boolean."}
        if "all" in args and revoke_all is False and repo is None and grant_id is None:
            return 400, {"error": "Specify repo, grant_id, or all=true."}

        try:
            revoked = self.leases.revoke(repo=repo, grant_id=grant_id, revoke_all=revoke_all)
        except ValueError as exc:
            return 400, {"error": str(exc)}
        except SlowDown:
            return 429, {"error": "Storage contention; retry shortly."}
        except (OSError, sqlite3.Error):
            return 503, {"error": "Lease storage temporarily unavailable."}

        if revoke_all:
            self.token_provider.invalidate_write_tokens(all_write=True)
        else:
            if repo is not None:
                self.token_provider.invalidate_write_tokens(repo=repo)
            if grant_id is not None:
                self.token_provider.invalidate_write_tokens(grant_id=grant_id)
            for item in revoked:
                self.token_provider.invalidate_write_tokens(repo=item["repo"], grant_id=item["grant_id"])

        return 200, {
            "revoked_count": len(revoked),
            "revoked": revoked,
        }
