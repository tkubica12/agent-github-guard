"""Time-limited, single-repository write leases persisted in the private store."""

import re
import secrets
import time
import unicodedata
from datetime import datetime, timezone

LEASES_KEY = "write-leases"
VALID_SCOPES = frozenset({"contents_write", "contents_and_pr_write"})
REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
GRANT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
MAX_REASON_LENGTH = 240
MIN_REASON_LENGTH = 3


def iso_utc(epoch_seconds: int) -> str:
    return datetime.fromtimestamp(int(epoch_seconds), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_repo_name(repo) -> str:
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo) or repo in {".", ".."}:
        raise ValueError("Invalid repository name")
    return repo


def validate_scope(scope) -> str:
    if not isinstance(scope, str) or scope not in VALID_SCOPES:
        raise ValueError("Scope must be 'contents_write' or 'contents_and_pr_write'")
    return scope


def validate_duration_hours(duration_hours, max_hours: int) -> int:
    if type(duration_hours) is not int or duration_hours < 1 or duration_hours > max_hours:
        raise ValueError(f"duration_hours must be an integer between 1 and {max_hours}")
    return duration_hours


def validate_reason(reason) -> str:
    if not isinstance(reason, str):
        raise ValueError("Reason must be a string")
    cleaned = reason.strip()
    if len(cleaned) < MIN_REASON_LENGTH or len(cleaned) > MAX_REASON_LENGTH:
        raise ValueError(f"Reason must be between {MIN_REASON_LENGTH} and {MAX_REASON_LENGTH} characters")
    if any(unicodedata.category(ch) in ("Cc", "Cf", "Cs") for ch in cleaned):
        raise ValueError("Reason contains prohibited control or format characters")
    return cleaned


def validate_grant_id(grant_id) -> str:
    if not isinstance(grant_id, str) or not GRANT_ID_RE.fullmatch(grant_id):
        raise ValueError("Invalid grant_id")
    return grant_id


class LeaseStore:
    """Manages active single-repository write leases with immediate expiry & revocation."""

    def __init__(self, store, *, allowed_owner: str, max_grant_hours: int = 24, clock=time.time):
        if not isinstance(max_grant_hours, int) or not 1 <= max_grant_hours <= 24:
            raise ValueError("max_grant_hours must be between 1 and 24")
        self._store = store
        self._allowed_owner = allowed_owner
        self._max_grant_hours = max_grant_hours
        self._clock = clock

    def _now(self) -> int:
        return int(self._clock())

    def _prune(self, data: dict, now: int) -> dict:
        raw_leases = data.get("leases") if isinstance(data, dict) else None
        if not isinstance(raw_leases, dict):
            return {"leases": {}}
        live = {}
        for key, item in raw_leases.items():
            if (
                isinstance(item, dict)
                and isinstance(item.get("expires_at"), int)
                and item["expires_at"] > now
                and isinstance(item.get("owner"), str)
                and item["owner"].lower() == self._allowed_owner.lower()
                and item.get("scope") in VALID_SCOPES
            ):
                live[key] = item
        return {"leases": live}

    @staticmethod
    def _public_view(lease: dict, now: int) -> dict:
        remaining = max(0, int(lease["expires_at"]) - now)
        return {
            "grant_id": lease["grant_id"],
            "owner": lease["owner"],
            "repo": lease["repo"],
            "scope": lease["scope"],
            "reason": lease["reason"],
            "duration_hours": lease["duration_hours"],
            "granted_at": iso_utc(lease["granted_at"]),
            "expires_at": iso_utc(lease["expires_at"]),
            "remaining_seconds": remaining,
        }

    def grant(
        self,
        *,
        repo: str,
        scope: str,
        duration_hours: int,
        reason: str,
        granted_to: str,
        request_id: str,
    ) -> dict:
        repo = validate_repo_name(repo)
        scope = validate_scope(scope)
        duration_hours = validate_duration_hours(duration_hours, self._max_grant_hours)
        reason = validate_reason(reason)
        if not isinstance(granted_to, str) or not granted_to:
            raise ValueError("Invalid caller principal")
        if not isinstance(request_id, str) or not request_id:
            raise ValueError("Invalid request_id")

        created = {}

        def _apply(current):
            now = self._now()
            cleaned = self._prune(current, now)
            grant_id = secrets.token_urlsafe(24)
            lease = {
                "grant_id": grant_id,
                "owner": self._allowed_owner,
                "repo": repo,
                "scope": scope,
                "reason": reason,
                "duration_hours": duration_hours,
                "granted_to": granted_to,
                "request_id": request_id,
                "granted_at": now,
                "expires_at": now + duration_hours * 3600,
            }
            cleaned["leases"][repo.lower()] = lease
            created.clear()
            created.update(lease)
            return cleaned

        self._store.update(LEASES_KEY, _apply, {"leases": {}})
        return self._public_view(created, self._now())

    def get_active(self, repo: str) -> dict | None:
        repo = validate_repo_name(repo)
        data = self._store.read(LEASES_KEY)
        if not isinstance(data, dict):
            return None
        leases = data.get("leases")
        if not isinstance(leases, dict):
            return None
        lease = leases.get(repo.lower())
        if not isinstance(lease, dict):
            return None
        now = self._now()
        if (
            type(lease.get("expires_at")) is not int
            or lease["expires_at"] <= now
            or not isinstance(lease.get("owner"), str)
            or lease["owner"].lower() != self._allowed_owner.lower()
            or lease.get("scope") not in VALID_SCOPES
            or not isinstance(lease.get("grant_id"), str)
        ):
            return None
        return dict(lease)

    def list_active(self) -> list[dict]:
        data = self._store.read(LEASES_KEY)
        now = self._now()
        cleaned = self._prune(data or {}, now)
        items = sorted(cleaned["leases"].values(), key=lambda x: (x["repo"].lower(), x["expires_at"]))
        return [self._public_view(item, now) for item in items]

    def revoke(self, *, repo: str | None = None, grant_id: str | None = None, revoke_all: bool = False) -> list[dict]:
        selectors = int(repo is not None) + int(grant_id is not None) + int(revoke_all is True)
        if selectors != 1:
            raise ValueError("Specify exactly one of repo, grant_id, or all=true")
        target_repo = validate_repo_name(repo).lower() if repo is not None else None
        target_grant_id = validate_grant_id(grant_id) if grant_id is not None else None

        removed: list[dict] = []

        def _apply(current):
            now = self._now()
            cleaned = self._prune(current, now)
            removed.clear()
            if revoke_all:
                removed.extend(cleaned["leases"].values())
                cleaned["leases"] = {}
            elif target_repo is not None:
                found = cleaned["leases"].pop(target_repo, None)
                if found is not None:
                    removed.append(found)
            elif target_grant_id is not None:
                for key, item in list(cleaned["leases"].items()):
                    if item.get("grant_id") == target_grant_id:
                        removed.append(cleaned["leases"].pop(key))
                        break
            return cleaned

        self._store.update(LEASES_KEY, _apply, {"leases": {}})
        now = self._now()
        return [self._public_view(item, now) for item in removed]
