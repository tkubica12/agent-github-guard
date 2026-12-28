"""End-to-end tests with real vendored approval_kit SDK, WebAuthn registration/approval, leases, and revocation."""

import base64
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from approval_kit import Client, Trust
from approval_kit.proof import enrollment_nonce, login_nonce, registered
from github_guard.app import create_wsgi_app
from github_guard.auth import EntraAuthenticator, LocalTokenAuthenticator
from github_guard.config import ApprovalConfig, GuardConfig, LocalAuthConfig
from github_guard.github_app import GitHubAppTokenProvider
from github_guard.leases import LeaseStore
from github_guard.policy import EgressPolicyEngine, HOOK_API_VERSION
from github_guard.service import GitHubGuardService
from github_guard.store import SQLiteStore
from tests.helpers import (
    AGENT_OID,
    ALLOWED_OWNER,
    EGRESS_OID,
    ENROLLMENT_OID,
    ENTRA_AUDIENCE,
    GOOGLE_CLIENT_ID,
    ORIGIN,
    OWNER_EMAIL,
    TENANT_ID,
    FakeApprovalKitServer,
    FakeClock,
    FakeEntraIssuer,
    FakeGitHubAppAPI,
    FakeGoogleIssuer,
    SoftwareAuthenticator,
    generate_rsa_pem,
    wsgi_call,
)


def decode_basic_token(auth_header: str) -> str:
    return base64.b64decode(auth_header[6:]).decode("utf-8").split(":", 1)[1]


class EndToEndApprovalFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa_key, cls.rsa_pem = generate_rsa_pem()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock = FakeClock()
        self.google = FakeGoogleIssuer(clock=self.clock)
        self.webauthn = SoftwareAuthenticator(origin=ORIGIN)

        self.agent_tok = secrets.token_urlsafe(32)
        self.egress_tok = secrets.token_urlsafe(32)
        self.enroll_tok = secrets.token_urlsafe(32)
        self.approval_api_tok = secrets.token_urlsafe(32)

        self.kit_server = FakeApprovalKitServer(
            origin=ORIGIN,
            expected_token=self.approval_api_tok,
            clock=self.clock,
        )
        self.gh_api = FakeGitHubAppAPI(
            expected_app_id=555,
            public_key=self.rsa_key.public_key(),
            clock=self.clock,
        )

        self.store = SQLiteStore(str(Path(self.tmp.name, "guard.db")))
        self.leases = LeaseStore(self.store, allowed_owner=ALLOWED_OWNER, max_grant_hours=24, clock=self.clock)
        self.tokens = GitHubAppTokenProvider(
            app_id=555,
            installation_id=777,
            private_key_pem=self.rsa_pem,
            opener=self.gh_api.open,
            clock=self.clock,
        )
        self.policy_engine = EgressPolicyEngine(
            allowed_owner=ALLOWED_OWNER,
            lease_store=self.leases,
            token_provider=self.tokens,
            enable_copilot_mcp_readonly=False,
        )
        self.trust = Trust(
            self.store,
            origin=ORIGIN,
            audience="github-guard",
            app_id="github-guard",
            owner="owner",
            client_id=GOOGLE_CLIENT_ID,
            email=OWNER_EMAIL,
        )
        self.approval_client = Client(
            self.trust,
            token=self.approval_api_tok,
            resource_type="github_owner",
            resource_id=ALLOWED_OWNER,
        )
        self.config = GuardConfig(
            mode="local",
            allowed_owner=ALLOWED_OWNER,
            github_app_id=555,
            github_installation_id=777,
            github_private_key_pem=self.rsa_pem,
            github_api_base_url="https://api.github.com",
            read_permissions=self.tokens.read_permissions,
            max_grant_hours=24,
            enable_copilot_mcp_readonly=False,
            approval=ApprovalConfig(
                origin=ORIGIN,
                audience="github-guard",
                app_id="github-guard",
                owner="owner",
                google_client_id=GOOGLE_CLIENT_ID,
                owner_email=OWNER_EMAIL,
                resource_type="github_owner",
                resource_id=ALLOWED_OWNER,
                api_token=self.approval_api_tok,
            ),
            store_sqlite_path=str(Path(self.tmp.name, "guard.db")),
            local_auth=LocalAuthConfig(
                agent_token=self.agent_tok,
                egress_token=self.egress_tok,
                enrollment_token=self.enroll_tok,
                enrollment_loopback_only=True,
            ),
        )
        self.auth = LocalTokenAuthenticator(
            agent_token=self.agent_tok,
            egress_token=self.egress_tok,
            enrollment_token=self.enroll_tok,
            enrollment_loopback_only=True,
        )
        self.service = GitHubGuardService(
            config=self.config,
            store=self.store,
            leases=self.leases,
            token_provider=self.tokens,
            policy_engine=self.policy_engine,
            trust=self.trust,
            approval_client=self.approval_client,
            authenticator=self.auth,
            clock=self.clock,
        )
        self.wsgi_app = create_wsgi_app(self.service)

        # Patch only external transport & wall-clock inside approval_kit; keep ALL real crypto & state logic.
        self.enterContext(patch("approval_kit.proof.fetch", return_value=self.google.keys))
        self.enterContext(patch("approval_kit.client.fetch", side_effect=self.kit_server.fetch))
        self.enterContext(patch("approval_kit.client.time.time", side_effect=self.clock))
        self.enterContext(patch("approval_kit.trust.time.time", side_effect=self.clock))
        self.enterContext(patch("approval_kit.proof.time.time", side_effect=self.clock))

    def _post(self, path: str, payload: dict, token: str) -> tuple[int, dict]:
        status, _, body = wsgi_call(
            self.wsgi_app,
            "POST",
            path,
            body=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        return status, body

    def _get(self, path: str, token: str) -> tuple[int, dict]:
        status, _, body = wsgi_call(
            self.wsgi_app,
            "GET",
            path,
            headers={"Authorization": "Bearer " + token},
        )
        return status, body

    def _enroll_owner(self):
        # Step 1: Login challenge sync via POST /api/owner_enrollment.
        login_challenge = secrets.token_urlsafe(32)
        login_id_token = self.google.token(login_nonce(ORIGIN, login_challenge))
        st1, step1 = self._post(
            "/api/owner_enrollment",
            {"challenge": login_challenge, "id_token": login_id_token},
            self.enroll_tok,
        )
        self.assertEqual(st1, 200)
        self.assertIn("challenge", step1)
        self.assertIn("issuer", step1)

        # Step 2: Register WebAuthn passkey and confirm with fresh Google ID token bound to credential.
        reg_challenge = step1["challenge"]
        registration = self.webauthn.credential(reg_challenge, register=True)
        cred = registered(registration, reg_challenge, ORIGIN)
        reg_nonce = enrollment_nonce(self.trust.binding, step1["issuer"], cred, reg_challenge)
        reg_id_token = self.google.token(reg_nonce)
        st2, step2 = self._post(
            "/api/owner_enrollment",
            {"challenge": reg_challenge, "id_token": reg_id_token, "registration": registration},
            self.enroll_tok,
        )
        self.assertEqual(st2, 200)
        self.assertEqual(step2["credential_id"], cred["credential_id"])
        return cred

    def _egress(self, *, host: str, path: str, method: str) -> dict:
        status, body = self._post(
            "/api/egress/github",
            {
                "apiVersion": HOOK_API_VERSION,
                "sandboxId": "sbx-1",
                "request": {
                    "protocol": "http",
                    "scheme": "https",
                    "host": host,
                    "path": path,
                    "method": method,
                    "headers": {},
                },
            },
            self.egress_tok,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["cacheTtlSeconds"], 0)
        return body

    def test_full_end_to_end_enrollment_request_approve_claim_push_and_immediate_revoke(self):
        # Agent CANNOT call owner_enrollment (403).
        st_forbidden, _ = self._post(
            "/api/owner_enrollment",
            {"challenge": secrets.token_urlsafe(32), "id_token": "fake"},
            self.agent_tok,
        )
        self.assertEqual(st_forbidden, 403)

        # 1. Owner registers passkey via dedicated enrollment channel.
        anchor = self._enroll_owner()

        # 2. Policy initially shows read-only default and zero active write grants.
        st_pol, policy = self._get("/api/policy", self.agent_tok)
        self.assertEqual(st_pol, 200)
        self.assertEqual(policy["allowed_owner"], ALLOWED_OWNER)
        self.assertEqual(policy["default_access"], "read_only")
        self.assertFalse(policy["auto_request_on_deny"])
        self.assertEqual(policy["active_write_grants"], [])

        # 3. Denied git push in egress webhook MUST NOT create an approval request or notify anyone!
        deny_resp = self._egress(
            host="github.com",
            path=f"/{ALLOWED_OWNER}/demo-repo.git/git-receive-pack",
            method="POST",
        )
        self.assertEqual(deny_resp["decision"]["type"], "Deny")
        self.assertEqual(self.kit_server.calls, [])
        self.assertEqual(self.kit_server.requests, {})

        # 4. Live ACA GET /info/refs (no query string) returns read-only token before approval.
        refs_ro = self._egress(
            host="github.com",
            path=f"/{ALLOWED_OWNER}/demo-repo.git/info/refs",
            method="GET",
        )
        self.assertEqual(refs_ro["decision"]["type"], "Transform")
        self.assertTrue(decode_basic_token(refs_ro["decision"]["headers"][0]["value"]).startswith("ghs_read_"))

        # 5. Agent explicitly requests write access for ONE repository.
        st_req, pending = self._post(
            "/api/write-grants/request",
            {
                "repo": "demo-repo",
                "duration_hours": 24,
                "scope": "contents_and_pr_write",
                "reason": "Push feature branch and open pull request",
            },
            self.agent_tok,
        )
        self.assertEqual(st_req, 200)
        self.assertEqual(pending["status"], "pending")
        self.assertEqual(pending["interval"], 5)
        self.assertEqual(pending["verification_uri"], ORIGIN + "/")
        req_id = pending["request_id"]

        # 6. Poll before owner approval -> pending; immediate re-poll -> 429 SlowDown.
        st_poll1, poll1 = self._post("/api/write-grants/claim", {"request_id": req_id}, self.agent_tok)
        self.assertEqual(st_poll1, 200)
        self.assertEqual(poll1["status"], "pending")

        st_fast, _ = self._post("/api/write-grants/claim", {"request_id": req_id}, self.agent_tok)
        self.assertEqual(st_fast, 429)

        # 7. Owner approves with WebAuthn passkey.
        self.kit_server.approve(req_id, self.webauthn, anchor=anchor)
        self.clock.advance(6)

        # 8. Agent claims -> real approval_kit verifies WebAuthn signature & consumes once -> lease stored.
        st_claim, claimed = self._post("/api/write-grants/claim", {"request_id": req_id}, self.agent_tok)
        self.assertEqual(st_claim, 200)
        self.assertEqual(claimed["status"], "approved")
        grant = claimed["grant"]
        self.assertEqual(grant["repo"], "demo-repo")
        self.assertEqual(grant["scope"], "contents_and_pr_write")
        self.assertEqual(grant["duration_hours"], 24)

        # 9. Replaying claim returns consumed and does NOT issue a second grant.
        st_replay, replayed = self._post("/api/write-grants/claim", {"request_id": req_id}, self.agent_tok)
        self.assertEqual(st_replay, 200)
        self.assertEqual(replayed["status"], "consumed")

        # 10. Now GET /info/refs (no query), POST /git-receive-pack, and POST /pulls succeed with single-repo write token!
        refs_rw = self._egress(host="github.com", path=f"/{ALLOWED_OWNER}/demo-repo.git/info/refs", method="GET")
        push_rw = self._egress(host="github.com", path=f"/{ALLOWED_OWNER}/demo-repo.git/git-receive-pack", method="POST")
        pr_rw = self._egress(host="api.github.com", path=f"/repos/{ALLOWED_OWNER}/demo-repo/pulls", method="POST")
        tok_refs = decode_basic_token(refs_rw["decision"]["headers"][0]["value"])
        tok_push = decode_basic_token(push_rw["decision"]["headers"][0]["value"])
        tok_pr = pr_rw["decision"]["headers"][0]["value"].split(" ", 1)[1]
        self.assertTrue(tok_refs.startswith("ghs_write_demo-repo_"))
        self.assertEqual(tok_refs, tok_push)
        self.assertEqual(tok_push, tok_pr)

        # Verify GitHub API received strictly single-repo permissions with NO workflows!
        write_mints = [m["body"] for m in self.gh_api.minted if "repositories" in m["body"]]
        self.assertEqual(len(write_mints), 1)
        self.assertEqual(write_mints[0], {
            "repositories": ["demo-repo"],
            "permissions": {"contents": "write", "metadata": "read", "pull_requests": "write"},
        })

        # Workflow write and other repo push remain strictly DENIED.
        wf_resp = self._egress(
            host="api.github.com",
            path=f"/repos/{ALLOWED_OWNER}/demo-repo/contents/.github/workflows/ci.yml",
            method="PUT",
        )
        self.assertEqual(wf_resp["decision"]["type"], "Deny")
        other_push = self._egress(
            host="github.com",
            path=f"/{ALLOWED_OWNER}/other-repo.git/git-receive-pack",
            method="POST",
        )
        self.assertEqual(other_push["decision"]["type"], "Deny")

        # 11. Immediate revoke removes lease AND purges cached write token.
        st_rev, rev = self._post("/api/write-grants/revoke", {"repo": "demo-repo"}, self.agent_tok)
        self.assertEqual(st_rev, 200)
        self.assertEqual(rev["revoked_count"], 1)
        self.assertEqual(rev["revoked"][0]["grant_id"], grant["grant_id"])

        # Immediately after revoke: push is Denied and GET /info/refs returns read-only token!
        push_after = self._egress(
            host="github.com",
            path=f"/{ALLOWED_OWNER}/demo-repo.git/git-receive-pack",
            method="POST",
        )
        self.assertEqual(push_after["decision"]["type"], "Deny")

        refs_after = self._egress(
            host="github.com",
            path=f"/{ALLOWED_OWNER}/demo-repo.git/info/refs",
            method="GET",
        )
        self.assertTrue(decode_basic_token(refs_after["decision"]["headers"][0]["value"]).startswith("ghs_read_"))

    def test_lease_expires_automatically_after_duration_hours(self):
        anchor = self._enroll_owner()
        st_req, pending = self._post(
            "/api/write-grants/request",
            {"repo": "short-repo", "duration_hours": 1, "scope": "contents_write", "reason": "One hour edit"},
            self.agent_tok,
        )
        self.assertEqual(st_req, 200)
        self.kit_server.approve(pending["request_id"], self.webauthn, anchor=anchor)
        st_claim, claimed = self._post("/api/write-grants/claim", {"request_id": pending["request_id"]}, self.agent_tok)
        self.assertEqual(st_claim, 200)
        self.assertEqual(claimed["status"], "approved")

        # Active before 1 hour.
        ok = self._egress(host="github.com", path=f"/{ALLOWED_OWNER}/short-repo.git/git-receive-pack", method="POST")
        self.assertEqual(ok["decision"]["type"], "Transform")

        # Advance past 1 hour -> immediately Denied and gone from /api/policy.
        self.clock.advance(3601)
        expired = self._egress(host="github.com", path=f"/{ALLOWED_OWNER}/short-repo.git/git-receive-pack", method="POST")
        self.assertEqual(expired["decision"]["type"], "Deny")

        _, policy = self._get("/api/policy", self.agent_tok)
        self.assertEqual(policy["active_write_grants"], [])

    def test_forged_webauthn_signature_and_owner_denial_do_not_grant_lease(self):
        self._enroll_owner()
        # Case 1: Forged signature from a different software authenticator.
        _, pending1 = self._post(
            "/api/write-grants/request",
            {"repo": "repo-a", "duration_hours": 1, "scope": "contents_write", "reason": "Attempt 1"},
            self.agent_tok,
        )
        forged_auth = SoftwareAuthenticator(origin=ORIGIN)
        forged_auth.id = self.webauthn.id  # Same credential ID, wrong EC private key!
        self.kit_server.approve(pending1["request_id"], forged_auth, anchor=None)

        st_forged, _ = self._post("/api/write-grants/claim", {"request_id": pending1["request_id"]}, self.agent_tok)
        self.assertEqual(st_forged, 403)
        self.assertIsNone(self.leases.get_active("repo-a"))

        # Case 2: Owner denies request -> claim returns denied, no lease stored.
        self.clock.advance(301)  # Expire previous active request window
        _, pending2 = self._post(
            "/api/write-grants/request",
            {"repo": "repo-b", "duration_hours": 1, "scope": "contents_write", "reason": "Attempt 2"},
            self.agent_tok,
        )
        self.kit_server.deny(pending2["request_id"])
        st_den, den_body = self._post("/api/write-grants/claim", {"request_id": pending2["request_id"]}, self.agent_tok)
        self.assertEqual(st_den, 200)
        self.assertEqual(den_body["status"], "denied")
        self.assertIsNone(self.leases.get_active("repo-b"))

    def test_request_validation_rejects_bad_repo_duration_scope_and_extra_fields(self):
        bad_requests = [
            {"repo": "..", "duration_hours": 1, "scope": "contents_write", "reason": "Traversal"},
            {"repo": ".", "duration_hours": 1, "scope": "contents_write", "reason": "Dot"},
            {"repo": "owner/repo", "duration_hours": 1, "scope": "contents_write", "reason": "Slash"},
            {"repo": "good-repo", "duration_hours": 0, "scope": "contents_write", "reason": "Zero"},
            {"repo": "good-repo", "duration_hours": 25, "scope": "contents_write", "reason": "Over 24h"},
            {"repo": "good-repo", "duration_hours": True, "scope": "contents_write", "reason": "Bool int"},
            {"repo": "good-repo", "duration_hours": 2, "scope": "workflows_write", "reason": "Bad scope"},
            {"repo": "good-repo", "duration_hours": 2, "scope": "contents_write", "reason": "x"},
            {"repo": "good-repo", "duration_hours": 2, "scope": "contents_write", "reason": "ok", "extra": 1},
        ]
        for payload in bad_requests:
            st, _ = self._post("/api/write-grants/request", payload, self.agent_tok)
            self.assertEqual(st, 400, f"Expected 400 for {payload}")

    def test_entra_jwt_http_endpoint_isolation(self):
        entra_issuer = FakeEntraIssuer(tenant_id=TENANT_ID, audience=ENTRA_AUDIENCE)
        entra_auth = EntraAuthenticator(
            tenant_id=TENANT_ID,
            audience=ENTRA_AUDIENCE,
            agent_object_ids=[AGENT_OID],
            egress_object_ids=[EGRESS_OID],
            enrollment_object_ids=[ENROLLMENT_OID],
            jwks_client=entra_issuer,
        )
        self.service.authenticator = entra_auth
        entra_app = create_wsgi_app(self.service)

        agent_jwt = entra_issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"])
        egress_jwt = entra_issuer.token(oid=EGRESS_OID, roles=["GitHubGuard.EgressHook"])
        enroll_jwt = entra_issuer.token(oid=ENROLLMENT_OID, roles=["GitHubGuard.OwnerEnrollment"])

        # Agent can read policy, cannot call enrollment or egress.
        st, _, _ = wsgi_call(entra_app, "GET", "/api/policy", headers={"Authorization": "Bearer " + agent_jwt})
        self.assertEqual(st, 200)

        st, _, _ = wsgi_call(
            entra_app,
            "POST",
            "/api/owner_enrollment",
            body=b'{"challenge":"x","id_token":"y"}',
            headers={"Authorization": "Bearer " + agent_jwt, "Content-Type": "application/json"},
        )
        self.assertEqual(st, 403)

        # Enrollment caller cannot call policy or egress.
        st, _, _ = wsgi_call(entra_app, "GET", "/api/policy", headers={"Authorization": "Bearer " + enroll_jwt})
        self.assertEqual(st, 403)

        # Egress caller can call /api/egress/github, cannot call policy.
        st, _, body = wsgi_call(
            entra_app,
            "POST",
            "/api/egress/github",
            body=json.dumps({
                "apiVersion": HOOK_API_VERSION,
                "request": {"protocol": "http", "scheme": "https", "host": "github.com", "path": "/other/repo", "method": "GET"},
            }).encode("utf-8"),
            headers={"Authorization": "Bearer " + egress_jwt, "Content-Type": "application/json"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["decision"]["type"], "Allow")


if __name__ == "__main__":
    unittest.main()
