"""Unit tests for egress policy normalization, adc.egress.hook/v1 contract, and chunked transport."""

import base64
import json
import secrets
import tempfile
import unittest
from pathlib import Path

import azure.functions as func

import function_app
from approval_kit import Client, Trust
from github_guard.app import MAX_EGRESS_BODY, create_wsgi_app
from github_guard.auth import LocalTokenAuthenticator
from github_guard.config import ApprovalConfig, GuardConfig, LocalAuthConfig
from github_guard.github_app import GitHubAppTokenProvider
from github_guard.leases import LeaseStore
from github_guard.policy import EgressPolicyEngine, HOOK_API_VERSION
from github_guard.service import GitHubGuardService
from github_guard.store import SQLiteStore
from tests.helpers import (
    ALLOWED_OWNER,
    FakeClock,
    FakeGitHubAppAPI,
    GOOGLE_CLIENT_ID,
    ORIGIN,
    OWNER_EMAIL,
    generate_rsa_pem,
    wsgi_call,
)


def hook_payload(
    *,
    host: str,
    path: str,
    method: str = "GET",
    scheme: str = "https",
    protocol: str = "http",
    api_version: str = HOOK_API_VERSION,
    extra_req: dict | None = None,
) -> dict:
    req = {
        "protocol": protocol,
        "scheme": scheme,
        "host": host,
        "path": path,
        "method": method,
        "headers": {},
    }
    if extra_req:
        req.update(extra_req)
    return {
        "apiVersion": api_version,
        "sandboxId": "sandbox-test-1",
        "request": req,
    }


def decode_basic_token(auth_header: str) -> str:
    assert auth_header.startswith("Basic ")
    decoded = base64.b64decode(auth_header[6:]).decode("utf-8")
    assert decoded.startswith("x-access-token:")
    return decoded.split(":", 1)[1]


class PolicyEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa_key, cls.rsa_pem = generate_rsa_pem()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock = FakeClock()
        self.store = SQLiteStore(str(Path(self.tmp.name, "guard.db")))
        self.leases = LeaseStore(self.store, allowed_owner=ALLOWED_OWNER, max_grant_hours=24, clock=self.clock)
        self.gh_api = FakeGitHubAppAPI(expected_app_id=101, public_key=self.rsa_key.public_key(), clock=self.clock)
        self.tokens = GitHubAppTokenProvider(
            app_id=101,
            installation_id=202,
            private_key_pem=self.rsa_pem,
            opener=self.gh_api.open,
            clock=self.clock,
        )
        self.engine = EgressPolicyEngine(
            allowed_owner=ALLOWED_OWNER,
            lease_store=self.leases,
            token_provider=self.tokens,
            enable_copilot_mcp_readonly=False,
        )

    def _assert_cache_zero(self, decision: dict):
        self.assertEqual(decision["cacheTtlSeconds"], 0)
        self.assertIn("decision", decision)
        self.assertIn("reason", decision)

    def _assert_transform_header(self, decision: dict) -> str:
        self._assert_cache_zero(decision)
        self.assertEqual(decision["decision"]["type"], "Transform")
        headers = decision["decision"]["headers"]
        self.assertEqual(len(headers), 1)
        self.assertEqual(headers[0]["operation"], "Set")
        self.assertEqual(headers[0]["name"], "Authorization")
        return headers[0]["value"]

    def test_github_com_read_and_foreign_owner_isolation(self):
        # Allowed owner (case-insensitive) gets read-only Basic token.
        d1 = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER.upper()}/private-repo.git/info/refs?service=git-upload-pack")
        )
        auth = self._assert_transform_header(d1)
        self.assertTrue(decode_basic_token(auth).startswith("ghs_read_"))

        d2 = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/private-repo.git/git-upload-pack", method="POST")
        )
        self.assertTrue(decode_basic_token(self._assert_transform_header(d2)).startswith("ghs_read_"))

        # Foreign owner on github.com -> Allow WITHOUT Authorization header.
        d_foreign = self.engine.evaluate(
            hook_payload(host="github.com", path="/other-org/public-repo.git/info/refs?service=git-upload-pack")
        )
        self._assert_cache_zero(d_foreign)
        self.assertEqual(d_foreign["decision"], {"type": "Allow"})

        d_foreign_upload = self.engine.evaluate(
            hook_payload(host="github.com", path="/other-org/public-repo.git/git-upload-pack", method="POST")
        )
        self._assert_cache_zero(d_foreign_upload)
        self.assertEqual(d_foreign_upload["decision"], {"type": "Allow"})

        # Foreign owner push -> Deny!
        d_foreign_push = self.engine.evaluate(
            hook_payload(host="github.com", path="/other-org/public-repo.git/git-receive-pack", method="POST")
        )
        self._assert_cache_zero(d_foreign_push)
        self.assertEqual(d_foreign_push["decision"]["type"], "Deny")

    def test_live_aca_info_refs_without_query_string_and_receive_pack(self):
        # ACA proxy strips query string from request.path on GET /info/refs!
        # Without write lease: GET /info/refs gets read-only token, POST /git-receive-pack gets Deny.
        d_refs_ro = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo-repo.git/info/refs", method="GET")
        )
        self.assertTrue(decode_basic_token(self._assert_transform_header(d_refs_ro)).startswith("ghs_read_"))

        d_push_denied = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo-repo.git/git-receive-pack", method="POST")
        )
        self._assert_cache_zero(d_push_denied)
        self.assertEqual(d_push_denied["decision"]["type"], "Deny")

        # Explicit ?service=git-receive-pack without lease is also Denied.
        d_refs_push_q = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo-repo.git/info/refs?service=git-receive-pack")
        )
        self._assert_cache_zero(d_refs_push_q)
        self.assertEqual(d_refs_push_q["decision"]["type"], "Deny")

        # Grant active lease ONLY for demo-repo.
        self.leases.grant(
            repo="demo-repo",
            scope="contents_write",
            duration_hours=2,
            reason="Ship bugfix",
            granted_to="caller-1",
            request_id="r" * 32,
        )

        # With active lease: BOTH GET /info/refs (without query) AND POST /git-receive-pack get single-repo write token!
        d_refs_rw = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo-repo.git/info/refs", method="GET")
        )
        tok1 = decode_basic_token(self._assert_transform_header(d_refs_rw))
        self.assertTrue(tok1.startswith("ghs_write_demo-repo_"))

        d_push_rw = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo-repo.git/git-receive-pack", method="POST")
        )
        tok2 = decode_basic_token(self._assert_transform_header(d_push_rw))
        self.assertEqual(tok1, tok2)

        # Another repo without a lease STILL gets read-only on /info/refs and Deny on /git-receive-pack!
        d_other_refs = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/other-repo.git/info/refs", method="GET")
        )
        self.assertTrue(decode_basic_token(self._assert_transform_header(d_other_refs)).startswith("ghs_read_"))

        d_other_push = self.engine.evaluate(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/other-repo.git/git-receive-pack", method="POST")
        )
        self.assertEqual(d_other_push["decision"]["type"], "Deny")

    def test_api_github_reads_graphql_and_foreign_owners(self):
        # Allowed owner REST GET/HEAD & encoded space in file path.
        for path, method in (
            (f"/repos/{ALLOWED_OWNER}/demo/contents/docs/My%20Guide.md", "GET"),
            (f"/repos/{ALLOWED_OWNER}/demo", "HEAD"),
            (f"/users/{ALLOWED_OWNER}/repos", "GET"),
            ("/installation/repositories", "GET"),
            ("/search/code?q=hello%20world", "GET"),
        ):
            decision = self.engine.evaluate(hook_payload(host="api.github.com", path=path, method=method))
            auth = self._assert_transform_header(decision)
            self.assertTrue(auth.startswith("Bearer ghs_read_"))

        # Grant active write lease, then verify POST /graphql STILL gets read-only token!
        self.leases.grant(
            repo="demo",
            scope="contents_and_pr_write",
            duration_hours=4,
            reason="PR work",
            granted_to="caller-1",
            request_id="g" * 32,
        )
        d_gql = self.engine.evaluate(hook_payload(host="api.github.com", path="/graphql", method="POST"))
        self.assertTrue(self._assert_transform_header(d_gql).startswith("Bearer ghs_read_"))

        # Foreign owner REST GET -> Allow without credentials; foreign write -> Deny.
        d_foreign = self.engine.evaluate(hook_payload(host="api.github.com", path="/repos/someone-else/repo", method="GET"))
        self.assertEqual(d_foreign["decision"], {"type": "Allow"})

        d_foreign_write = self.engine.evaluate(
            hook_payload(host="api.github.com", path="/repos/someone-else/repo/contents/a.txt", method="PUT")
        )
        self.assertEqual(d_foreign_write["decision"]["type"], "Deny")

        # Numeric /repositories endpoints are denied to avoid owner bypass.
        d_num = self.engine.evaluate(hook_payload(host="api.github.com", path="/repositories/12345/contents/a.txt", method="PUT"))
        self.assertEqual(d_num["decision"]["type"], "Deny")

    def test_api_writes_scope_enforcement_and_permanently_blocked_paths(self):
        # Without lease, all API writes denied.
        d_no_lease = self.engine.evaluate(
            hook_payload(host="api.github.com", path=f"/repos/{ALLOWED_OWNER}/demo/contents/README.md", method="PUT")
        )
        self.assertEqual(d_no_lease["decision"]["type"], "Deny")

        # With contents_write lease: contents & git writes allowed, PR writes denied.
        self.leases.grant(
            repo="demo",
            scope="contents_write",
            duration_hours=2,
            reason="Commit code",
            granted_to="caller-1",
            request_id="c" * 32,
        )
        d_file = self.engine.evaluate(
            hook_payload(host="api.github.com", path=f"/repos/{ALLOWED_OWNER}/demo/contents/src/main.py", method="PUT")
        )
        self.assertTrue(self._assert_transform_header(d_file).startswith("Bearer ghs_write_demo_"))

        d_pr_denied = self.engine.evaluate(
            hook_payload(host="api.github.com", path=f"/repos/{ALLOWED_OWNER}/demo/pulls", method="POST")
        )
        self.assertEqual(d_pr_denied["decision"]["type"], "Deny")

        # Upgrade lease to contents_and_pr_write: PR creation now allowed.
        self.leases.grant(
            repo="demo",
            scope="contents_and_pr_write",
            duration_hours=2,
            reason="Open PR",
            granted_to="caller-1",
            request_id="p" * 32,
        )
        d_pr_ok = self.engine.evaluate(
            hook_payload(host="api.github.com", path=f"/repos/{ALLOWED_OWNER}/demo/pulls", method="POST")
        )
        self.assertTrue(self._assert_transform_header(d_pr_ok).startswith("Bearer ghs_write_demo_"))

        # Permanently blocked paths MUST remain DENIED even with contents_and_pr_write!
        blocked_cases = [
            ("PUT", f"/repos/{ALLOWED_OWNER}/demo/contents/.github/workflows/ci.yml"),
            ("DELETE", f"/repos/{ALLOWED_OWNER}/demo/contents/.github/workflows/ci.yml"),
            ("PUT", f"/repos/{ALLOWED_OWNER}/demo/contents/.GITHUB/WORKFLOWS/deploy.yaml"),
            ("PUT", f"/repos/{ALLOWED_OWNER}/demo/contents/.github/workflows"),
            ("POST", f"/repos/{ALLOWED_OWNER}/demo/actions/workflows/ci.yml/dispatches"),
            ("PUT", f"/repos/{ALLOWED_OWNER}/demo/actions/secrets/API_KEY"),
            ("POST", f"/repos/{ALLOWED_OWNER}/demo/actions/variables"),
            ("POST", f"/repos/{ALLOWED_OWNER}/demo/hooks"),
            ("POST", f"/repos/{ALLOWED_OWNER}/demo/keys"),
            ("PUT", f"/repos/{ALLOWED_OWNER}/demo/environments/production"),
            ("POST", f"/repos/{ALLOWED_OWNER}/demo/pages"),
            ("POST", f"/repos/{ALLOWED_OWNER}/demo/transfer"),
            ("PUT", f"/repos/{ALLOWED_OWNER}/demo/collaborators/attacker"),
            ("PUT", f"/repos/{ALLOWED_OWNER}/demo/branches/main/protection"),
            ("DELETE", f"/repos/{ALLOWED_OWNER}/demo/branches/release/v1/protection"),
            ("POST", f"/repos/{ALLOWED_OWNER}/demo/rulesets"),
            ("PATCH", f"/repos/{ALLOWED_OWNER}/demo"),
            ("DELETE", f"/repos/{ALLOWED_OWNER}/demo"),
        ]
        for method, path in blocked_cases:
            decision = self.engine.evaluate(hook_payload(host="api.github.com", path=path, method=method))
            self._assert_cache_zero(decision)
            self.assertEqual(decision["decision"]["type"], "Deny", f"Expected Deny for {method} {path}")

    def test_path_traversal_encoding_scheme_and_host_attacks_denied(self):
        self.leases.grant(
            repo="demo",
            scope="contents_and_pr_write",
            duration_hours=2,
            reason="Test",
            granted_to="caller-1",
            request_id="x" * 32,
        )
        malicious_payloads = [
            # Path traversal and dot segments
            hook_payload(host="github.com", path=f"/other/../{ALLOWED_OWNER}/demo.git/info/refs"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/./demo.git/info/refs"),
            hook_payload(host="api.github.com", path=f"/repos/{ALLOWED_OWNER}/demo/contents/a/../../.github/workflows/ci.yml", method="PUT"),
            # Encoded dots / slashes / double encoding / backslashes / @ / control chars
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/%2e%2e/other/repo.git/info/refs"),
            hook_payload(host="api.github.com", path=f"/repos/{ALLOWED_OWNER}/demo/contents/%2egithub/workflows/ci.yml", method="PUT"),
            hook_payload(host="api.github.com", path=f"/repos/{ALLOWED_OWNER}/demo/contents/.github%2fworkflows/ci.yml", method="PUT"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}%2Fdemo.git/info/refs"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/%252e%252e/demo.git/info/refs"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}\\demo.git/info/refs"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}%5cdemo.git/info/refs"),
            hook_payload(host="github.com", path=f"/@{ALLOWED_OWNER}/demo.git/info/refs"),
            hook_payload(host="github.com", path=f"/%40{ALLOWED_OWNER}/demo.git/info/refs"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs\r\nX-Injected: 1"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs%00"),
            hook_payload(host="github.com", path=f"//{ALLOWED_OWNER}/demo.git/info/refs"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs#frag"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs?service=git-upload-pack&service=git-receive-pack"),
            # Disallowed scheme / protocol / host / port / apiVersion
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs", scheme="http"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs", protocol="tds"),
            hook_payload(host="github.com:8443", path=f"/{ALLOWED_OWNER}/demo.git/info/refs"),
            hook_payload(host="user@github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs"),
            hook_payload(host="github.com.", path=f"/{ALLOWED_OWNER}/demo.git/info/refs"),
            hook_payload(host="evil.example.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs"),
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs", api_version="wrong/v1"),
        ]
        for payload in malicious_payloads:
            decision = self.engine.evaluate(payload)
            self._assert_cache_zero(decision)
            self.assertEqual(decision["decision"]["type"], "Deny", f"Expected Deny for {payload}")

    def test_optional_copilot_mcp_readonly_toggle(self):
        req = hook_payload(host="api.githubcopilot.com", path="/mcp/readonly", method="POST")
        # Disabled by default.
        d_off = self.engine.evaluate(req)
        self.assertEqual(d_off["decision"]["type"], "Deny")

        # Enabled -> read-only Bearer on /mcp/readonly ONLY.
        enabled_engine = EgressPolicyEngine(
            allowed_owner=ALLOWED_OWNER,
            lease_store=self.leases,
            token_provider=self.tokens,
            enable_copilot_mcp_readonly=True,
        )
        d_on = enabled_engine.evaluate(req)
        self.assertTrue(self._assert_transform_header(d_on).startswith("Bearer ghs_read_"))

        # Other paths on api.githubcopilot.com remain denied.
        d_other = enabled_engine.evaluate(hook_payload(host="api.githubcopilot.com", path="/mcp", method="POST"))
        self.assertEqual(d_other["decision"]["type"], "Deny")

    def test_chunked_transfer_encoding_without_content_length_in_wsgi_and_azure_functions(self):
        agent_tok = secrets.token_urlsafe(32)
        egress_tok = secrets.token_urlsafe(32)
        enroll_tok = secrets.token_urlsafe(32)
        approval_tok = secrets.token_urlsafe(32)
        config = GuardConfig(
            mode="local",
            allowed_owner=ALLOWED_OWNER,
            github_app_id=101,
            github_installation_id=202,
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
                api_token=approval_tok,
            ),
            store_sqlite_path=str(Path(self.tmp.name, "guard.db")),
            local_auth=LocalAuthConfig(
                agent_token=agent_tok,
                egress_token=egress_tok,
                enrollment_token=enroll_tok,
                enrollment_loopback_only=True,
            ),
        )
        trust = Trust(
            self.store,
            origin=ORIGIN,
            audience="github-guard",
            app_id="github-guard",
            owner="owner",
            client_id=GOOGLE_CLIENT_ID,
            email=OWNER_EMAIL,
        )
        approval_client = Client(trust, token=approval_tok, resource_type="github_owner", resource_id=ALLOWED_OWNER)
        auth = LocalTokenAuthenticator(
            agent_token=agent_tok,
            egress_token=egress_tok,
            enrollment_token=enroll_tok,
            enrollment_loopback_only=True,
        )
        service = GitHubGuardService(
            config=config,
            store=self.store,
            leases=self.leases,
            token_provider=self.tokens,
            policy_engine=self.engine,
            trust=trust,
            approval_client=approval_client,
            authenticator=auth,
            clock=self.clock,
        )
        wsgi_app = create_wsgi_app(service)

        # 1. WSGI: Transfer-Encoding: chunked, NO Content-Length, small chunk reads -> 200 Transform.
        payload_bytes = json.dumps(
            hook_payload(host="github.com", path=f"/{ALLOWED_OWNER}/demo.git/info/refs", method="GET")
        ).encode("utf-8")
        status, resp_headers, body = wsgi_call(
            wsgi_app,
            "POST",
            "/api/egress/github",
            body=payload_bytes,
            headers={"Authorization": "Bearer " + egress_tok, "Content-Type": "application/json"},
            chunked=True,
            chunk_size=5,
        )
        self.assertEqual(status, 200)
        self.assertEqual(resp_headers["Cache-Control"], "no-store")
        self.assertEqual(body["decision"]["type"], "Transform")
        self.assertEqual(body["cacheTtlSeconds"], 0)

        # 2. WSGI: Oversized chunked payload (> 64 KiB) without Content-Length -> 413.
        oversized = b'{"padding":"' + (b"a" * (MAX_EGRESS_BODY + 100)) + b'"}'
        status_big, _, _ = wsgi_call(
            wsgi_app,
            "POST",
            "/api/egress/github",
            body=oversized,
            headers={"Authorization": "Bearer " + egress_tok, "Content-Type": "application/json"},
            chunked=True,
            chunk_size=1024,
        )
        self.assertEqual(status_big, 413)

        # 3. Azure Functions bridge(): Transfer-Encoding: chunked, NO Content-Length -> 200 & 413.
        az_req = func.HttpRequest(
            method="POST",
            url="https://github-guard.example.org/api/egress/github",
            headers={
                "Authorization": "Bearer " + egress_tok,
                "Content-Type": "application/json",
                "Transfer-Encoding": "chunked",
            },
            body=payload_bytes,
        )
        az_resp = function_app.bridge(wsgi_app, az_req)
        self.assertEqual(az_resp.status_code, 200)
        az_data = json.loads(az_resp.get_body().decode("utf-8"))
        self.assertEqual(az_data["decision"]["type"], "Transform")
        self.assertEqual(az_data["cacheTtlSeconds"], 0)

        az_req_big = func.HttpRequest(
            method="POST",
            url="https://github-guard.example.org/api/egress/github",
            headers={
                "Authorization": "Bearer " + egress_tok,
                "Content-Type": "application/json",
                "Transfer-Encoding": "chunked",
            },
            body=oversized,
        )
        az_resp_big = function_app.bridge(wsgi_app, az_req_big)
        self.assertEqual(az_resp_big.status_code, 413)


if __name__ == "__main__":
    unittest.main()
