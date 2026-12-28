"""Unit tests for the standalone local stdio MCP client."""

import asyncio
import io
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlsplit

from mcp.server.mcpserver.exceptions import ToolError

from approval_kit import Client, Trust
from approval_kit.proof import enrollment_nonce, login_nonce, registered
from github_guard.app import create_wsgi_app
from github_guard.auth import LocalTokenAuthenticator
from github_guard.config import ApprovalConfig, GuardConfig, LocalAuthConfig
from github_guard.github_app import GitHubAppTokenProvider
from github_guard.leases import LeaseStore
from github_guard.policy import EgressPolicyEngine
from github_guard.service import GitHubGuardService
from github_guard.store import SQLiteStore
from mcp_client.github_guard_mcp import GuardHttpClient, create_server
from tests.helpers import (
    ALLOWED_OWNER,
    GOOGLE_CLIENT_ID,
    ORIGIN,
    OWNER_EMAIL,
    FakeApprovalKitServer,
    FakeClock,
    FakeGitHubAppAPI,
    FakeGoogleIssuer,
    FakeResponse,
    SoftwareAuthenticator,
    generate_rsa_pem,
    wsgi_call,
)


class MCPClientTests(unittest.TestCase):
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
        self.approval_tok = secrets.token_urlsafe(32)

        self.kit_server = FakeApprovalKitServer(origin=ORIGIN, expected_token=self.approval_tok, clock=self.clock)
        self.gh_api = FakeGitHubAppAPI(expected_app_id=303, public_key=self.rsa_key.public_key(), clock=self.clock)
        self.store = SQLiteStore(str(Path(self.tmp.name, "guard.db")))
        self.leases = LeaseStore(self.store, allowed_owner=ALLOWED_OWNER, max_grant_hours=24, clock=self.clock)
        self.tokens = GitHubAppTokenProvider(
            app_id=303,
            installation_id=404,
            private_key_pem=self.rsa_pem,
            opener=self.gh_api.open,
            clock=self.clock,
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
            token=self.approval_tok,
            resource_type="github_owner",
            resource_id=ALLOWED_OWNER,
        )
        config = GuardConfig(
            mode="local",
            allowed_owner=ALLOWED_OWNER,
            github_app_id=303,
            github_installation_id=404,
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
                api_token=self.approval_tok,
            ),
            store_sqlite_path=str(Path(self.tmp.name, "guard.db")),
            local_auth=LocalAuthConfig(
                agent_token=self.agent_tok,
                egress_token=self.egress_tok,
                enrollment_token=self.enroll_tok,
                enrollment_loopback_only=True,
            ),
        )
        service = GitHubGuardService(
            config=config,
            store=self.store,
            leases=self.leases,
            token_provider=self.tokens,
            policy_engine=EgressPolicyEngine(
                allowed_owner=ALLOWED_OWNER,
                lease_store=self.leases,
                token_provider=self.tokens,
            ),
            trust=self.trust,
            approval_client=self.approval_client,
            authenticator=LocalTokenAuthenticator(
                agent_token=self.agent_tok,
                egress_token=self.egress_tok,
                enrollment_token=self.enroll_tok,
            ),
            clock=self.clock,
        )
        self.wsgi_app = create_wsgi_app(service)

        self.enterContext(patch("approval_kit.proof.fetch", return_value=self.google.keys))
        self.enterContext(patch("approval_kit.client.fetch", side_effect=self.kit_server.fetch))
        self.enterContext(patch("approval_kit.client.time.time", side_effect=self.clock))
        self.enterContext(patch("approval_kit.trust.time.time", side_effect=self.clock))
        self.enterContext(patch("approval_kit.proof.time.time", side_effect=self.clock))

        # Enroll passkey directly so approval claim can succeed.
        c1 = secrets.token_urlsafe(32)
        s1 = self.trust.sync(c1, self.google.token(login_nonce(ORIGIN, c1)))
        reg = self.webauthn.credential(s1["challenge"], register=True)
        cred = registered(reg, s1["challenge"], ORIGIN)
        self.anchor = cred
        self.trust.sync(
            s1["challenge"],
            self.google.token(enrollment_nonce(self.trust.binding, s1["issuer"], cred, s1["challenge"])),
            reg,
        )

        def wsgi_opener(req, timeout=30):
            path = urlsplit(req.full_url).path
            hdrs = dict(req.header_items())
            status, resp_hdrs, resp_obj = wsgi_call(
                self.wsgi_app,
                req.get_method(),
                path,
                body=req.data,
                headers=hdrs,
            )
            encoded = json.dumps(resp_obj).encode("utf-8")
            if status >= 400:
                raise HTTPError(req.full_url, status, "Error", resp_hdrs, io.BytesIO(encoded))
            return FakeResponse(status, encoded, headers=resp_hdrs)

        self.http_client = GuardHttpClient(
            "http://127.0.0.1:8080",
            token_provider=lambda: self.agent_tok,
            opener=wsgi_opener,
        )

    def test_mcp_tools_registered_with_clear_limits_and_full_lifecycle(self):
        policy_hint = self.http_client.get_policy()
        server = create_server(self.http_client, policy_hint=policy_hint)

        tools = asyncio.run(server.list_tools())
        names = {t.name for t in tools}
        self.assertEqual(
            names,
            {
                "github_policy",
                "github_request_write_access",
                "github_check_write_access",
                "github_revoke_write_grant",
            },
        )

        by_name = {t.name: t for t in tools}
        req_desc = by_name["github_request_write_access"].description
        self.assertIn(".github/workflows/*", req_desc)
        self.assertIn("1-24 hours", req_desc)
        self.assertIn("never auto-request approval", req_desc)
        self.assertIn("Never claim that a push notification was delivered", req_desc)
        self.assertIn("visually compare", req_desc)
        self.assertIn("manually at the bookmarked verification_uri", req_desc)
        self.assertIn("cacheTtlSeconds=0", by_name["github_revoke_write_grant"].description)

        def invoke(tool_name: str, arguments: dict) -> dict:
            res = asyncio.run(server.call_tool(tool_name, arguments))
            self.assertFalse(res.is_error, f"Unexpected tool error: {res}")
            if res.structured_content is not None:
                return res.structured_content
            return json.loads(res.content[0].text)

        # Call github_policy via MCPServer.
        policy_out = invoke("github_policy", {})
        self.assertEqual(policy_out["allowed_owner"], ALLOWED_OWNER)
        self.assertEqual(policy_out["active_write_grants"], [])

        # Call github_request_write_access.
        req_out = invoke(
            "github_request_write_access",
            {
                "repo": "mcp-demo",
                "duration_hours": 4,
                "scope": "contents_write",
                "reason": "Implement MCP test",
            },
        )
        self.assertEqual(req_out["status"], "pending")
        req_id = req_out["request_id"]

        # Approve & claim via github_check_write_access.
        self.kit_server.approve(req_id, self.webauthn, anchor=self.anchor)
        claim_out = invoke("github_check_write_access", {"request_id": req_id})
        self.assertEqual(claim_out["status"], "approved")
        self.assertEqual(claim_out["grant"]["repo"], "mcp-demo")

        # Revoke via github_revoke_write_grant.
        revoke_out = invoke("github_revoke_write_grant", {"repo": "mcp-demo"})
        self.assertEqual(revoke_out["revoked_count"], 1)

        # Invalid selector combination fails cleanly with ToolError / is_error.
        try:
            err_res = asyncio.run(server.call_tool("github_revoke_write_grant", {"repo": "mcp-demo", "revoke_all": True}))
            self.assertTrue(err_res.is_error)
        except ToolError:
            pass

    def test_client_rejects_non_https_remote_url(self):
        with self.assertRaises(ValueError):
            GuardHttpClient("http://remote.example.org", token_provider=lambda: self.agent_tok)

    def test_egress_proxy_auth_mode_omits_authorization_and_requires_https(self):
        captured_headers: list[dict[str, str]] = []

        def capturing_opener(req, timeout=30):
            captured_headers.append({k.lower(): v for k, v in req.header_items()})
            return FakeResponse(200, json.dumps({"allowed_owner": ALLOWED_OWNER}).encode("utf-8"))

        client = GuardHttpClient.from_env(
            {
                "GITHUB_GUARD_URL": "https://github-guard.example.org",
                "GITHUB_GUARD_AUTH_MODE": "egress_proxy",
            }
        )
        client._opener = capturing_opener
        result = client.get_policy()
        self.assertEqual(result["allowed_owner"], ALLOWED_OWNER)
        self.assertEqual(len(captured_headers), 1)
        self.assertNotIn("authorization", captured_headers[0])

        # egress_proxy strictly requires HTTPS (even loopback HTTP is rejected).
        for bad_url in ("http://127.0.0.1:8080", "http://github-guard.example.org"):
            with self.assertRaises(ValueError):
                GuardHttpClient.from_env(
                    {
                        "GITHUB_GUARD_URL": bad_url,
                        "GITHUB_GUARD_AUTH_MODE": "egress_proxy",
                    }
                )

        # Cannot mix egress_proxy with a local token provider or pass an unknown auth mode.
        with self.assertRaises(ValueError):
            GuardHttpClient(
                "https://github-guard.example.org",
                token_provider=lambda: self.agent_tok,
                egress_proxy=True,
            )
        with self.assertRaises(ValueError):
            GuardHttpClient.from_env(
                {
                    "GITHUB_GUARD_URL": "https://github-guard.example.org",
                    "GITHUB_GUARD_AUTH_MODE": "unsupported",
                }
            )


if __name__ == "__main__":
    unittest.main()
