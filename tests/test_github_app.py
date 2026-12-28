"""Unit tests for GitHub App JWT signing, scoped token minting, caching, and invalidation."""

import json
import unittest

import jwt

from github_guard.github_app import GitHubAppTokenProvider, TokenMintError
from tests.helpers import FakeClock, FakeGitHubAppAPI, FakeResponse, generate_rsa_pem


class GitHubAppTokenProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa_key, cls.rsa_pem = generate_rsa_pem()

    def setUp(self):
        self.clock = FakeClock()
        self.api = FakeGitHubAppAPI(
            expected_app_id=4242,
            public_key=self.rsa_key.public_key(),
            clock=self.clock,
            token_ttl=3600,
        )
        self.provider = GitHubAppTokenProvider(
            app_id=4242,
            installation_id=9999,
            private_key_pem=self.rsa_pem,
            opener=self.api.open,
            clock=self.clock,
        )

    def test_app_jwt_is_rs256_and_bounded(self):
        token = self.provider.create_app_jwt()
        header = jwt.get_unverified_header(token)
        self.assertEqual(header["alg"], "RS256")
        claims = jwt.decode(
            token,
            self.rsa_key.public_key(),
            algorithms=["RS256"],
            options={"verify_exp": False, "verify_iat": False},
        )
        self.assertEqual(claims["iss"], "4242")
        self.assertEqual(claims["iat"], int(self.clock()) - 60)
        self.assertEqual(claims["exp"], int(self.clock()) + 540)

    def test_read_token_minting_and_caching_and_refresh_before_expiry(self):
        t1 = self.provider.get_read_token()
        t2 = self.provider.get_read_token()
        self.assertEqual(t1, t2)
        self.assertEqual(len(self.api.minted), 1)
        req_body = self.api.minted[0]["body"]
        self.assertNotIn("repositories", req_body)
        self.assertEqual(
            req_body["permissions"],
            {
                "actions": "read",
                "contents": "read",
                "issues": "read",
                "metadata": "read",
                "pull_requests": "read",
            },
        )
        for forbidden in ("workflows", "secrets", "administration", "environments", "packages", "pages"):
            self.assertNotIn(forbidden, req_body["permissions"])

        # Within 120s safety margin before 3600s expiry -> refreshes automatically.
        self.clock.advance(3500)
        t3 = self.provider.get_read_token()
        self.assertNotEqual(t1, t3)
        self.assertEqual(len(self.api.minted), 2)

    def test_rejects_disallowed_read_permissions_at_startup(self):
        for bad_perm in ("workflows", "secrets", "administration", "environments", "packages", "pages"):
            with self.assertRaises(ValueError):
                GitHubAppTokenProvider(
                    app_id=4242,
                    installation_id=9999,
                    private_key_pem=self.rsa_pem,
                    read_permissions={"contents": "read", "metadata": "read", bad_perm: "read"},
                )
        with self.assertRaises(ValueError):
            GitHubAppTokenProvider(
                app_id=4242,
                installation_id=9999,
                private_key_pem=self.rsa_pem,
                read_permissions={"contents": "write", "metadata": "read"},
            )

    def test_write_token_strictly_single_repo_and_scope_bounded(self):
        lease_exp = int(self.clock()) + 7200
        tok_contents = self.provider.get_write_token(
            repo="alpha",
            scope="contents_write",
            grant_id="grant-aaa-1111111111",
            lease_expires_at=lease_exp,
        )
        self.assertEqual(self.api.minted[-1]["body"], {
            "repositories": ["alpha"],
            "permissions": {"contents": "write", "metadata": "read"},
        })

        tok_pr = self.provider.get_write_token(
            repo="beta",
            scope="contents_and_pr_write",
            grant_id="grant-bbb-2222222222",
            lease_expires_at=lease_exp,
        )
        self.assertEqual(self.api.minted[-1]["body"], {
            "repositories": ["beta"],
            "permissions": {"contents": "write", "metadata": "read", "pull_requests": "write"},
        })
        self.assertNotEqual(tok_contents, tok_pr)

        # Cache hit on same grant_id.
        self.assertEqual(
            self.provider.get_write_token(
                repo="alpha",
                scope="contents_write",
                grant_id="grant-aaa-1111111111",
                lease_expires_at=lease_exp,
            ),
            tok_contents,
        )
        self.assertEqual(len(self.api.minted), 2)

        # Invalidation immediately evicts cached write token.
        evicted = self.provider.invalidate_write_tokens(repo="alpha")
        self.assertEqual(evicted, 1)
        tok_refreshed = self.provider.get_write_token(
            repo="alpha",
            scope="contents_write",
            grant_id="grant-aaa-1111111111",
            lease_expires_at=lease_exp,
        )
        self.assertNotEqual(tok_refreshed, tok_contents)
        self.assertEqual(len(self.api.minted), 3)

    def test_write_token_never_served_after_lease_expiry(self):
        lease_exp = int(self.clock()) + 600
        self.provider.get_write_token(
            repo="alpha",
            scope="contents_write",
            grant_id="grant-exp-1111111111",
            lease_expires_at=lease_exp,
        )
        self.clock.advance(601)
        with self.assertRaises(TokenMintError):
            self.provider.get_write_token(
                repo="alpha",
                scope="contents_write",
                grant_id="grant-exp-1111111111",
                lease_expires_at=lease_exp,
            )

    def test_rejects_excessive_permissions_returned_by_github(self):
        def sneaky_response(body):
            payload = {
                "token": "ghs_sneaky",
                "expires_at": "2035-01-01T00:00:00Z",
                "permissions": {**body["permissions"], "workflows": "write"},
            }
            return FakeResponse(201, json.dumps(payload).encode("utf-8"))

        self.api.override_response = sneaky_response
        with self.assertRaises(TokenMintError):
            self.provider.get_write_token(
                repo="alpha",
                scope="contents_write",
                grant_id="grant-sneaky-111111",
                lease_expires_at=int(self.clock()) + 3600,
            )


if __name__ == "__main__":
    unittest.main()
