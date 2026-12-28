"""Unit tests for Entra JWT v2 and local bearer token authentication and role separation."""

import secrets
import time
import unittest

from github_guard.auth import AuthError, EntraAuthenticator, LocalTokenAuthenticator
from tests.helpers import (
    AGENT_OID,
    EGRESS_OID,
    ENROLLMENT_OID,
    ENTRA_AUDIENCE,
    TENANT_ID,
    FakeEntraIssuer,
)


class EntraAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer = FakeEntraIssuer()

    def setUp(self):
        self.auth = EntraAuthenticator(
            tenant_id=TENANT_ID,
            audience=ENTRA_AUDIENCE,
            agent_object_ids=[AGENT_OID],
            egress_object_ids=[EGRESS_OID],
            enrollment_object_ids=[ENROLLMENT_OID],
            jwks_client=self.issuer,
        )

    def test_role_and_oid_separation_enforced(self):
        agent_jwt = self.issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"])
        egress_jwt = self.issuer.token(oid=EGRESS_OID, roles=["GitHubGuard.EgressHook"])
        enroll_jwt = self.issuer.token(oid=ENROLLMENT_OID, roles=["GitHubGuard.OwnerEnrollment"])

        # Each caller class succeeds on its own class.
        caller_agent = self.auth.authenticate("Bearer " + agent_jwt, "agent")
        self.assertEqual(caller_agent.caller_class, "agent")
        self.assertEqual(caller_agent.subject, AGENT_OID)

        caller_egress = self.auth.authenticate("Bearer " + egress_jwt, "egress")
        self.assertEqual(caller_egress.caller_class, "egress")

        caller_enroll = self.auth.authenticate("Bearer " + enroll_jwt, "enrollment")
        self.assertEqual(caller_enroll.caller_class, "enrollment")

        # Cross-class access is strictly forbidden (403).
        for tok, bad_class in (
            (agent_jwt, "enrollment"),
            (agent_jwt, "egress"),
            (egress_jwt, "enrollment"),
            (egress_jwt, "agent"),
            (enroll_jwt, "agent"),
            (enroll_jwt, "egress"),
        ):
            with self.assertRaises(AuthError) as ctx:
                self.auth.authenticate("Bearer " + tok, bad_class)
            self.assertEqual(ctx.exception.status_code, 403)

    def test_rejects_bad_claims_tokens_and_delegated_scopes(self):
        # Missing / malformed auth header -> 401.
        for header in (None, "", "Basic abc", "Bearer "):
            with self.assertRaises(AuthError) as ctx:
                self.auth.authenticate(header, "agent")
            self.assertEqual(ctx.exception.status_code, 401)

        # Wrong audience / wrong tenant / v1.0 / expired -> 401.
        bad_tokens_401 = [
            self.issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"], aud="api://wrong"),
            self.issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"], tid="00000000-0000-0000-0000-000000000099"),
            self.issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"], ver="1.0"),
            self.issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"], exp=int(time.time()) - 10),
        ]
        for tok in bad_tokens_401:
            with self.assertRaises(AuthError) as ctx:
                self.auth.authenticate("Bearer " + tok, "agent")
            self.assertEqual(ctx.exception.status_code, 401)

        # Delegated user token (scp / idtyp=user) or wrong role or unknown OID -> 403.
        bad_tokens_403 = [
            self.issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"], scp="user_impersonation"),
            self.issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"], idtyp="user"),
            self.issuer.token(oid=AGENT_OID, roles=["Wrong.Role"]),
            self.issuer.token(oid="00000000-0000-0000-0000-000000000099", roles=["GitHubGuard.Agent"]),
        ]
        for tok in bad_tokens_403:
            with self.assertRaises(AuthError) as ctx:
                self.auth.authenticate("Bearer " + tok, "agent")
            self.assertEqual(ctx.exception.status_code, 403)

    def test_entra_audience_normalization_accepts_guid_and_api_uri_and_rejects_invalid(self):
        bare_guid = ENTRA_AUDIENCE.removeprefix("api://")
        agent_jwt = self.issuer.token(oid=AGENT_OID, roles=["GitHubGuard.Agent"])

        for configured_aud in (bare_guid, bare_guid.upper(), f"api://{bare_guid}", f"api://{bare_guid.upper()}"):
            auth = EntraAuthenticator(
                tenant_id=TENANT_ID,
                audience=configured_aud,
                agent_object_ids=[AGENT_OID],
                egress_object_ids=[EGRESS_OID],
                enrollment_object_ids=[ENROLLMENT_OID],
                jwks_client=self.issuer,
            )
            self.assertEqual(auth.audience, bare_guid.lower())
            caller = auth.authenticate("Bearer " + agent_jwt, "agent")
            self.assertEqual(caller.subject, AGENT_OID)

        for bad_aud in ("", "not-a-guid", "https://example.org", "api://not-a-guid", f"api://{bare_guid}/extra"):
            with self.assertRaises(ValueError):
                EntraAuthenticator(
                    tenant_id=TENANT_ID,
                    audience=bad_aud,
                    agent_object_ids=[AGENT_OID],
                    egress_object_ids=[EGRESS_OID],
                    enrollment_object_ids=[ENROLLMENT_OID],
                    jwks_client=self.issuer,
                )

    def test_startup_rejects_overlapping_enrollment_identity_or_role(self):
        with self.assertRaises(ValueError):
            EntraAuthenticator(
                tenant_id=TENANT_ID,
                audience=ENTRA_AUDIENCE,
                agent_object_ids=[AGENT_OID],
                egress_object_ids=[EGRESS_OID],
                enrollment_object_ids=[AGENT_OID],
                jwks_client=self.issuer,
            )
        with self.assertRaises(ValueError):
            EntraAuthenticator(
                tenant_id=TENANT_ID,
                audience=ENTRA_AUDIENCE,
                agent_object_ids=[AGENT_OID],
                egress_object_ids=[EGRESS_OID],
                enrollment_object_ids=[ENROLLMENT_OID],
                agent_role="SameRole",
                enrollment_role="SameRole",
                jwks_client=self.issuer,
            )


class LocalTokenAuthTests(unittest.TestCase):
    def setUp(self):
        self.agent_tok = secrets.token_urlsafe(32)
        self.egress_tok = secrets.token_urlsafe(32)
        self.enroll_tok = secrets.token_urlsafe(32)
        self.auth = LocalTokenAuthenticator(
            agent_token=self.agent_tok,
            egress_token=self.egress_tok,
            enrollment_token=self.enroll_tok,
            enrollment_loopback_only=True,
        )

    def test_distinct_tokens_and_enrollment_guards(self):
        self.assertEqual(self.auth.authenticate("Bearer " + self.agent_tok, "agent").caller_class, "agent")
        self.assertEqual(self.auth.authenticate("Bearer " + self.egress_tok, "egress").caller_class, "egress")
        self.assertEqual(
            self.auth.authenticate("Bearer " + self.enroll_tok, "enrollment", remote_addr="127.0.0.1").caller_class,
            "enrollment",
        )

        # Agent token cannot call enrollment (403).
        with self.assertRaises(AuthError) as ctx:
            self.auth.authenticate("Bearer " + self.agent_tok, "enrollment", remote_addr="127.0.0.1")
        self.assertEqual(ctx.exception.status_code, 403)

        # Enrollment rejects Origin header and non-loopback IP when loopback-only is enabled.
        with self.assertRaises(AuthError) as ctx:
            self.auth.authenticate("Bearer " + self.enroll_tok, "enrollment", remote_addr="127.0.0.1", has_origin=True)
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(AuthError) as ctx:
            self.auth.authenticate("Bearer " + self.enroll_tok, "enrollment", remote_addr="10.0.0.5")
        self.assertEqual(ctx.exception.status_code, 403)

        # Unknown token -> 401.
        with self.assertRaises(AuthError) as ctx:
            self.auth.authenticate("Bearer " + secrets.token_urlsafe(32), "agent")
        self.assertEqual(ctx.exception.status_code, 401)

    def test_startup_rejects_duplicate_or_weak_tokens(self):
        tok = secrets.token_urlsafe(32)
        with self.assertRaises(ValueError):
            LocalTokenAuthenticator(agent_token=tok, egress_token=tok, enrollment_token=secrets.token_urlsafe(32))
        with self.assertRaises(ValueError):
            LocalTokenAuthenticator(agent_token="short", egress_token=tok, enrollment_token=secrets.token_urlsafe(32))


if __name__ == "__main__":
    unittest.main()
