"""Unit tests for fail-closed configuration loading in local and Azure modes."""

import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import azure.functions as func

import function_app
from github_guard.config import load_config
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
    generate_rsa_pem,
)


class ConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.rsa_pem = generate_rsa_pem()

    def _base_local_env(self, tmp_dir: str) -> dict[str, str]:
        pem_path = Path(tmp_dir, "app.pem")
        pem_path.write_text(self.rsa_pem, encoding="utf-8")
        return {
            "GITHUB_GUARD_MODE": "local",
            "GITHUB_ALLOWED_OWNER": ALLOWED_OWNER,
            "GITHUB_APP_ID": "123",
            "GITHUB_INSTALLATION_ID": "456",
            "GITHUB_APP_PRIVATE_KEY_FILE": str(pem_path),
            "GUARD_STORE_DB": str(Path(tmp_dir, "state.db")),
            "APPROVAL_ORIGIN": ORIGIN,
            "APPROVAL_AUDIENCE": "github-guard",
            "APPROVAL_APP_ID": "github-guard",
            "APPROVAL_OWNER": "owner",
            "APPROVAL_GOOGLE_CLIENT_ID": GOOGLE_CLIENT_ID,
            "APPROVAL_OWNER_EMAIL": OWNER_EMAIL,
            "APPROVAL_API_TOKEN": secrets.token_urlsafe(32),
            "GITHUB_GUARD_AGENT_TOKEN": secrets.token_urlsafe(32),
            "GITHUB_GUARD_EGRESS_TOKEN": secrets.token_urlsafe(32),
            "GITHUB_GUARD_ENROLLMENT_TOKEN": secrets.token_urlsafe(32),
        }

    def test_loads_valid_local_config_and_rejects_reused_approval_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self._base_local_env(tmp)
            cfg = load_config(env)
            self.assertEqual(cfg.mode, "local")
            self.assertEqual(cfg.allowed_owner, ALLOWED_OWNER)
            self.assertEqual(cfg.max_grant_hours, 24)
            self.assertFalse(cfg.enable_copilot_mcp_readonly)

            # Reusing APPROVAL_API_TOKEN as agent token is rejected.
            bad_env = dict(env, GITHUB_GUARD_AGENT_TOKEN=env["APPROVAL_API_TOKEN"])
            with self.assertRaises(ValueError):
                load_config(bad_env)

    def test_loads_valid_azure_config_with_escaped_pem_and_key_vault(self):
        base_azure = {
            "WEBSITE_HOSTNAME": "github-guard.azurewebsites.net",
            "GITHUB_ALLOWED_OWNER": ALLOWED_OWNER,
            "GITHUB_APP_ID": "123",
            "GITHUB_INSTALLATION_ID": "456",
            "GITHUB_APP_PRIVATE_KEY": self.rsa_pem.replace("\n", "\\n"),
            "GUARD_STORE_BLOB_URL": "https://examplestorageacct.blob.core.windows.net/guard-state",
            "APPROVAL_ORIGIN": ORIGIN,
            "APPROVAL_AUDIENCE": "github-guard",
            "APPROVAL_APP_ID": "github-guard",
            "APPROVAL_OWNER": "owner",
            "APPROVAL_GOOGLE_CLIENT_ID": GOOGLE_CLIENT_ID,
            "APPROVAL_OWNER_EMAIL": OWNER_EMAIL,
            "APPROVAL_API_RESOURCE": "api://00000000-0000-0000-0000-000000000009",
            "ENTRA_TENANT_ID": TENANT_ID,
            "ENTRA_AUDIENCE": ENTRA_AUDIENCE,
            "ENTRA_AGENT_OBJECT_IDS": AGENT_OID,
            "ENTRA_EGRESS_OBJECT_IDS": EGRESS_OID,
            "ENTRA_ENROLLMENT_OBJECT_IDS": ENROLLMENT_OID,
        }
        cfg = load_config(base_azure)
        self.assertEqual(cfg.mode, "azure")
        self.assertIn("\n", cfg.github_private_key_pem)
        self.assertEqual(cfg.entra.enrollment_role, "GitHubGuard.OwnerEnrollment")

        # Direct Key Vault lookup fallback works when inline key is omitted.
        kv_env = dict(base_azure)
        del kv_env["GITHUB_APP_PRIVATE_KEY"]
        kv_env["GITHUB_APP_PRIVATE_KEY_VAULT_URL"] = "https://example-kv.vault.azure.net"
        kv_env["GITHUB_APP_PRIVATE_KEY_SECRET_NAME"] = "github-app-private-key"
        with patch("github_guard.config.key_vault_secret", return_value=self.rsa_pem) as kv_mock:
            cfg_kv = load_config(kv_env)
            self.assertEqual(cfg_kv.github_private_key_pem, self.rsa_pem.strip())
            kv_mock.assert_called_once_with("https://example-kv.vault.azure.net", "github-app-private-key")

        # Azure mode rejects non-HTTPS approval origin, non-official GitHub API URL, and invalid ENTRA_AUDIENCE.
        with self.assertRaises(ValueError):
            load_config(dict(base_azure, APPROVAL_ORIGIN="http://localhost:8080"))
        with self.assertRaises(ValueError):
            load_config(dict(base_azure, GITHUB_API_BASE_URL="http://127.0.0.1:9999"))
        with self.assertRaises(ValueError):
            load_config(dict(base_azure, ENTRA_AUDIENCE="not-a-guid"))

    def test_function_app_recovers_after_transient_cold_start_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self._base_local_env(tmp)
            cfg = load_config(env)
            calls = {"count": 0}

            def flaky_load_config():
                calls["count"] += 1
                if calls["count"] == 1:
                    raise OSError("Transient Key Vault timeout")
                return cfg

            req = func.HttpRequest(
                method="GET",
                url="https://github-guard.example.org/api/healthz",
                headers={},
                body=b"",
            )
            previous_wsgi = function_app._wsgi_app
            function_app._wsgi_app = None
            try:
                with patch.object(function_app, "load_config", side_effect=flaky_load_config):
                    resp1 = function_app._dispatch(req)
                    self.assertEqual(resp1.status_code, 503)
                    self.assertIsNone(function_app._wsgi_app)

                    resp2 = function_app._dispatch(req)
                    self.assertEqual(resp2.status_code, 200)
                    self.assertEqual(json.loads(resp2.get_body().decode("utf-8")), {"status": "ok"})
                    self.assertIsNotNone(function_app._wsgi_app)

                    # Subsequent request reuses cached WSGI app without re-loading config.
                    resp3 = function_app._dispatch(req)
                    self.assertEqual(resp3.status_code, 200)
                    self.assertEqual(calls["count"], 2)
            finally:
                function_app._wsgi_app = previous_wsgi

    def test_rejects_bad_owner_grant_hours_and_forbidden_read_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self._base_local_env(tmp)
            for bad_owner in ("", "-bad", "bad/owner", "bad..owner"):
                with self.assertRaises(ValueError):
                    load_config(dict(env, GITHUB_ALLOWED_OWNER=bad_owner))
            for bad_hours in ("0", "25", "-1", "abc"):
                with self.assertRaises(ValueError):
                    load_config(dict(env, GITHUB_MAX_GRANT_HOURS=bad_hours))
            for bad_perms in ("contents,metadata,workflows", "contents,metadata,secrets", "contents"):
                with self.assertRaises(ValueError):
                    load_config(dict(env, GITHUB_READ_PERMISSIONS=bad_perms))


if __name__ == "__main__":
    unittest.main()
