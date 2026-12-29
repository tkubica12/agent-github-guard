"""Unit tests for fail-closed configuration loading, unified WSGI server, and Azure MI helpers."""

import base64
import json
import os
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import azure.functions as func

import function_app
import local_server
from github_guard.app import MAX_EGRESS_BODY, create_wsgi_app
from github_guard.azure import clear_token_cache, managed_identity_token
from github_guard.config import load_config
from github_guard.service import GitHubGuardService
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
    FakeResponse,
    generate_rsa_pem,
    wsgi_call,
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

    def _base_azure_env(self) -> dict[str, str]:
        return {
            "GITHUB_GUARD_MODE": "azure",
            "GITHUB_ALLOWED_OWNER": ALLOWED_OWNER,
            "GITHUB_APP_ID": "123",
            "GITHUB_INSTALLATION_ID": "456",
            "GITHUB_APP_PRIVATE_KEY_BASE64": base64.b64encode(self.rsa_pem.encode("utf-8")).decode("ascii"),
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

    def test_loads_base64_private_key_and_ignores_sqlite_default_in_azure_mode(self):
        b64 = base64.b64encode(self.rsa_pem.encode("utf-8")).decode("ascii")
        wrapped_b64 = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))

        azure_env = dict(
            self._base_azure_env(),
            GITHUB_APP_PRIVATE_KEY_BASE64=wrapped_b64,
            GUARD_STORE_DB="/data/github-guard.db",
        )
        cfg = load_config(azure_env)
        self.assertEqual(cfg.mode, "azure")
        self.assertEqual(cfg.github_private_key_pem, self.rsa_pem.strip())
        self.assertEqual(cfg.store_blob_url, "https://examplestorageacct.blob.core.windows.net/guard-state")
        self.assertIsNone(cfg.store_sqlite_path)

        # ACA autodetection via CONTAINER_APP_NAME defaults to azure mode when GITHUB_GUARD_MODE is omitted.
        aca_env = dict(self._base_azure_env(), CONTAINER_APP_NAME="github-guard-app")
        del aca_env["GITHUB_GUARD_MODE"]
        self.assertEqual(load_config(aca_env).mode, "azure")

        # Key Vault lookup also accepts base64-encoded PEM values.
        kv_env = dict(self._base_azure_env())
        del kv_env["GITHUB_APP_PRIVATE_KEY_BASE64"]
        kv_env["GITHUB_APP_PRIVATE_KEY_VAULT_URL"] = "https://example-kv.vault.azure.net"
        kv_env["GITHUB_APP_PRIVATE_KEY_SECRET_NAME"] = "github-app-private-key"
        with patch("github_guard.config.key_vault_secret", return_value=b64):
            self.assertEqual(load_config(kv_env).github_private_key_pem, self.rsa_pem.strip())

        # Local mode also supports GITHUB_APP_PRIVATE_KEY_BASE64 without a mounted key file.
        with tempfile.TemporaryDirectory() as tmp:
            local_env = self._base_local_env(tmp)
            del local_env["GITHUB_APP_PRIVATE_KEY_FILE"]
            local_env["GITHUB_APP_PRIVATE_KEY_BASE64"] = wrapped_b64
            local_cfg = load_config(local_env)
            self.assertEqual(local_cfg.github_private_key_pem, self.rsa_pem.strip())

        # Invalid base64 or base64 decoding to non-PEM fails closed.
        with self.assertRaises(ValueError):
            load_config(dict(self._base_azure_env(), GITHUB_APP_PRIVATE_KEY_BASE64="not-valid-base64!!!"))
        with self.assertRaises(ValueError):
            load_config(
                dict(
                    self._base_azure_env(),
                    GITHUB_APP_PRIVATE_KEY_BASE64=base64.b64encode(b"not a pem key").decode("ascii"),
                )
            )

    def test_healthz_and_api_healthz_unauthenticated_in_both_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            configs = [load_config(self._base_local_env(tmp)), load_config(self._base_azure_env())]
            for cfg in configs:
                wsgi_app = create_wsgi_app(GitHubGuardService.from_config(cfg))
                for health_path in ("/healthz", "/api/healthz"):
                    status, _, body = wsgi_call(wsgi_app, "GET", health_path)
                    self.assertEqual(status, 200)
                    self.assertEqual(body, {"status": "ok"})
                status_post, _, _ = wsgi_call(wsgi_app, "POST", "/api/healthz")
                self.assertEqual(status_post, 405)
                status_policy, _, _ = wsgi_call(wsgi_app, "GET", "/api/policy")
                self.assertEqual(status_policy, 401)


class UnifiedServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.rsa_pem = generate_rsa_pem()

    def test_resolve_bind_host_and_port(self):
        self.assertEqual(local_server.resolve_bind_host({}), "127.0.0.1")
        self.assertEqual(local_server.resolve_bind_host({"GITHUB_GUARD_BIND": "0.0.0.0"}), "0.0.0.0")

        self.assertEqual(local_server.resolve_port({}), 8080)
        self.assertEqual(local_server.resolve_port({"PORT": "9000"}), 9000)
        self.assertEqual(local_server.resolve_port({"PORT": "9000", "GITHUB_GUARD_PORT": "8081"}), 8081)
        for bad_port in ("0", "65536", "-1", "abc", "²"):
            with self.assertRaises(ValueError):
                local_server.resolve_port({"GITHUB_GUARD_PORT": bad_port})
            with self.assertRaises(ValueError):
                local_server.resolve_port({"PORT": bad_port})

    def test_main_serves_both_local_and_azure_modes_with_waitress_threads(self):
        b64_pem = base64.b64encode(self.rsa_pem.encode("utf-8")).decode("ascii")
        azure_env = {
            "GITHUB_GUARD_MODE": "azure",
            "GITHUB_GUARD_BIND": "0.0.0.0",
            "PORT": "8088",
            "GITHUB_ALLOWED_OWNER": ALLOWED_OWNER,
            "GITHUB_APP_ID": "123",
            "GITHUB_INSTALLATION_ID": "456",
            "GITHUB_APP_PRIVATE_KEY_BASE64": b64_pem,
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
        with patch.dict(os.environ, azure_env, clear=True), patch.object(local_server, "serve") as serve_mock:
            local_server.main()
            serve_mock.assert_called_once()
            args, kwargs = serve_mock.call_args
            self.assertEqual(kwargs["host"], "0.0.0.0")
            self.assertEqual(kwargs["port"], 8088)
            self.assertEqual(kwargs["threads"], 8)
            self.assertEqual(kwargs["max_request_body_size"], MAX_EGRESS_BODY)
            self.assertFalse(kwargs["expose_tracebacks"])
            status, _, body = wsgi_call(args[0], "GET", "/api/healthz")
            self.assertEqual(status, 200)
            self.assertEqual(body, {"status": "ok"})

        with tempfile.TemporaryDirectory() as tmp:
            local_env = {
                "GITHUB_GUARD_MODE": "local",
                "GITHUB_ALLOWED_OWNER": ALLOWED_OWNER,
                "GITHUB_APP_ID": "123",
                "GITHUB_INSTALLATION_ID": "456",
                "GITHUB_APP_PRIVATE_KEY_BASE64": b64_pem,
                "GUARD_STORE_DB": str(Path(tmp, "state.db")),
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
            with patch.dict(os.environ, local_env, clear=True), patch.object(local_server, "serve") as serve_mock:
                local_server.main()
                serve_mock.assert_called_once()
                _, kwargs = serve_mock.call_args
                self.assertEqual(kwargs["host"], "127.0.0.1")
                self.assertEqual(kwargs["port"], 8080)
                self.assertEqual(kwargs["threads"], 8)


class AzureManagedIdentityTests(unittest.TestCase):
    def setUp(self):
        clear_token_cache()

    def tearDown(self):
        clear_token_cache()

    def test_managed_identity_token_passes_aca_uami_client_id_and_header(self):
        client_id = "00000000-0000-0000-0000-0000000000aa"
        captured = []

        def fake_open(req, timeout=10):
            captured.append((req.full_url, dict(req.header_items()), timeout))
            payload = {
                "access_token": "uami-token-1",
                "expires_on": str(int(time.time()) + 3600),
            }
            return FakeResponse(200, json.dumps(payload).encode("utf-8"))

        env = {
            "IDENTITY_ENDPOINT": "http://localhost:42356/msi/token",
            "IDENTITY_HEADER": "aca-identity-secret-header",
            "AZURE_CLIENT_ID": client_id.upper(),
        }
        with patch.dict(os.environ, env, clear=True):
            tok1 = managed_identity_token("https://storage.azure.com/", opener=fake_open)
            tok2 = managed_identity_token("https://storage.azure.com/", opener=fake_open)

        self.assertEqual(tok1, "uami-token-1")
        self.assertEqual(tok2, "uami-token-1")
        self.assertEqual(len(captured), 1)
        url, headers, _ = captured[0]
        parsed = urlsplit(url)
        params = parse_qs(parsed.query)
        self.assertEqual(f"{parsed.scheme}://{parsed.netloc}{parsed.path}", "http://localhost:42356/msi/token")
        self.assertEqual(params["resource"], ["https://storage.azure.com/"])
        self.assertEqual(params["api-version"], ["2019-08-01"])
        self.assertEqual(params["client_id"], [client_id])
        normalized_headers = {k.lower(): v for k, v in headers.items()}
        self.assertEqual(normalized_headers.get("x-identity-header"), "aca-identity-secret-header")

    def test_managed_identity_token_omits_client_id_without_uami_and_rejects_invalid_guid(self):
        captured = []

        def fake_open(req, timeout=10):
            captured.append(req.full_url)
            payload = {
                "access_token": "sami-token-1",
                "expires_on": str(int(time.time()) + 3600),
            }
            return FakeResponse(200, json.dumps(payload).encode("utf-8"))

        env = {
            "IDENTITY_ENDPOINT": "http://localhost:42356/msi/token",
            "IDENTITY_HEADER": "aca-identity-secret-header",
        }
        with patch.dict(os.environ, env, clear=True):
            tok = managed_identity_token("https://vault.azure.net", opener=fake_open)
            self.assertEqual(tok, "sami-token-1")
            params = parse_qs(urlsplit(captured[0]).query)
            self.assertNotIn("client_id", params)
            self.assertEqual(params["api-version"], ["2019-08-01"])

        with patch.dict(os.environ, {**env, "AZURE_CLIENT_ID": "not-a-guid"}, clear=True):
            with self.assertRaises(ValueError):
                managed_identity_token("https://vault.azure.net", opener=fake_open)


if __name__ == "__main__":
    unittest.main()
