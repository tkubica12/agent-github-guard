"""Azure Managed Identity and Key Vault helpers with no redirect or ambient proxy."""

import json
import os
import re
import threading
import time
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

VAULT_URL_RE = re.compile(r"^https://[a-zA-Z0-9-]{3,24}\.vault\.azure\.net/?$")
SECRET_NAME_RE = re.compile(r"^[a-zA-Z0-9-]{1,127}$")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def open_request(request: Request, timeout: int = 30):
    return build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=timeout)


_token_lock = threading.Lock()
_tokens: dict[tuple[str, str], tuple[str, float]] = {}


def clear_token_cache() -> None:
    with _token_lock:
        _tokens.clear()


def managed_identity_token(
    resource: str,
    *,
    client_id: str | None = None,
    opener=None,
    timeout: int = 10,
) -> str:
    raw_client_id = os.getenv("AZURE_CLIENT_ID", "") if client_id is None else client_id
    if not isinstance(raw_client_id, str):
        raise ValueError("Invalid AZURE_CLIENT_ID")
    effective_client_id = raw_client_id.strip().lower()
    if effective_client_id and not GUID_RE.fullmatch(effective_client_id):
        raise ValueError("Invalid AZURE_CLIENT_ID")
    cache_key = (resource, effective_client_id)
    with _token_lock:
        cached = _tokens.get(cache_key)
        if cached and cached[1] > time.time() + 300:
            return cached[0]

    params = {"resource": resource, "api-version": "2019-08-01"}
    if effective_client_id:
        params["client_id"] = effective_client_id
    endpoint = os.environ["IDENTITY_ENDPOINT"].strip()
    header = os.environ["IDENTITY_HEADER"].strip()
    if not endpoint or not header:
        raise RuntimeError("Managed identity endpoint not configured")
    req = Request(f"{endpoint}?{urlencode(params)}", headers={"X-IDENTITY-HEADER": header})
    do_open = opener or open_request
    with do_open(req, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError("Managed identity token request failed")
        data = json.loads(response.read(65536).decode("utf-8"))

    token = data.get("access_token")
    expires_on = data.get("expires_on")
    if not isinstance(token, str) or not token or expires_on is None:
        raise RuntimeError("Malformed managed identity token response")
    expiry = float(expires_on)
    with _token_lock:
        _tokens[cache_key] = (token, expiry)
    return token


def key_vault_secret(vault_url: str, secret_name: str, *, token_provider=None, opener=None, timeout: int = 10) -> str:
    if not VAULT_URL_RE.fullmatch(vault_url) or not SECRET_NAME_RE.fullmatch(secret_name):
        raise ValueError("Invalid Key Vault configuration")
    url = f"{vault_url.rstrip('/')}/secrets/{secret_name}?api-version=7.4"
    get_token = token_provider or (lambda: managed_identity_token("https://vault.azure.net"))
    do_open = opener or open_request
    req = Request(url, headers={"Authorization": "Bearer " + get_token()})
    with do_open(req, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError("Key Vault secret request failed")
        payload = json.loads(response.read(131072).decode("utf-8"))
    value = payload.get("value")
    if not isinstance(value, str) or not value:
        raise RuntimeError("Empty Key Vault secret value")
    return value
