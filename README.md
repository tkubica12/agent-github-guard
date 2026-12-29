# Agent GitHub Guard

GitHub credential isolation and approval-gated repository write guard for AI agent sandboxes.

The sandbox never receives GitHub tokens, SSH keys, or login credentials. Instead, an Azure Container Apps (ACA) Sandbox Egress Webhook (`adc.egress.hook/v1`) calls Agent GitHub Guard outside the sandbox to inject short-lived GitHub App installation tokens on outbound HTTPS requests:

- **Read-only by default (no approval required):** Public and private repositories under a single configured `GITHUB_ALLOWED_OWNER` can be cloned, fetched, inspected via REST `GET`/`HEAD`, and queried via read-only `POST /graphql` using a short-lived read-only GitHub App token (`contents: read`, `metadata: read`, `issues: read`, `pull_requests: read`, `actions: read`). Foreign owners on `github.com` and read-only `api.github.com` routes receive `Allow` without an `Authorization` header.
- **Explicit, time-limited single-repository write leases:** All repositories are read-only by default. To push commits or call allowlisted write REST endpoints on one repository, the agent explicitly requests a 1–24 hour write lease (`contents_write` or `contents_and_pr_write`) and the owner confirms the exact parameters with a passkey via Agent Approval Kit. Denied egress requests never create approval requests or trigger notifications.
- **Permanent write guardrails:** Even with an active write lease, `.github/workflows/*`, `/actions/workflows`, `/actions/secrets`, `/actions/variables`, `/hooks`, `/keys`, `/environments`, `/pages`, `/transfer`, `/collaborators`, `/branches/*/protection`, and `/rulesets` are always denied, and minted GitHub App write tokens are strictly scoped to `repositories: [repo]` with `contents: write`, `metadata: read` (plus `pull_requests: write` only for `contents_and_pr_write`) and never `workflows`.
- **Immediate effect on grant and revocation:** Every `adc.egress.hook/v1` response returns `cacheTtlSeconds: 0`. Installation tokens are cached in memory with an expiry margin and evicted immediately on revocation or lease expiry.

## Endpoints

| Method & Path | Caller | Purpose |
|---|---|---|
| `POST /api/owner_enrollment` | Enrollment only (`GitHubGuard.OwnerEnrollment` / separate enrollment token) | Passkey registration sync (`approval_kit.Trust.sync`) called exclusively by Agent Approval Kit. Never accessible to the agent or egress proxy. |
| `POST /api/egress/github` | Egress proxy (`GitHubGuard.EgressHook` / separate egress token) | ACA Sandbox Egress Webhook (`adc.egress.hook/v1`). Accepts `Transfer-Encoding: chunked` without `Content-Length` with bounded stream reads. Returns `Allow`, `Deny`, or `Transform` (`operation: Set` on `Authorization`) with `cacheTtlSeconds: 0`. |
| `GET /api/policy` | Agent (`GitHubGuard.Agent` / agent token) | Read-only policy summary, allowed owner, permanently blocked paths, limits, and active write leases. |
| `POST /api/write-grants/request` | Agent | Validates `repo`, `duration_hours` (`1..GITHUB_MAX_GRANT_HOURS`), `scope` (`contents_write` or `contents_and_pr_write`), and `reason`; calls `approval_kit.Client.prepare` (`operation="repo_write"`, `purpose="github_write"`). |
| `POST /api/write-grants/claim` | Agent | Calls `approval_kit.Client.claim`; independently verifies the WebAuthn signature, consumes the request once, and atomically persists the single-repo write lease. |
| `POST /api/write-grants/revoke` | Agent | Atomically revokes an active lease by `repo`, `grant_id`, or `{"all": true}` and immediately evicts cached write tokens. |
| `GET /healthz`, `GET /api/healthz` | Any (unauthenticated) | Liveness and readiness probe (`{"status": "ok"}`). |

### ACA Egress Webhook Notes

- The ACA egress proxy sends webhook calls with `Transfer-Encoding: chunked` and no `Content-Length` header, and omits query strings from `request.path`.
- For `GET /{owner}/{repo}[.git]/info/refs` without a query string, the guard injects a read-only token when no active write lease exists (GitHub rejects `git-receive-pack` with HTTP 403) and injects the single-repository write token when an active lease exists. `POST /{owner}/{repo}[.git]/git-receive-pack` always returns `Deny` without an active write lease.
- Because the proxy overwrites `Authorization` via `operation: Set`, `git` and `gh` inside the sandbox can use non-secret placeholder authentication (for example `GH_TOKEN=proxy-injected`).
- `POST /graphql` on `api.github.com` always receives the read-only installation token, even while a write lease is active, because GraphQL request bodies are not inspected by the egress hook.
- Optional read-only Bearer injection for `https://api.githubcopilot.com/mcp/readonly` is disabled by default (`GITHUB_ENABLE_COPILOT_MCP_READONLY=false`).

## Deployment

A single non-root (`uid=10001`) GHCR container image runs the unified Waitress WSGI server (`local_server.py`, 8 threads, `GITHUB_GUARD_PORT` / `PORT` defaulting to `8080`, `GITHUB_GUARD_BIND` defaulting to `0.0.0.0` in the container and `127.0.0.1` locally) in both `azure` and `local` modes:

```bash
docker pull ghcr.io/tkubica12/agent-github-guard:latest
```

### Azure Container Apps Express (`GITHUB_GUARD_MODE=azure`)

Stateless deployment with no VNet, no Private Endpoints, no Secret volumes, and no Front Door using [deploy/aca-express.bicep](deploy/aca-express.bicep):

- `Microsoft.App/managedEnvironments@2026-03-02-preview` (`environmentMode: 'Express'`) and `Microsoft.App/containerApps@2026-03-02-preview` (`0–4` replicas, `concurrentRequests: 30`, `0.5` vCPU / `1Gi`, readiness probe on `/api/healthz`).
- User-Assigned Managed Identity (`AZURE_CLIENT_ID`) granted `Storage Blob Data Contributor` on a private Blob container (`GUARD_STORE_BLOB_URL`, no shared keys) and `Key Vault Secrets User` on Key Vault (`GITHUB_APP_PRIVATE_KEY_VAULT_URL` + `GITHUB_APP_PRIVATE_KEY_SECRET_NAME` fetched over data plane via UAMI), both with `publicNetworkAccess: 'Disabled'` behind an Enforced Network Security Perimeter.
- Entra ID App Registration (`ENTRA_AUDIENCE`) with three distinct App Roles (`GitHubGuard.Agent`, `GitHubGuard.EgressHook`, `GitHubGuard.OwnerEnrollment`) and disjoint principal object IDs (`ENTRA_ENROLLMENT_OBJECT_IDS` must not overlap agent or egress object IDs).
- Service registration in Agent Approval Kit using [deploy/approval-kit-registry.example.json](deploy/approval-kit-registry.example.json) and ACA Sandbox egress rules using [deploy/sandbox-egress-policy.example.yaml](deploy/sandbox-egress-policy.example.yaml).

Required Azure environment variables:

- `GITHUB_GUARD_MODE=azure`
- `GITHUB_ALLOWED_OWNER`, `GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`
- GitHub App PEM private key via one of:
  - `GITHUB_APP_PRIVATE_KEY_VAULT_URL` + `GITHUB_APP_PRIVATE_KEY_SECRET_NAME` (recommended behind Enforced NSP: direct Key Vault data-plane lookup via Managed Identity; accepts raw PEM or base64-encoded PEM)
  - `GITHUB_APP_PRIVATE_KEY_BASE64` (base64-encoded PEM, e.g. via ACA `secretRef`)
  - `GITHUB_APP_PRIVATE_KEY` (inline PEM or `\n`-escaped PEM)
- `GUARD_STORE_BLOB_URL`
- `APPROVAL_ORIGIN`, `APPROVAL_AUDIENCE`, `APPROVAL_APP_ID`, `APPROVAL_OWNER`, `APPROVAL_GOOGLE_CLIENT_ID`, `APPROVAL_OWNER_EMAIL`, `APPROVAL_API_RESOURCE`
- `ENTRA_TENANT_ID`, `ENTRA_AUDIENCE`, `ENTRA_AGENT_OBJECT_IDS`, `ENTRA_EGRESS_OBJECT_IDS`, `ENTRA_ENROLLMENT_OBJECT_IDS`

Optional Azure settings:

- `AZURE_CLIENT_ID` (for User-Assigned Managed Identity)
- `GITHUB_GUARD_BIND`, `GITHUB_GUARD_PORT` / `PORT` (default `8080`)
- `GITHUB_MAX_GRANT_HOURS` (`1..24`, default `24`)
- `GITHUB_READ_PERMISSIONS` (comma-separated subset of `contents,metadata,issues,pull_requests,actions`; `contents` and `metadata` required)
- `GITHUB_ENABLE_COPILOT_MCP_READONLY` (`true`/`false`, default `false`)
- `APPROVAL_RESOURCE_TYPE` (default `github_owner`), `APPROVAL_RESOURCE_ID` (default `GITHUB_ALLOWED_OWNER`)
- `ENTRA_AGENT_ROLE`, `ENTRA_EGRESS_ROLE`, `ENTRA_ENROLLMENT_ROLE`

### Local / Docker (`GITHUB_GUARD_MODE=local`)

Runs the same container image with Waitress and a local SQLite database (`BEGIN IMMEDIATE` transactions) on a persistent volume, with no Azure dependency. See [Dockerfile](Dockerfile) and [deploy/docker-compose.example.yml](deploy/docker-compose.example.yml).

Local mode uses `GITHUB_GUARD_MODE=local`, `GUARD_STORE_DB`, `GITHUB_APP_PRIVATE_KEY[_FILE]` or `GITHUB_APP_PRIVATE_KEY_BASE64[_FILE]`, three distinct 32–128 character URL-safe ASCII bearer tokens (`GITHUB_GUARD_AGENT_TOKEN[_FILE]`, `GITHUB_GUARD_EGRESS_TOKEN[_FILE]`, `GITHUB_GUARD_ENROLLMENT_TOKEN[_FILE]`), and a separate `APPROVAL_API_TOKEN[_FILE]`.

### Azure Functions Flex Consumption

Pre-built Linux x86_64 Python 3.12 Flex Consumption ZIP packages (`agent-github-guard-<tag>-flex.zip` + `SHA256SUMS.txt`) are published on [GitHub Releases](https://github.com/tkubica12/agent-github-guard/releases) and can be built locally with `python deploy/package.py`. Uses the same Azure environment variables above.

## Sandbox MCP Client

Install `requirements-mcp.txt` inside the sandbox and run:

```bash
python -m mcp_client.github_guard_mcp
```

Configure `GITHUB_GUARD_URL` and agent-only authentication:

- **ACA Sandbox Egress Proxy (recommended inside ACA Sandboxes):** set `GITHUB_GUARD_AUTH_MODE=egress_proxy` with an `https://` `GITHUB_GUARD_URL`. The client omits `Authorization` locally and the ACA Egress Proxy injects the sandbox's Managed Identity Bearer token outside the microVM (`Transform` rule on `/api/*`).
- **Direct Managed Identity:** set `GITHUB_GUARD_RESOURCE` (with an `https://` `GITHUB_GUARD_URL` and optional `AZURE_CLIENT_ID`).
- **Local / Docker bearer token:** set `GITHUB_GUARD_AGENT_TOKEN_FILE` or `GITHUB_GUARD_AGENT_TOKEN`.

Exposed stdio tools:

- `github_policy`
- `github_request_write_access`
- `github_check_write_access`
- `github_revoke_write_grant`

## Vendored SDK & Development

`approval_kit/`, `approval_kit/LICENSE`, and `requirements-sdk.txt` are copied verbatim from Agent Approval Kit commit `62fd920751babdade19a6b006c2a07c23e22c8d6` (v0.2.4).

Run the full offline test suite (Python 3.12+):

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-local.txt -r requirements-mcp.txt
.venv/bin/python -m unittest discover -v
```

