# AGENTS.md — Development & Architecture Guidelines

This file provides architectural conventions, security invariants, and coding standards for AI coding agents and human contributors working on `grafana-mcp-oauth`.

---

## 1. Core Architecture & State Governance

`grafana-mcp-oauth` is a centralized OAuth 2.1 PKCE and RFC 9728 discovery layer for the Grafana Model Context Protocol (MCP) server. It operates as an Envoy `ext_authz` authorization helper or as a direct authenticated reverse proxy sidecar.

### 1.1 Mandatory Caching & Storage Rules
* **All caches must store to Redis**: Primary caching, rate limiting, and state persistence must target Redis/Valkey.
* **Encrypt sensitive data**: Any sensitive session tokens, credentials, authorization codes, or user identity claims **must be encrypted** using authenticated encryption (XChaCha20-Poly1305 with keys derived via HKDF-SHA3-512) before being stored in Redis. Plaintext storage of sensitive session materials or tokens in Redis is strictly prohibited.
* **In-memory cache constraint**: Only use in-memory cache as an auxiliary/L2 cache when strictly needed (for example, the `TwoTierCache` used for caching public Client ID Metadata Documents), otherwise Redis only.
* **Distributed Rate Limiting**: Rate limiting for authentication and token endpoints must be stored in Redis only (under `mcp:ratelimit:*`). In-memory rate limiting tables are prohibited to guarantee atomic synchronization across multi-pod replicas and prevent local heap exhaustion.

---

## 2. Security Invariants

### 2.1 Zero-Knowledge Session Store
- **Key Storage**: Redis lookup keys must be computed using `crypto.HashTokenKey(token, secret)` (HMAC-SHA3-512 over the token). Never store raw tokens or deterministic hashes without domain separation salts as Redis keys.
- **Client-Derived Keys (RFC 5869)**: When `MCP_MASTER_SECRET` is unset, the gateway derives keys directly from the client's high-entropy Bearer token. Never degrade or hardcode static fallback secrets in production configurations.
- **Single-Use Consumption**: Pending login states (`mcp:pending_auth:`) and authorization codes (`mcp:auth_code:`) must be consumed atomically using Redis Lua scripts (`GETDEL`) to eliminate race conditions and token replay attacks.
- **Conditional Rotation Writes**: `UpdateGrafanaSession` must write only over the exact session value it read (Lua compare-and-set) and update a bound refresh session only with `SET XX`, so a session or refresh token ended by revocation or client cut-off while a rotation is in flight is never recreated. When that write finds the session gone, the proxy logs out the newly minted dedicated Grafana session upstream (never a shared browser session, and never while the bound refresh session still exists, since then the access session only expired and the refresh token still needs that Grafana session), and a rotation never starts for a session that is already gone.

### 2.2 Client Identification (CIMD, Static Registry, DCR) & SSRF Defenses
- **SSRF Prevention**: All outbound HTTP requests fetching client metadata must use `cimd.NewSSRFSafeClient()`. The custom dialer must:
  - Resolve DNS and inspect all candidate IPs against the blocked CIDR lists (RFC 1918 private subnets, loopback, cloud metadata `169.254.169.254`, carrier-grade NAT, and RFC 8215 local IPv4/IPv6 translation).
  - Dial the validated IP address directly (`safeAddr`) to prevent Time-of-Check to Time-of-Use (TOCTOU) DNS rebinding attacks.
  - Reject all HTTP redirects per draft-ietf-oauth-client-id-metadata-document Section 3.
  - Enforce standard HTTPS ports (`443`, `8443`) unless `CIMD_ALLOW_INSECURE_HTTP` is explicitly enabled for local testing.
- **Strict Client ID Binding**: When client verification is required (`OAUTH_CLIENT_PROTOCOLS` without `unverified`) or when a session is bound to a client ID, incoming `client_id` parameters on both `/mcp/auth/token` (authorization code grant) and refresh token grants must be verified using `subtle.ConstantTimeCompare` against the session client ID. Empty client IDs must be rejected with HTTP 400 (`invalid_client`) and mismatched client IDs must be rejected with HTTP 400 (`invalid_grant`).
- **Client Resolution**: `client_id` values are resolved only by the shared, network-free `clients.Classify` / `clients.Admissible` in `pkg/clients/classify.go`, used by oauth, proxy and extauthz. Unknown or missing `client_id` values must be rejected with HTTP 400 (`invalid_client`) at login, token and refresh unless `unverified` is enabled, and on token and refresh the check must run before an authorization code or refresh token is consumed. Revocation must not require the `client_id` to still be admissible: for a session bound to a `client_id` it requires that `client_id` and relies on the constant-time binding check, so tokens of a removed client stay revocable; a session bound to an empty `client_id` is revoked by presenting the token alone, whatever `client_id` the request carries. Removing a client or protocol blocks new logins, code exchanges and refreshes, and the proxy and ext_authz (gRPC and HTTP) reject the next request of an existing session whose `client_id` is no longer admissible with 401 `invalid_token`, ending that session through `oauth.EndSession` (session and refresh token deleted, dedicated Grafana session logged out upstream, shared browser sessions left alone). The legacy `CIMD_ENFORCEMENT` is only an input mapped to a protocol set by `clients.ProtocolsFromCIMDEnforcement`; never add new checks keyed on it.
- **Per-Client Redirects**: Registry clients may use only their declared `redirect_uris` (or the loopback policy when they declare none). CIMD and unverified clients stay limited to loopback redirects. Non-loopback `https` redirects must exist only through the operator registry. The login shortcut and the callback must re-check the stored original `redirect_uri` with `redirectAllowed` before an authorization code is stored; a callback rejection must still restore the original browser session and, only after that restore succeeded, log out the dedicated Grafana session upstream (never the original one). Explicit registry `redirect_uris` match exactly, except that a registered loopback URI may differ in port only (same scheme, host, path and query, no userinfo).
- **Stateless Registration**: `/mcp/auth/register` must stay stateless: it never persists registrations and never issues secrets (`token_endpoint_auth_method` is always `none`). The request body is capped at 16 KiB and the endpoint is rate limited through `mcp:ratelimit:login`.
- **Fail-Fast Registry**: `clients.ParseRegistry` must reject invalid YAML, unknown keys, duplicate, empty, whitespace-containing or URL-shaped `client_id` values, and invalid redirect URIs, so server initialization fails instead of running with a partial registry.

### 2.3 Constant-Time Comparisons
- Always use `crypto/subtle.ConstantTimeCompare` for:
  - PKCE `code_verifier` vs `code_challenge`
  - Browser state cookie `mcp_auth_state` vs internal state
  - `client_id` string matching
  - Token and credential comparisons

### 2.4 Browser Security Headers
- All HTTP responses must include defensive security headers:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`
- State cookies (`mcp_auth_state`) must be configured with `SameSite=Lax`, `HttpOnly=true`, and `Secure=true` (when serving over HTTPS).

### 2.5 Grafana Session Lifecycle & Dedicated Session Isolation
- **Dedicated Sessions (`FORCE_DEDICATED_SESSION`)**:
  - When `FORCE_DEDICATED_SESSION=true` (default), MCP client logins trigger a separate dedicated Grafana session and restore the user's original browser session cookie upon callback completion. The restored cookie is validated for user ID match (`origUser.ID == userInfo.ID`) and future expiry with dynamic Max-Age. This ensures MCP session rotations never revoke the user's active browser dashboards.
  - When `FORCE_DEDICATED_SESSION=false`, MCP client authorization directly uses the browser's existing Grafana session without forcing re-authentication. Note that if background sliding keepalive rotation is enabled (`ROTATION_INTERVAL > 0`), rotating the session upstream revokes the prior token in Grafana. When sharing a single session between web and MCP, set `FORCE_DEDICATED_SESSION=true` in environments where Grafana token rotation is strictly enforced to prevent web UI logout.

---

## 3. Code Organization

```
pkg/
├── cimd/       # Client ID Metadata Document parser, SSRF-safe client, two-tier cache
├── clients/    # OAuth protocol selection and static client registry (YAML)
├── config/     # Environment variable loading, parsing, and validation
├── crypto/     # HKDF-SHA3-512, XChaCha20-Poly1305 AEAD, and token generation
├── extauthz/   # Envoy external authorization gRPC and HTTP check services
├── oauth/      # OAuth 2.1 PKCE handlers, discovery, and Redis rate limiting
├── proxy/      # Direct authenticated reverse proxy sidecar mode
├── server/     # HTTP/gRPC server lifecycle, listener binding, and dynamic TLS mTLS reloader
└── store/      # Zero-knowledge Redis session and OAuth state store
cmd/
├── grafana-mcp-oauth/ # Production unified binary
└── demo-runner/        # Test runner and live demo mock ecosystem
```

---

## 4. Verification & Testing

Every code modification must be verified before pushing:

### 4.1 Unit and Integration Tests
```bash
# Run unit and integration tests
go test -v ./...

# Verify container build
docker build --network=host -t grafana-mcp-oauth:latest -f Dockerfile .
```

### 4.2 Real Grafana Setup E2E Testing
To verify end-to-end behavior against a live multi-replica Grafana, Redis, and Envoy ecosystem:
```bash
# 1. Build and start the real Grafana multi-replica stack (set FORCE_DEDICATED_SESSION=false for upstream expiry simulation)
FORCE_DEDICATED_SESSION=false docker compose -f deploy/docker-compose.multi.yml up -d --build

# 2. Run the live Grafana session expiration, keepalive pruning & refresh token test
python3 test/test_real_grafana_session_expiry_e2e.py

# 3. Run the live Grafana Streamable HTTP & tool calls verification test
python3 test/test_streamable_tool_calls_e2e.py

# 4. Run the multi-replica HA and peer-forwarding verification test
python3 test/test_multi_replica_e2e.py

# 5. Run the stateless DCR, static registry and per-client redirect verification test
python3 test/test_dcr_registration_e2e.py

# 6. Run the client cut-off verification test (recreates only mcp-proxy-1/2 with a restricted policy, then restores the default)
python3 test/test_client_cutoff_e2e.py
```
The multi-replica stack runs with `OAUTH_CLIENT_PROTOCOLS=cimd,dcr,unverified` and mounts `deploy/clients.multi.yaml` as `OAUTH_CLIENTS_FILE`.
Ensure that any new functionality is accompanied by comprehensive tests in the corresponding package.
