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
- **Single Use and Validation Order**: A refresh token is validated (client, binding, Grafana session) before it is consumed, and a refresh that will be rejected does not consume it; consumption itself stays atomic. An authorization code is single use even when its exchange is rejected: only the `client_id` admissibility check precedes the atomic consumption, so a wrong redirect URI, client binding or PKCE verifier cannot be retried against the same code.
- **Bounded Access Tokens**: An access session never lives past issue time + `MAX_ACCESS_TOKEN_LIFETIME` (a session written before issue times existed keeps the expiry it was written with and is never extended). Every path that sets or slides an expiry (issue, `expires_in`, request-driven and keepalive rotation, open streams) goes through that bound; the refresh token outlives it.
- **Bounded Refresh Lifetime**: A login can keep refreshing for at most `MAX_REFRESH_TOKEN_LIFETIME` (default 720h) from the login that started its token family (`SessionData.FamilyStartedAt`); `REFRESH_TTL_DAYS` stays the window of one token, and the Redis TTL of a refresh token and its family is the smaller of the window and the time left to the cap plus `MAX_ACCESS_TOKEN_LIFETIME`, because records that ended exactly at the cap would leave a late refresh nothing to end the login with. A refresh past the cap answers 400 `invalid_grant` and ends the login through the revocation path (family first, dedicated Grafana session logged out, shared browser session untouched) before the Grafana session is renewed; a store failure while doing so answers 503 `temporarily_unavailable` with the records intact, so the cap is checked again on retry. The cap is limited to 87600h at startup and in the chart schema, and the TTL arithmetic saturates and never goes below one second. A session without `FamilyStartedAt` predates the setting and starts its clock at its first refresh. Every field of `SessionData` that must survive storage has to be added to `sessionToMap` too.
- **Refresh and Token Families**: A code exchange is all or nothing: it writes the token family, the access session and the refresh session, and when one write fails it removes the earlier ones and answers 500 without tokens. A refresh never recreates a missing family, because revocation removes the family first and a recreated one would outlive it. A refresh consumes the old token only after the Grafana session was renewed and the new tokens were stored, answers a Grafana or Redis outage with 503 and consumes nothing, and deletes the access session it replaces. Reuse of an exchanged refresh token after the grace period revokes its whole family, through the same session-ending path as revocation, so a shared browser session is never logged out.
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
- **Consent**: Unless `OAUTH_CONSENT_ENABLED=false`, no authorization code is stored and no Grafana redirect happens before the user submits the consent page. The submission must carry the per-request `SameSite=Strict` cookie matching its token and pass the origin check. The page's CSP keeps `form-action 'self'` and `frame-ancestors 'none'`; because `form-action` also applies to redirects that follow a submission, the handler continues with a page-level refresh, not a 302.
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
  - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` (the consent and continuation pages add `form-action 'self'; frame-ancestors 'none'; base-uri 'none'`)
- State cookies (`mcp_auth_state`) must be configured with `SameSite=Lax`, `HttpOnly=true`, and `Secure=true` (when serving over HTTPS).

### 2.5 Grafana Session Lifecycle & Dedicated Session Isolation
- **Dedicated Sessions (`FORCE_DEDICATED_SESSION`)**:
  - When `FORCE_DEDICATED_SESSION=true` (default), MCP client logins trigger a separate dedicated Grafana session and restore the user's original browser session cookie upon callback completion. The restored cookie is validated for user ID match (`origUser.ID == userInfo.ID`) and future expiry with dynamic Max-Age. This ensures MCP session rotations never revoke the user's active browser dashboards.
  - When no original cookie can be restored, the callback clears the browser's `grafana_session`, so the MCP session is the only holder of the new session. When the callback cookie is identical to the pre-login cookie, no new session was minted: the session is recorded as shared and the cookie is left alone.
  - When `FORCE_DEDICATED_SESSION=false`, MCP client authorization directly uses the browser's existing Grafana session without forcing re-authentication. Note that if background sliding keepalive rotation is enabled (`ROTATION_INTERVAL > 0`), rotating the session upstream revokes the prior token in Grafana. When sharing a single session between web and MCP, set `FORCE_DEDICATED_SESSION=true` in environments where Grafana token rotation is strictly enforced to prevent web UI logout.

### 2.6 Request Path
- **Client Headers**: Client-supplied headers that choose a Grafana target or credential (`pkg/headers`) are removed on every path to `mcp-grafana`: the proxy (including retries and peer hops), ext_authz `headers_to_remove`, and the Envoy and Gateway API examples. The proxy also removes the hop-by-hop headers, and every header a client names in `Connection`, before it injects the session cookie and `X-Forwarded-User`, so a client cannot make the reverse proxy drop them.
- **HTTP ext_authz**: `/extauthz/check` returns the Grafana session, so it is served only on the internal `EXTAUTHZ_HTTP_PORT` listener, never on the public one. Startup logs a warning when that listener is bound to a non-loopback address; its default host is unchanged.
- **Streams**: An open event stream is closed when its access token stops being valid.
- **Peer Forwarding**: Opt-in (`PEER_FORWARDING_ENABLED`, default false). Disabled, the proxy never replays a request to another replica and never writes MCP session pointers (`mcp:mcp_session:*`) to Redis; a "session not found" answer passes through unchanged. Enabled, peers are dialed only on private networks, never link-local, without redirects, without the `grafana_session` cookie and with hop-header loop protection, and startup warns when `INSTANCE_URL` is plain http because the bearer token then travels unencrypted.
- **Retries**: Resend a request only when the upstream response proves it was not executed (a JSON-RPC error without a result).
- **GET /mcp**: Proxy mode forwards it unchanged to the upstream's `/mcp` (Streamable HTTP; a `405` answer reaches the client as it is). Only a `404` from the upstream (SSE-only) makes it retry the GET on `/mcp/sse`, with the same stripped headers and injected credentials, and that stream gets the same stream termination and route registration as any other.
- **Rate Limiting**: Fails closed when Redis cannot be consulted, and keys on the first untrusted `X-Forwarded-For` hop from the right.
- **Logging**: Never log tokens, codes, cookies, session IDs or anything derived from the master secret; use `oauth.LogRef` to correlate.

---

## 3. Code Organization

```
pkg/
├── cimd/       # Client ID Metadata Document parser, SSRF-safe client, two-tier cache
├── clients/    # OAuth protocol selection and static client registry (YAML)
├── config/     # Environment variable loading, parsing, and validation
├── crypto/     # HKDF-SHA3-512, XChaCha20-Poly1305 AEAD, and token generation
├── extauthz/   # Envoy external authorization gRPC and HTTP check services
├── headers/    # Client headers that must never reach mcp-grafana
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
# 0. The stack has no default password, and the scripts read the same variable
export GF_ADMIN_PASSWORD='<password of your choice>'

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
