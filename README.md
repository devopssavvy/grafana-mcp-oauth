# Grafana MCP OAuth & Centralized Remote Gateway

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/devopssavvy/grafana-mcp-oauth)

Centralized security and authentication layer for **Grafana Model Context Protocol (MCP) Server** combining **Envoy Gateway** and a **Zero-Knowledge Session Store**, enabling Coding Agents (such as Cursor, Claude Desktop, Antigravity) to connect remotely and fully automatically via **MCP Dynamic OAuth Discovery (RFC 9728 & RFC 8414)** while preserving Grafana's **Datasource OAuth Passthru** mechanism.

> **Zero-Manual-Input Experience**: The user **only needs to enter the MCP Server URL** into the coding agent. The client and browser automatically perform the OAuth 2.1 PKCE handshake to grant authorization without requiring manual copying or pasting of any tokens!

---

## 1. Architectural Overview

Grafana Server uses Generic OAuth combined with `oauth_pass_thru = true` on Data Sources (Prometheus, Loki, Tempo...) to enforce data access control based on user OAuth claims. When users log in via the web UI, Grafana issues a session cookie (`grafana_session`) and maps it to their OAuth tokens in an internal database table.

This project implements a **Centralized Gateway (`grafana-mcp-oauth`)** architecture **without requiring any forks or modifications to the upstream source code** of `grafana/mcp-grafana`. It supports two flexible deployment architectures:

### Architecture A: Centralized Envoy Gateway (`MODE=extauthz`)

Envoy Gateway acts as the central ingress. Regular Grafana web traffic bypasses external authorization, while MCP traffic is intercepted by Envoy's `ext_authz` HTTP/gRPC filter. `grafana-mcp-oauth` validates the Bearer token against Redis, injects the user's `grafana_session` cookie, and strips the Authorization header before forwarding to stock `mcp-grafana`:

```mermaid
flowchart TD
    subgraph Clients["Client Tier"]
        WebUser["Web Browser User"]
        Agent["Coding Agent / MCP Client (Cursor, Claude Desktop, Antigravity)"]
    end

    subgraph Envoy["Envoy Gateway Tier (:8080)"]
        RouteWeb["Route: /dashboards, /explore, / (Direct Pass-through)"]
        RouteAuth["Route: /.well-known/*, /mcp/auth/* (Pass-through to Gateway)"]
        RouteMCP["Route: /mcp/* (Protected by ext_authz Filter)"]
    end

    subgraph AuthLayer["Auth & Session Tier"]
        Gateway["grafana-mcp-oauth (:8081 HTTP / :9001 gRPC)<br/>- RFC 9728 & RFC 8414 Discovery<br/>- PKCE OAuth 2.1 Handshake<br/>- gRPC Check() Handler"]
        Redis[("Redis Session Store<br/>- HMAC-SHA3-512 Key Lookup<br/>- XChaCha20-Poly1305 AEAD")]
    end

    subgraph MCPTier["MCP Processing Tier"]
        StockMCP["stock grafana/mcp-grafana<br/>(GRAFANA_FORWARD_HEADERS=Cookie)"]
    end

    subgraph GrafanaTier["Grafana & Data Tier"]
        Grafana["Grafana Server (:3000)<br/>- Resolves grafana_session<br/>- Extracts OAuth Token from user_auth<br/>- Applies oauth_pass_thru=true"]
        DataSources[("Datasources<br/>(Prometheus / Loki / Tempo)")]
    end

    WebUser -->|"Browser Traffic"| RouteWeb
    RouteWeb -->|"Direct Pass-through"| Grafana
    Agent -->|"OAuth Handshake /mcp/auth/*"| RouteAuth
    RouteAuth --> Gateway
    Agent -->|"MCP Calls (Bearer Token)"| RouteMCP
    RouteMCP -->|"1. gRPC Check()"| Gateway
    Gateway <-->|"2. Decrypt Session"| Redis
    Gateway -->|"3. Mutate: Inject Cookie, Strip Auth"| RouteMCP
    RouteMCP -->|"4. Forward with Cookie: grafana_session"| StockMCP
    Gateway <-->|"Validate Session via /api/user"| Grafana
    StockMCP -->|"Forward with Cookie"| Grafana
    Grafana -->|"Bearer user_oauth_token"| DataSources
```

### Architecture B: Direct Sidecar Proxy (`MODE=proxy`)

`grafana-mcp-oauth` runs as a lightweight, authenticated reverse proxy directly fronting stock `mcp-grafana` (`TARGET_MCP_URL`) without requiring Envoy. Ideal for Kubernetes sidecars or standalone lightweight setups:

```mermaid
flowchart TD
    subgraph Clients["Client Tier"]
        Agent["Coding Agent / MCP Client (Cursor, Claude Desktop, Antigravity)"]
    end

    subgraph Sidecar["Direct Reverse Proxy Tier (:8080)"]
        Gateway["grafana-mcp-oauth (MODE=proxy)<br/>- Built-in Authenticated Reverse Proxy<br/>- RFC 9728 Discovery & PKCE SSO<br/>- Resolves Bearer Token to Cookie"]
        Redis[("Redis Session Store<br/>- Zero-Knowledge Encryption<br/>- XChaCha20-Poly1305 / HMAC-SHA3-512")]
    end

    subgraph MCPTier["MCP Processing Tier"]
        StockMCP["stock grafana/mcp-grafana (:8000)<br/>(TARGET_MCP_URL, GRAFANA_FORWARD_HEADERS=Cookie)"]
    end

    subgraph GrafanaTier["Grafana & Data Tier"]
        Grafana["Grafana Server (:3000)<br/>- Generic OAuth & Session Store<br/>- oauth_pass_thru=true"]
        DataSources[("Datasources<br/>(Prometheus / Loki / Tempo)")]
    end

    Agent -->|"1. OAuth Discovery & PKCE Login"| Gateway
    Gateway <-->|"Session Harvesting (/api/user)"| Grafana
    Gateway <-->|"Store Encrypted Session"| Redis
    Agent -->|"2. MCP Tool Calls (Bearer Token)"| Gateway
    Gateway <-->|"3. Lookup & Decrypt Session"| Redis
    Gateway -->|"4. Reverse Proxy (Inject Cookie, Strip Auth)"| StockMCP
    StockMCP -->|"5. Forward with grafana_session Cookie"| Grafana
    Grafana -->|"6. Forward with Bearer user_oauth_token"| DataSources
```

---

## 2. Core Components

### 2.1. Unified Gateway Binary & Image: `grafana-mcp-oauth` (Go 1.27.5)
Central service packaged into a **single, minimal Distroless image** (`gcr.io/distroless/static-debian13:nonroot`, <10MB) supporting **multi-architecture builds (`linux/amd64` and `linux/arm64`)** via Docker Buildx.

It operates in 3 distinct modes, configurable via CLI flag `--mode` or environment variable `MODE`:

| Mode | HTTP Port | gRPC Port (9001) | Reverse Proxy `/mcp/*` | ext_authz (gRPC; HTTP check opt-in) | Use Case |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`proxy`** *(Default)* | 8080 | Disabled | Enabled (`TARGET_MCP_URL`) | Disabled | Standalone or Kubernetes Sidecar without Envoy |
| **`extauthz`** | 8081 | Enabled | Disabled | Enabled | Deployment behind Envoy Gateway or Ingress |
| **`all`** | 8080 | Enabled | Enabled (`TARGET_MCP_URL`) | Enabled | Hybrid / all-in-one local dev & versatile setups |

Key capabilities:
1. **MCP Dynamic OAuth Discovery (RFC 9728 & RFC 8414)**:
   - `GET /.well-known/oauth-protected-resource`: Provides protected resource metadata per RFC 9728 so MCP clients automatically discover the Authorization Server.
   - `GET /.well-known/oauth-authorization-server`: Provides `authorization_endpoint`, `token_endpoint`, and supports PKCE `S256`. Advertises only the public-client auth method `none`, plus `registration_endpoint` and `client_id_metadata_document_supported` depending on the enabled client protocols (see item 3).
2. **OAuth 2.1 PKCE Authorization Code Flow**:
   - `GET /mcp/auth/login`: Validates the request, shows the consent page (see [2.5](#25-security-behavior-and-settings)), then triggers browser authentication via Grafana Generic OAuth (`/login/generic_oauth?redirect=/mcp/auth/callback`). Enforces PKCE `S256` per RFC 9700. Prevents Open Redirect by validating `redirect_uri` against the client's redirect policy: loopback interfaces only (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) by default, and `https` only for redirect URIs declared on a static registry entry. URI fragments are always rejected. Sets browser cookie `mcp_auth_state` (SameSite=Lax, HttpOnly) to completely eliminate OAuth Login CSRF.
   - `POST /mcp/auth/consent`: Receives the Approve or Deny submission of the consent page. Denying returns `error=access_denied` to the client's redirect URI.
   - `GET /mcp/auth/callback`: Validates the `mcp_auth_state` cookie, captures the `grafana_session` cookie from Grafana's response, verifies identity via `/api/user` (strictly rejecting forged sessions), issues a single-use authorization code `mcp_code_...` encrypted and stored in Redis with a short TTL (`AUTH_CODE_TTL_SECONDS`, default 60), re-checks the original `redirect_uri` against the client's redirect policy, then redirects back to the client.
   - `POST /mcp/auth/token`: Validates authorization code and `code_verifier` using constant-time comparison (`subtle.ConstantTimeCompare`), strictly verifies exact `redirect_uri` match per RFC 6749 Section 4.1.3, verifies `client_id` match when provided, and issues JSON `mcp_access_token` and `mcp_refresh_token` pairs with a `Cache-Control: no-store` header. Supports `grant_type=refresh_token` flow with atomic token rotation and proactive Grafana session liveness checks. Per RFC 6749 Section 5.2, an unknown, expired or already used refresh token, and a refresh token whose Grafana session has expired or was revoked, are rejected with HTTP 400 `invalid_grant`, which tells the client to start a new authorization flow. When Grafana or Redis is unavailable the answer is HTTP 503 `temporarily_unavailable` with `Retry-After`, and the refresh token stays valid.
   - `POST /mcp/auth/register`: Stateless RFC 7591 Dynamic Client Registration, served only when `dcr` is enabled (see item 3).
3. **Client identification: CIMD, Dynamic Client Registration and static registry**:

   **Protocol selection.** `OAUTH_CLIENT_PROTOCOLS` is a comma-separated, case-insensitive list of the protocols below. The default is `cimd,dcr`. An unknown token, or a value that enables nothing (for example `,`), stops startup with exit code 1.

   | Protocol | Accepted `client_id` | Allowed `redirect_uri` |
   | :--- | :--- | :--- |
   | `cimd` | An `https://` or `http://` URL, verified by fetching its Client ID Metadata Document (`draft-ietf-oauth-client-id-metadata-document`) | Loopback only, and authorized by the document's `redirect_uris` |
   | `dcr` | A `client_id` from the static registry, including the implicit `grafana-mcp-cli`. Also enables `POST /mcp/auth/register` | The entry's own `redirect_uris`, or any loopback URI when the entry declares none |
   | `unverified` | Any other `client_id`, including an empty one, without verification | Loopback only |

   The gateway resolves a `client_id` at login, token and refresh in this order: an empty id is accepted only with `unverified`; a URL-shaped id goes to CIMD when `cimd` is enabled; an id found in the registry goes to the registry when `dcr` is enabled; any other id is accepted only with `unverified`. Everything else gets HTTP 400 `invalid_client`. On the token and refresh endpoints this check runs before an authorization code or refresh token is consumed. Revocation (`/mcp/auth/revoke`) does not require the `client_id` to still be admissible: it requires a `client_id` when `unverified` is disabled or the token is bound to a client, and that `client_id` must match the one bound to the token (constant-time comparison, otherwise HTTP 400 `invalid_grant`).

   **Legacy `CIMD_ENFORCEMENT` (deprecated).** The variable and the `-cimd-enforcement` flag apply only when `OAUTH_CLIENT_PROTOCOLS` is unset or empty: `required` maps to `cimd`, `permissive` to `cimd,unverified`, `disabled` to `unverified`, and any other value to `cimd`. Using it always logs a deprecation warning that names the equivalent `OAUTH_CLIENT_PROTOCOLS` value. When both are set, `OAUTH_CLIENT_PROTOCOLS` wins and the legacy value is ignored with a warning.

   **Static client registry (`OAUTH_CLIENTS_FILE`).** A YAML file listing public clients, loaded once at startup and only when `dcr` is enabled (when `dcr` is disabled, a configured file is ignored with a warning):

   ```yaml
   clients:
     # https web client: may only use its own registered redirect URIs
     - client_id: web-agent
       client_name: Web Agent
       redirect_uris:
         - https://agent.company.com/oauth/callback
     # No redirect_uris: loopback policy (any loopback host, port and path)
     - client_id: named-cli
       client_name: Named CLI
   ```

   - Each entry has `client_id` (required), `client_name` and `redirect_uris` (optional). Unknown keys, a second YAML document, an empty, duplicate or whitespace-containing `client_id`, or a `client_id` starting with `http://` or `https://` (reserved for CIMD) are rejected. Omit `redirect_uris` to use the loopback policy; an explicitly empty (`redirect_uris: []`) or null list is rejected.
   - Each `redirect_uris` entry must be an absolute `http` or `https` URI with a host, without userinfo and without a fragment; plain `http` is allowed only for loopback hosts. A requested redirect URI must match a registered entry exactly. For a registered loopback entry only the port may differ (RFC 8252 Section 7.3): scheme and host compare case-insensitively, while the path (no trailing-slash normalization) and the query string must be identical, and a request with userinfo is rejected.
   - An invalid or unreadable file makes startup fail with exit code 1.
   - `grafana-mcp-cli` is always present while `dcr` is enabled, even without a file, and uses the loopback policy. An entry with `client_id: grafana-mcp-cli` replaces it.

   **Stateless registration (`POST /mcp/auth/register`).** The endpoint maps an RFC 7591 request onto an existing registry entry; it never creates a client and persists nothing. It accepts an `application/json` body of at most 16 KiB and shares the per-IP rate limiter of `/mcp/auth/login` (HTTP 429 `rate_limit_exceeded` when exceeded).
   - If every requested `redirect_uris` value is loopback, the response is `grafana-mcp-cli` (implicit or overridden), provided it allows all of them. No other entry is considered.
   - Otherwise the first entry in file order with explicit `redirect_uris` that allows every requested URI wins. Entries using the loopback policy (other than `grafana-mcp-cli`) are never returned by `/register`; clients use them through a manually configured `client_id`.
   - A match returns HTTP 201 with `client_id`, `client_name` (the entry's name, or the requested name when the entry has none), the requested `redirect_uris`, `token_endpoint_auth_method: "none"`, `grant_types: ["authorization_code", "refresh_token"]`, `response_types: ["code"]` and `client_id_issued_at`. A requested confidential method such as `client_secret_post` is downgraded to `none`, and no secret is ever issued.
   - Errors are HTTP 400 with `invalid_redirect_uri` (malformed URI, or no entry matches) or `invalid_client_metadata` (wrong content type, invalid JSON, missing `redirect_uris`, body too large). Non-POST methods get 405.
   - Every successful registration logs `Resolved dynamic client registration` at Info level.

   **RFC 8414 discovery.** `/.well-known/oauth-authorization-server` advertises `registration_endpoint` (`{BASE_URL}/mcp/auth/register`) only when `dcr` is enabled and `"client_id_metadata_document_supported": true` only when `cimd` is enabled. `token_endpoint_auth_methods_supported` and `revocation_endpoint_auth_methods_supported` are `["none"]`.

   **Operational notes.**
   - Registry changes take effect only after a restart. The Helm chart rolls the pods automatically through a checksum annotation.
   - Removing a client from the registry, or removing a protocol, makes new logins, code exchanges and refreshes for that client fail with `invalid_client`. After the restart, the next authenticated request (proxy or ext_authz) with an existing token of that client gets HTTP 401 with `WWW-Authenticate: Bearer error="invalid_token", error_description="client is no longer authorized"`. The gateway then deletes that session and its refresh token, logs `Ended session of client no longer admissible`, and logs out the dedicated Grafana session upstream (shared browser sessions are left alone). Sessions issued with an empty `client_id` are cut off the same way once `unverified` is disabled. The check also applies after an upgrade with an unchanged configuration: sessions issued earlier under a looser policy (for example while `unverified` was enabled) are ended at their next request if the current policy does not admit their `client_id`. Idle tokens are cut off at their next use or expire. The gateway has no administrative revocation endpoint, and stored tokens are hashed, so operators cannot enumerate a client's tokens. Deleting the gateway's `mcp:session:*` and `mcp:refresh:*` Redis keys signs out every MCP client at once. Changing only a client's `redirect_uris` does not affect tokens already issued, so its existing refresh tokens keep working until they expire. Client-initiated revocation through RFC 7009 keeps working: a token bound to a `client_id` is revoked with that `client_id`, and a token issued without one (while `unverified` was enabled) is revoked by presenting the token alone.
   - If a login callback reaches a replica whose registry or protocol set no longer allows the original `redirect_uri`, the callback returns HTTP 400 without storing an authorization code and still restores the user's original Grafana browser session.
   - During a rolling upgrade, replicas on the old and new versions briefly answer discovery and `client_id` checks differently.

   **CIMD verification details** (`cimd` protocol):
   - **SSRF Defense-in-Depth**: Outbound document fetching employs a dedicated secure HTTP transport with custom DNS resolution pinning. It actively blocks all private/internal networks (RFC 1918), loopback, link-local / cloud provider instance metadata endpoints (`169.254.169.254`), multicast, and reserved CIDRs to eliminate Server-Side Request Forgery risks.
   - **RFC 8252 Dynamic Loopback Port Matching**: Native MCP clients (Cursor, Claude Desktop, Antigravity) binding to ephemeral ports on loopback interfaces (`127.0.0.1`, `localhost`, `::1`) are fully accommodated per RFC 8252 Section 7.3 while maintaining strict path and scheme checks against the registered `redirect_uris`.
   - **Anti-DoS Caching & Limits**: Fetched documents are cached in-memory with automatic TTL (honoring `Cache-Control: max-age` or default 1 hour). Response body size is bounded to 64KB with a 5-second timeout and redirects are prohibited.

### 2.2. Zero-Knowledge Cryptographic Storage & Distributed State in Redis
* **Distributed State**: All pending login states (`mcp:pending_auth:`) and authorization codes (`mcp:auth_code:`) are distributed in Redis with automatic TTLs, fully supporting horizontal scaling (Horizontal Pod Autoscaling / Multi-replica).
* **Pure Client-Derived Key (RFC 5869 Zero-Config Mode)**:
  - Eliminates the need for administrators to manage `MCP_MASTER_SECRET`.
  - The Redis lookup key is computed using **HMAC-SHA3-512** over the 256-bit entropy token using a standard deterministic domain-separation salt (`grafana-mcp-oauth-v1-domain-salt`):
    $$\text{RedisKey} = \text{mcp:session:} + \text{HMAC-SHA3-512}(\text{token}, \text{DomainSalt})$$
  - Since tokens are generated using cryptographically secure random bytes ($2^{256}$ states), rainbow table precomputation and offline brute force are mathematically impossible.
* **Payload Encryption**: Encrypted with **XChaCha20-Poly1305** (AEAD with 192-bit / 24-byte random nonce).
* **Key Derivation (KDF)**: A 256-bit encryption key is independently derived per session directly from the client token via **HKDF-SHA3-512** for sub-0.1ms performance.
* *Zero-Knowledge Guarantee: No one (including database administrators or attackers with full Redis dumps) can inspect the `grafana_session` or user identity without the raw bearer token possessed only by the client.*

### 2.3. Redis TLS & Dynamic Mutual TLS (mTLS)
In enterprise environments and secure cloud infrastructures (e.g. AWS ElastiCache, Redis Enterprise, Upstash, or internal Kubernetes service meshes), Redis connections can be encrypted in-transit via TLS or authenticated via mutual TLS (mTLS):

| Environment Variable | Type | Default | Description |
| :--- | :---: | :---: | :--- |
| **`REDIS_TLS_ENABLED`** | bool | `false` | Enables TLS transport encryption (MinVersion: TLS 1.2). Auto-enabled if cert paths or SNI are provided. |
| **`REDIS_CA_PATH`** | string | `""` | Path to custom CA PEM bundle. If unset and TLS is enabled, system root CAs are used. |
| **`REDIS_CERT_PATH`** | string | `""` | Path to client certificate PEM for mTLS client authentication. |
| **`REDIS_KEY_PATH`** | string | `""` | Path to client private key PEM for mTLS client authentication. |
| **`REDIS_TLS_SERVER_NAME`** | string | `""` | Optional Server Name Indication (SNI) override. |
| **`REDIS_TLS_INSECURE_SKIP_VERIFY`** | bool | `false` | Disables server certificate verification (for local development or testing). |

* **Zero-Downtime Dynamic Auto-Reload**: The client certificate and key are managed by a thread-safe `GetClientCertificate` reloader that checks file modification timestamps (`os.Stat`) on TLS handshakes. When certificates are rotated on disk (e.g., via cert-manager or Kubernetes Secret/ConfigMap projected volume updates), new connections automatically adopt the updated certificate without requiring a gateway restart. If a file is temporarily malformed during rotation, the gateway safely retains the existing active certificate.

### 2.4. Upstream `grafana/mcp-grafana` (Zero-Fork)
Uses the official 100% stock Grafana Labs container image (`grafana/mcp-grafana`, pinned by version and digest in the example stacks and the chart). Leverages built-in capabilities in `mcp-grafana`'s Go codebase:
```bash
mcp-grafana --transport streamable-http --endpoint-path /mcp
GRAFANA_URL=http://grafana:3000
GRAFANA_FORWARD_HEADERS=Cookie
```
`mcp-grafana` recognizes the `grafana_session` cookie forwarded by the gateway and passes it unaltered to the Grafana API.

Use the Streamable HTTP transport. The SSE transport of `mcp-grafana` does not forward the `Cookie` header of message requests, so tool calls fail with HTTP 401 from Grafana.

**`GET /mcp`.** Per the MCP Streamable HTTP transport, a client may open a standalone event stream with a `GET` on the endpoint, and a server that offers none answers `405`. Proxy mode forwards that `GET` unchanged to the upstream's `/mcp`, so a stock `mcp-grafana` over Streamable HTTP answers its own `405` with `Allow: POST` (checked with 2.3.0). Only when the upstream answers `404`, because it serves SSE only, does the gateway retry the request on `/mcp/sse` and stream that response. The credentials are injected, and the client headers removed, on both requests, and the stream ends with its access token like any other. An SSE-only upstream therefore sees one extra request that answers `404` for every such `GET`. Earlier releases always rewrote this `GET` to `/mcp/sse`, so a Streamable HTTP client got a `404` instead of the `405`.

### 2.5. Security Behavior and Settings

**Consent.** Before a client is authorized, the browser shows a page with the client's name and how far that name can be trusted, its `client_id`, the redirect URI and the Grafana instance. Nothing is issued until the user clicks **Approve**. The submission is protected against cross-site requests by a `SameSite=Strict` cookie and an origin check, and the page cannot be framed. `OAUTH_CONSENT_ENABLED=false` turns the page off.

**Access token lifetime.** An access token expires after `SESSION_TTL`, which slides forward while the session is in use, but never later than `MAX_ACCESS_TOKEN_LIFETIME` after it was issued (a token issued by an earlier release keeps its original expiry and is not extended). The client then uses its refresh token, which does not require a new login while the Grafana session is alive.

**Refresh tokens.** Each refresh token works once, and a refresh also ends the access token it replaces, including that token's open streams. Presenting an already exchanged refresh token more than 10 seconds after its exchange revokes every token of that login. A client that loses a refresh response and retries after that grace period therefore ends its own login and has to sign in again; this is the usual trade-off of reuse detection.

**Refresh token lifetime.** A refresh token also expires `REFRESH_TTL_DAYS` (default 30) after it was issued, and a login can keep refreshing for at most `MAX_REFRESH_TOKEN_LIFETIME` (default `720h`, 30 days) after the login itself. Both apply: a refresh token never works past its window or past the cap. The records of a refresh token are kept for the smaller of that window and the time left to the cap plus `MAX_ACCESS_TOKEN_LIFETIME`, so with a long enough window a client that comes back after the cap finds its login and ends it; with the defaults (both 30 days) a token issued at the login itself has no time beyond the cap, and one issued by a later refresh has up to `MAX_ACCESS_TOKEN_LIFETIME`. When a refresh arrives after the cap, the gateway answers `400 invalid_grant` and ends the login the way a revocation does: the tokens are deleted and the dedicated Grafana session is logged out (a shared browser session is left alone), so the client starts a new authorization. The access token of the last refresh keeps its own lifetime, so a login ends at most `MAX_ACCESS_TOKEN_LIFETIME` after the cap. A login from before this setting existed has no recorded start: its clock starts at its first refresh after the upgrade, so no login ends because of the upgrade itself. For the same reason a rollback, or a rolling upgrade in which a replica of the old release refreshes a token, starts that login's clock again, because the old release does not keep the start time. A code exchange that fails to write its records answers `500` with no tokens and removes what it wrote; the authorization code is single use, so the client has to start a new authorization.

**Client headers.** The gateway removes every client-supplied `X-Grafana-*` header except `X-Grafana-Org-Id`, and `X-Access-Token`, before a request reaches `mcp-grafana`, both in proxy mode and through the ext_authz response. The example Envoy and Gateway API configurations remove them on the route too.

**Open streams.** In proxy and all modes an event stream is closed once its access token is no longer valid: at expiry, and within about 30 seconds of a revocation or client cut-off. In extauthz mode the gateway only sees the request that opens a stream, so limit the stream duration in the ingress (the examples use one hour).

**Rate limits.** Login, consent, registration, token and revocation requests are limited per client address in Redis, and are rejected when Redis cannot be consulted. Behind an ingress, set `TRUSTED_PROXIES` to its addresses; the client address is then the first untrusted `X-Forwarded-For` entry from the right. Without it, all clients share the limit of the ingress address.

**HTTP ext_authz check.** `/extauthz/check` (for NGINX `auth_request`, Traefik `ForwardAuth` and similar) is disabled unless `EXTAUTHZ_HTTP_PORT` is set, and is then served only on that separate listener, never on the public port. Its response, like the gRPC `CheckResponse`, carries the user's Grafana session, so only the ingress should reach the check port and the gRPC port. Enforce that with a NetworkPolicy or mesh mTLS. The listener binds `EXTAUTHZ_HTTP_HOST`, which defaults to `BIND_HOST` and so to all interfaces; the gateway logs a warning at startup when the bound address is not loopback.

| Environment Variable | Default | Description |
| :--- | :---: | :--- |
| **`OAUTH_CONSENT_ENABLED`** | `true` | Show the consent page. An unrecognized value keeps it enabled and logs a warning. |
| **`MAX_ACCESS_TOKEN_LIFETIME`** | `24h` | Longest lifetime of an access token (Go duration, at least `1s`). An invalid value stops startup. |
| **`MAX_REFRESH_TOKEN_LIFETIME`** | `720h` | Longest a login can keep refreshing, counted from the login (Go duration, from `1s` to `87600h`). An invalid value stops startup. |
| **`REFRESH_TTL_DAYS`** | `30` | Window of one refresh token, counted from its issue. |
| **`FORCE_DEDICATED_SESSION`** | `true` | Give MCP its own Grafana session instead of sharing the browser's. See [2.7](#27-grafana-session-modes). |
| **`GRAFANA_ROTATION_INTERVAL`** | `5m` | How often proxy mode swaps a session's Grafana cookie for a new one. `0` disables it (`GRAFANA_ROTATION_INTERVAL_MINUTES` is the older, minutes-based form). |
| **`TRUSTED_PROXIES`** | `""` | Comma-separated addresses or CIDRs of the proxies whose `X-Forwarded-For` is used. |
| **`RATE_LIMIT_LOGIN_RPM`** | `60` | Requests per minute and client address for login plus registration, and separately for consent submissions. |
| **`RATE_LIMIT_TOKEN_RPM`** | `120` | Requests per minute and client address for token and revocation requests. |
| **`EXTAUTHZ_HTTP_PORT`** | `""` | Port of the internal HTTP ext_authz listener (extauthz and all modes). Empty disables it. |
| **`EXTAUTHZ_HTTP_HOST`** | `BIND_HOST` | Interface of that listener. |
| **`GRPC_REFLECTION_ENABLED`** | `false` | Register gRPC server reflection. |
| **`INSTANCE_URL`** | derived | URL other replicas use to reach this one. See [2.6](#26-multi-replica-operation-and-peer-forwarding). |
| **`PEER_FORWARDING_ENABLED`** | `false` | Let a replica replay a request to the replica that owns its MCP session. Any value other than a boolean stops startup. |
| **`PEER_ALLOWED_CIDRS`** | private ranges | Networks peers may be dialed on when forwarding is enabled. An invalid entry stops startup. |

### 2.6. Multi-replica Operation and Peer Forwarding

Every replica can authenticate any request, because login sessions, refresh tokens and pending logins live in Redis. The live MCP session does not: it lives inside the `mcp-grafana` sidecar of one replica (over SSE it is an open connection to one pod). Peer forwarding is **off by default**. In that case the gateway writes nothing about MCP sessions to Redis, never sends a request to another replica, and a "session not found" answer from the sidecar goes back to the client unchanged.

With `PEER_FORWARDING_ENABLED=true` (chart: `oauthProxy.peerForwarding.enabled`), Redis also holds, per MCP session ID, an encrypted pointer to the owning replica's `INSTANCE_URL`. When a replica receives a request that carries an MCP session ID and its own `mcp-grafana` answers "session not found", it looks up the owner and replays the request there (proxy mode only). The request keeps its bearer token, so the owner authenticates it and attaches the Grafana session cookie itself; the cookie never crosses the network between replicas. Peers are dialed only on loopback, private, carrier-grade NAT and IPv6 unique local addresses (override with `PEER_ALLOWED_CIDRS`), link-local addresses are always refused, redirects are not followed, and a forwarded request is never forwarded again.

You only need forwarding when the upstream issues MCP session IDs and requests are not already routed to the owning replica. Stock `mcp-grafana` over Streamable HTTP issues none (checked with 2.3.0 and 2.5.0), so there is nothing to forward and every replica can serve the session from Redis. Over SSE, or with any upstream that keeps sessions, either enable forwarding or use sticky routing on the MCP session ID. Use Streamable HTTP, as the example stacks and the chart do. The SSE transport of `mcp-grafana` also does not forward the `Cookie` header, so cookie-based sign-in works only over Streamable HTTP.

**Residual risk when enabled.** A forwarded request carries the client's bearer token over the scheme of the owner's `INSTANCE_URL`, which is plain HTTP by default, and the gateway has no TLS listener. The gateway logs a warning at startup when forwarding is enabled and `INSTANCE_URL` uses plain `http`. Where the pod network is not trusted, protect that traffic with a service mesh or an encrypting CNI, point `INSTANCE_URL` at a TLS terminator (`SSL_CERT_FILE` adds a private CA), or use sticky routing so no forwarding is needed. Setting `MCP_MASTER_SECRET` is recommended for multi-replica installs.

### 2.7. Grafana Session Modes

`FORCE_DEDICATED_SESSION` decides whether an MCP client and the user's browser share one Grafana session.

* **Dedicated (`true`, the default).** The MCP client gets its own Grafana session and the browser keeps its own, so neither affects the other. After the login the browser gets its previous `grafana_session` cookie back. If it had no session that can be restored, the gateway clears the cookie it just received, so the browser ends as signed out of Grafana as it started and the MCP session is the only holder of the new session. If Grafana minted no new session for the login, the session is treated as shared and the cookie is left alone.
* **Shared (`false`).** When the browser already has a Grafana session (and the client does not ask for `prompt=login`), the MCP client reuses that session's cookie. To keep it alive, the gateway swaps it for a new Grafana session on a timer (`GRAFANA_ROTATION_INTERVAL`, proxy mode) and on every token refresh, and Grafana invalidates the old one. The browser still holds the old cookie, so the Grafana web UI signs the user out. This is inherent to sharing one session; it is a known limitation and is not changed. Use dedicated mode unless sharing is required.

---

## 3. Deployment & Build Guide

### 3.1. Building the Unified Image (Distroless & Multi-Arch)

```bash
# Build local image
make docker-build
# or: docker build --network=host -t grafana-mcp-oauth:latest .

# Build multi-architecture image (AMD64 + ARM64)
make docker-build-multiarch
# or: docker buildx build --network=host --platform linux/amd64,linux/arm64 -t grafana-mcp-oauth:latest .
```

### 3.2. Running Architecture A: Envoy Gateway (`MODE=extauthz`)

In this architecture, Envoy handles edge routing, Grafana web traffic bypasses auth, and MCP calls are protected via Envoy gRPC `ext_authz`.

The compose stacks are local demonstrations: they serve plain HTTP, publish their ports on the loopback interface only and have no default passwords.

In this architecture the check runs only when a request opens a stream, so the Envoy and Gateway API examples end every stream after one hour (`max_stream_duration`, `timeouts.request`) and clients reconnect hourly. The Envoy examples also set `use_remote_address: true`: Envoy treats the caller as external and appends its connection address to `X-Forwarded-For`. When another load balancer sits in front of Envoy, `TRUSTED_PROXIES` must cover that balancer as well as Envoy, otherwise all clients share one rate limit.

```bash
cd deploy
export GF_ADMIN_PASSWORD='<password of your choice>'
docker compose up -d
```

Service Ports:
* **`:8080`**: Unified Envoy Gateway Ingress port (serving both Grafana Web and MCP).
* **`127.0.0.1:9901`**: Envoy Admin (listening strictly on localhost/loopback).

### 3.3. Running Architecture B: Direct Sidecar Proxy (`MODE=proxy`)

In this architecture, `grafana-mcp-oauth` runs as a lightweight direct reverse proxy sidecar fronting stock `mcp-grafana` without requiring Envoy:

```bash
cd deploy
export REDIS_PASSWORD='<password of your choice>'
docker compose -f docker-compose.sidecar.yml up -d
```

This file does not include Grafana: provide a service reachable as `grafana:3000` on the project network, for example with an override file.

Service Ports:
* **`:8080`**: Front-door Proxy port for Coding Agents.

### 3.4. Production Kubernetes Deployment (Helm Chart)

For production deployments on a standard Kubernetes system, use the official Helm chart. With `ingress.enabled` or `httpRoute.enabled`, `oauthProxy.baseUrl` is required and must start with `https://`:

#### Option A: Install from OCI Registry (Standard Production System)

```bash
# Install via OCI registry with standard Ingress and bundled secure Valkey
helm install grafana-mcp oci://ghcr.io/devopssavvy/charts/grafana-mcp \
  --namespace monitoring --create-namespace \
  --set oauthProxy.baseUrl="https://mcp.company.com" \
  --set grafana.url="http://grafana.monitoring.svc:3000" \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host="mcp.company.com"
```

#### Option B: Install from Local Chart Source

```bash
# 1. Add Valkey repository and build chart dependencies
helm repo add valkey https://valkey.io/valkey-helm/
helm repo update
helm dependency build charts/grafana-mcp

# 2. Install chart on a standard Kubernetes system with Ingress
helm install grafana-mcp charts/grafana-mcp \
  --namespace monitoring --create-namespace \
  --set oauthProxy.baseUrl="https://mcp.company.com" \
  --set grafana.url="http://grafana.monitoring.svc:3000" \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host="mcp.company.com"
```

#### Option C: Install with Kubernetes Gateway API (`HTTPRoute` v1)

```bash
helm install grafana-mcp oci://ghcr.io/devopssavvy/charts/grafana-mcp \
  --namespace monitoring --create-namespace \
  --set oauthProxy.baseUrl="https://mcp.company.com" \
  --set grafana.url="http://grafana.monitoring.svc:3000" \
  --set httpRoute.enabled=true
```

#### Client protocols and static client registry

`oauthProxy.clientProtocols` renders `OAUTH_CLIENT_PROTOCOLS`, and `oauthProxy.oauthClients` renders the static registry into a ConfigMap mounted as `OAUTH_CLIENTS_FILE`:

```yaml
oauthProxy:
  clientProtocols: [cimd, dcr]
  oauthClients:
    - client_id: web-agent
      client_name: Web Agent
      redirect_uris:
        - https://agent.company.com/oauth/callback
    - client_id: named-cli   # no redirect_uris: loopback policy
```

The chart does not render its own `OAUTH_CLIENT_PROTOCOLS` when `oauthProxy.extraEnv` already sets `OAUTH_CLIENT_PROTOCOLS` or the legacy `CIMD_ENFORCEMENT`, so an existing `extraEnv` setting keeps applying after an upgrade. See [Example D in the chart README](charts/grafana-mcp/README.md#example-d-oauth-client-registration-cimd-dcr-and-static-registry).

#### Network policy and DNS

The chart's NetworkPolicy limits the gateway pods' egress to DNS, Valkey, Grafana and the ports in `networkPolicy.egress.ports`. DNS is allowed on `networkPolicy.egress.dnsPorts` (default `[53]`, UDP and TCP). A cluster whose DNS pods listen on another port, such as OpenShift's `dns-default` on 5353, lists it there; any other uncommon need goes into `networkPolicy.egress.extraRules`, which takes ordinary `NetworkPolicyEgressRule` objects. The chart has no per-distribution presets.

```yaml
networkPolicy:
  egress:
    dnsPorts: [53, 5353]
```

Features include dual-container sidecar architecture with strict loopback isolation (`127.0.0.1`), Kubernetes Gateway API (`HTTPRoute` v1) and Ingress support, official Linux Foundation Valkey session store with mTLS, restrictive NetworkPolicies, and hardened security contexts. See the [Helm Chart Documentation](charts/grafana-mcp/README.md) for complete details.

---

## 4. Client Configuration Guide (Fully Automated - Zero Token Entry)

Users **only need to enter the URL** into the MCP client configuration file.

### For Cursor (`.cursor/mcp.json`):
```json
{
  "mcpServers": {
    "grafana-remote": {
      "url": "https://<gateway-host>/mcp"
    }
  }
}
```

### For Claude Desktop (`claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "grafana": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://<gateway-host>/mcp"]
    }
  }
}
```

Pin `mcp-remote` to a version you have reviewed. For the local demo stacks use `http://localhost:8080/mcp`. Clients still configured with `/mcp/sse` should switch to `/mcp`: behind ext_authz they stop working, while the proxy modes only retry their POST requests on `/mcp`.

### Automated Flow:
1. When the Agent first connects to `https://<gateway-host>/mcp`, the Gateway returns `401` along with `resource_metadata` discovery hints.
2. The Agent automatically fetches `/.well-known/oauth-protected-resource` and launches a temporary local web server on the developer's machine.
3. The default web browser opens the consent page. Check the client and redirect URI, then click **Approve**.
4. The browser continues to the Grafana SSO login page.
5. Upon successful authentication, the browser redirects the authorization code back to the local Agent.
6. The Agent automatically exchanges the code for tokens and persists them securely on your local machine.
7. All Prometheus/Loki queries from the Agent immediately execute with your exact user authorization and claims!

### Client identification
- **CIMD-capable clients** use their metadata document URL as `client_id` and need no configuration on the gateway.
- **DCR-capable clients** call `registration_endpoint` and onboard automatically with the default protocols: loopback redirects resolve to `grafana-mcp-cli`, and https redirects resolve to the registry entry that declares them.
- **Clients without DCR or CIMD** can be configured manually with `client_id: grafana-mcp-cli` (loopback redirects) or the `client_id` of a named registry entry.

---

## 5. Running the Test Suite

The entire test suite is self-contained, leveraging `miniredis` and `httptest` (no external service dependencies required):

```bash
# Run all unit tests and E2E integration tests with the Go Data Race Detector enabled
go test -v -count=1 -race ./...
```

100% verified automated test scenarios:
- [x] **`pkg/cimd`**: Verifies Client ID Metadata Document (CIMD) validation per `draft-ietf-oauth-client-id-metadata-document`, RFC 8252 Section 7.3 dynamic loopback port matching, DNS pinning SSRF defenses (blocking private/link-local/cloud-metadata CIDRs), distributed Redis caching (`mcp:cimd:<sha256>`), Two-Tier L1/L2 caching, and 64KB body bounds.
- [x] **`pkg/clients`**: Verifies `OAUTH_CLIENT_PROTOCOLS` parsing, the legacy `CIMD_ENFORCEMENT` mapping, static registry YAML validation, per-client redirect matching, and `/register` matching order.
- [x] **`pkg/config`**: Verifies configuration loading from environment variables, including `OAUTH_CLIENT_PROTOCOLS` resolution with the legacy `CIMD_ENFORCEMENT` mapping, `OAUTH_CLIENTS_FILE`, `CIMD_ALLOW_INSECURE_HTTP`, and `CIMD_CACHE_TTL`.
- [x] **`pkg/crypto`**: Verifies HMAC-SHA3-512, HKDF-SHA3-512, Argon2id, XChaCha20-Poly1305 AEAD encryption/decryption, and tamper resistance.
- [x] **`pkg/store`**: Verifies Zero-Knowledge encryption in Redis, ensures raw storage contains no plaintext tokens or sessions, verifies session updates and refresh token rotation.
- [x] **`pkg/oauth`**: Verifies RFC 9728 & RFC 8414 metadata, blocks Open Redirects against external redirect_uris, rejects forged sessions, enforces CIMD validation and client_id consistency, verifies stateless `/mcp/auth/register` responses and per-client redirect enforcement across protocol sets, and validates the complete PKCE S256 lifecycle and refresh flow.
- [x] **`pkg/headers`**: Verifies which client headers are removed before a request reaches `mcp-grafana`.
- [x] **`pkg/proxy`**: Verifies the reverse proxy, header and cookie handling, stream termination, retries and replica forwarding.
- [x] **`pkg/server`**: Verifies the operating modes, listeners and Redis TLS.
- [x] **`pkg/extauthz`**: Verifies gRPC Check requests, verifies RFC 9728 challenge headers on missing tokens, extracts Bearer tokens, strips Authorization headers, and injects `Cookie: grafana_session=...`.
- [x] **`test/e2e_test.go`**: Simulates the complete End-to-End flow: Web User, Coding Agent automated MCP OAuth Discovery, Envoy Gateway, `mcp-grafana`, CIMD enforcement, and Grafana Datasource OAuth Passthru.

The Python scripts in `test/` run against the live compose stacks. They approve the consent page themselves and read the Grafana admin password from `GF_ADMIN_PASSWORD`. See [AGENTS.md](AGENTS.md#42-real-grafana-setup-e2e-testing).

## License

This project is licensed under the Apache 2.0 License - see the [LICENSE](LICENSE) file for details.
