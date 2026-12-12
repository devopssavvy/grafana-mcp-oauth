# Architecture Specification: Grafana MCP OAuth Gateway

Detailed architectural specification for centralized OIDC authentication for Grafana MCP while preserving the Datasource OAuth Passthru mechanism.

---

## 1. Background & Technical Challenges

### 1.1. Grafana's Generic OAuth & Datasource Passthru Mechanism
In Grafana Server:
1. When `[auth.generic_oauth]` is configured, users authenticate via the OAuth 2.0 Authorization Code Flow.
2. Grafana Server directly communicates with the Identity Provider (IdP) to exchange the authorization code for an Access Token, ID Token, and Refresh Token.
3. Grafana stores these tokens in the `user_auth` table of its internal database.
4. Grafana issues a `grafana_session` session cookie to the browser.
5. When the user executes queries against a Data Source (e.g., Prometheus, Loki, ClickHouse, Elasticsearch) with the following setting enabled:
   ```ini
   oauth_pass_thru = true
   ```
   Grafana Server relies on `grafana_session` to look up the user's Access Token in the `user_auth` table and injects this token into the `Authorization: Bearer <user_oauth_token>` header sent to the upstream Data Source. This allows the Data Source to enforce accurate role-based access control (RBAC) according to the user's claims and roles.

### 1.2. Challenges for Grafana MCP Server
* The stock default MCP Server (`mcp-grafana`) connects to Grafana using a static `GRAFANA_SERVICE_ACCOUNT_TOKEN`.
* If the MCP Server uses a static Service Account, Grafana has **no user OAuth token** in the request context, causing queries against Data Sources with `oauth_pass_thru = true` to be denied or evaluated under incorrect permissions.
* Grafana does not provide a public API allowing external clients to send a Bearer token to self-create a `grafana_session` linked to an OAuth token in the `user_auth` table.
* Therefore, every request from the MCP Server to the Grafana API **must carry the user's actual `grafana_session` cookie** issued from Grafana's SSO login flow.

---

## 2. Architecture Solutions: Envoy Gateway & Direct Sidecar Proxy

The solution adopts a layered architecture supporting two primary deployment models without requiring any forks or modifications to the upstream source code of `grafana/mcp-grafana`:

### 2.1. Architecture A: Centralized Envoy Gateway (`MODE=extauthz`)

Envoy Gateway acts as the central ingress. Regular Grafana web traffic bypasses external authorization, while MCP traffic is intercepted by Envoy's `ext_authz` filter. `grafana-mcp-oauth` validates the Bearer token against Redis, injects the user's `grafana_session` cookie, and strips the Authorization header before forwarding to stock `mcp-grafana`:

```mermaid
flowchart TD
    subgraph ClientTier["Client Tier"]
        WebUser["Web Browser User"]
        Agent["Coding Agent / MCP Client (Cursor, Claude Desktop, Antigravity)"]
    end

    subgraph EnvoyTier["Envoy Gateway Tier (:8080)"]
        RouteWeb["Route: /dashboards, /explore, / (Bypass ext_authz)"]
        RouteAuth["Route: /.well-known/*, /mcp/auth/* (Bypass ext_authz)"]
        RouteMCP["Route: /mcp/* (Enforces ext_authz Filter)"]
    end

    subgraph AuthTier["Auth & Session Tier"]
        Gateway["grafana-mcp-oauth (:8081 HTTP / :9001 gRPC)<br/>- RFC 9728 & RFC 8414 Discovery<br/>- PKCE OAuth 2.1 Handshake<br/>- gRPC Check() Server"]
        Redis[("Zero-Knowledge Redis Store<br/>- HMAC-SHA3-512 Key Lookup<br/>- XChaCha20-Poly1305 AEAD")]
    end

    subgraph MCPTier["MCP Processing Tier"]
        StockMCP["stock grafana/mcp-grafana (Streamable HTTP)<br/>(GRAFANA_FORWARD_HEADERS=Cookie)"]
    end

    subgraph GrafanaTier["Grafana & Data Tier"]
        Grafana["Grafana Server (:3000)<br/>- Resolves grafana_session<br/>- Extracts OAuth token from user_auth<br/>- Applies oauth_pass_thru=true"]
        DataSources[("Datasources<br/>(Prometheus / Loki / Tempo)")]
    end

    WebUser -->|"Browser Traffic"| RouteWeb
    RouteWeb -->|"Direct Pass-through"| Grafana
    Agent -->|"OAuth Handshake /mcp/auth/*"| RouteAuth
    RouteAuth --> Gateway
    Agent -->|"Bearer MCP_Token"| RouteMCP
    RouteMCP -->|"1. gRPC Check()"| Gateway
    Gateway <-->|"2. Decrypt Session"| Redis
    Gateway -->|"3. CheckResponse OK + Mutate Header"| RouteMCP
    RouteMCP -->|"4. Forward with Cookie: grafana_session"| StockMCP
    Gateway <-->|"Session Harvesting (/api/user)"| Grafana
    StockMCP -->|"Forward with Cookie: grafana_session"| Grafana
    Grafana -->|"Bearer user_oauth_token"| DataSources
```

### 2.2. Architecture B: Direct Sidecar Proxy (`MODE=proxy`)

`grafana-mcp-oauth` runs as a standalone gateway or pod sidecar directly fronting stock `mcp-grafana` (`TARGET_MCP_URL`) without requiring Envoy. It terminates OAuth handshakes, validates Bearer tokens, injects `grafana_session` cookies, and reverse-proxies directly to upstream MCP:

```mermaid
flowchart TD
    subgraph ClientTier["Client Tier"]
        Agent["Coding Agent / MCP Client (Cursor, Claude Desktop, Antigravity)"]
    end

    subgraph ProxyTier["Direct Sidecar Proxy Tier (:8080)"]
        Gateway["grafana-mcp-oauth (MODE=proxy)<br/>- Built-in Authenticated Reverse Proxy<br/>- RFC 9728 Discovery & PKCE Handshake<br/>- Bearer Token to Cookie Translator"]
        Redis[("Zero-Knowledge Redis Store<br/>- HMAC-SHA3-512 Key Lookup<br/>- XChaCha20-Poly1305 AEAD")]
    end

    subgraph MCPTier["MCP Processing Tier"]
        StockMCP["stock grafana/mcp-grafana (:8000)<br/>(TARGET_MCP_URL, GRAFANA_FORWARD_HEADERS=Cookie)"]
    end

    subgraph GrafanaTier["Grafana & Data Tier"]
        Grafana["Grafana Server (:3000)<br/>- Resolves grafana_session<br/>- Extracts OAuth token from user_auth<br/>- Applies oauth_pass_thru=true"]
        DataSources[("Datasources<br/>(Prometheus / Loki / Tempo)")]
    end

    Agent -->|"1. OAuth Discovery & PKCE Login"| Gateway
    Gateway <-->|"Session Harvesting (/api/user)"| Grafana
    Gateway <-->|"Store Encrypted Session"| Redis
    Agent -->|"2. MCP Calls (Bearer MCP_Token)"| Gateway
    Gateway <-->|"3. Lookup & Decrypt Session"| Redis
    Gateway -->|"4. Reverse Proxy (Strips Auth, Injects Cookie)"| StockMCP
    StockMCP -->|"5. Forward with Cookie: grafana_session"| Grafana
    Grafana -->|"6. Forward with Bearer user_oauth_token"| DataSources
```

---

## 3. Authentication & Query Sequence (End-to-End Sequence)

### 3.1. Architecture A: Envoy Gateway Mode (`MODE=extauthz`) Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer / Coding Agent
    participant Envoy as Envoy Gateway (:8080)
    participant Gateway as grafana-mcp-oauth (:8081 / :9001)
    participant Redis as Redis (Zero-Knowledge Store)
    participant Grafana as Grafana Server (:3000)
    participant MCP as Upstream mcp-grafana (:8000)
    participant DS as Datasource (OAuth Passthru)

    Note over Dev,Grafana: Phase 1: User Login & Session Harvesting
    Dev->>Envoy: 1. Access /mcp/auth/login?client_id=https://.../client.json&redirect_uri=... (PKCE S256)
    Envoy->>Gateway: 2. Proxy to grafana-mcp-oauth
    Note over Gateway: CIMD Enforcement: Validate HTTPS client_id, Safe Outbound Fetch (SSRF Filter & DNS Pinning), Verify redirect_uri per RFC 8252
    Gateway-->>Dev: 3. Consent page naming the client and redirect URI
    Dev->>Envoy: 4. POST /mcp/auth/consent (Approve)
    Envoy->>Gateway: 5. Proxy consent submission to grafana-mcp-oauth
    Gateway-->>Dev: 6. Continue to /login/generic_oauth?redirect=/mcp/auth/callback
    Dev->>Grafana: 7. Open Grafana SSO login page (IdP authentication)
    Grafana->>Grafana: 8. Exchange OAuth code with IdP -> store tokens in user_auth -> issue grafana_session
    Grafana-->>Dev: 9. Set-Cookie: grafana_session=... and 302 Redirect to /mcp/auth/callback
    Dev->>Envoy: 10. Send /mcp/auth/callback request with grafana_session Cookie
    Envoy->>Gateway: 11. Proxy callback to grafana-mcp-oauth
    Gateway->>Grafana: 12. GET /api/user (verify session & fetch user profile)
    Grafana-->>Gateway: 13. User profile (ID, username, email)
    Gateway->>Gateway: 14. Generate single-use authorization code (60-second TTL by default)
    Gateway->>Redis: 15. Store auth code linked to grafana_session
    Gateway-->>Dev: 16. Redirect to Coding Agent loopback with authorization code
    Dev->>Envoy: 17. POST /mcp/auth/token (code + code_verifier)
    Envoy->>Gateway: 18. Proxy token request to grafana-mcp-oauth
    Gateway->>Gateway: 19. Verify PKCE S256 and issue mcp_access_token & mcp_refresh_token
    Gateway->>Redis: 20. Encrypt session (XChaCha20-Poly1305) & store under HMAC-SHA3-512 Key
    Gateway-->>Dev: 21. Return tokens JSON (mcp_access_token & mcp_refresh_token)

    Note over Dev,DS: Phase 2: Coding Agent MCP Tool Execution
    Dev->>Envoy: 22. Call MCP Tool (POST /mcp/query, Header: "Authorization: Bearer mcp_at_...")
    Envoy->>Gateway: 23. gRPC ext_authz Check()
    Gateway->>Redis: 24. Lookup HMAC-SHA3-512(mcp_token) Key & Decrypt payload
    Gateway-->>Envoy: 25. CheckResponse OK + Mutate Header (Add Cookie: grafana_session, Strip Authorization)
    Envoy->>MCP: 26. Forward request to mcp-grafana (carrying user's Cookie)
    MCP->>Grafana: 27. Call Grafana API with grafana_session Cookie
    Grafana->>Grafana: 28. Lookup user's OAuth token from user_auth table
    Grafana->>DS: 29. Forward query with header "Authorization: Bearer user_oauth_token"
    DS-->>Grafana: 30. Data RBAC-filtered accurately by OAuth claims
    Grafana-->>MCP: 31. Query result
    MCP-->>Envoy: 32. MCP Response
    Envoy-->>Dev: 33. Return result to Coding Agent
```

### 3.2. Architecture B: Direct Sidecar Proxy Mode (`MODE=proxy`) Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer / Coding Agent
    participant Gateway as grafana-mcp-oauth (:8080 Proxy)
    participant Redis as Redis (Zero-Knowledge Store)
    participant Grafana as Grafana Server (:3000)
    participant MCP as Upstream mcp-grafana (:8000)
    participant DS as Datasource (OAuth Passthru)

    Note over Dev,Grafana: Phase 1: User Login & Session Harvesting
    Dev->>Gateway: 1. Access /mcp/auth/login?redirect_uri=... (PKCE S256)
    Gateway->>Redis: 2. Store the authorization request awaiting consent
    Gateway-->>Dev: 3. Consent page naming the client and redirect URI
    Dev->>Gateway: 4. POST /mcp/auth/consent (Approve)
    Gateway->>Redis: 5. Consume the request, store pending auth state with PKCE code_challenge
    Gateway-->>Dev: 6. Continue to /login/generic_oauth?redirect=/mcp/auth/callback
    Dev->>Grafana: 7. Open Grafana SSO login page (IdP authentication)
    Grafana->>Grafana: 8. Exchange OAuth code with IdP, store tokens in user_auth, issue grafana_session
    Grafana-->>Dev: 9. Set-Cookie: grafana_session=... and 302 Redirect to /mcp/auth/callback
    Dev->>Gateway: 10. Send /mcp/auth/callback request with grafana_session Cookie
    Gateway->>Grafana: 11. GET /api/user (verify session & fetch user profile)
    Grafana-->>Gateway: 12. User profile (ID, username, email)
    Gateway->>Redis: 13. Store single-use authorization code (60-second TTL by default)
    Gateway-->>Dev: 14. 302 Redirect to Agent loopback with authorization code
    Dev->>Gateway: 15. POST /mcp/auth/token (code + code_verifier)
    Gateway->>Gateway: 16. Verify PKCE S256 and issue mcp_access_token & mcp_refresh_token
    Gateway->>Redis: 17. Encrypt session (XChaCha20-Poly1305) & store under HMAC-SHA3-512(token)
    Gateway-->>Dev: 18. Return tokens JSON (mcp_access_token, mcp_refresh_token)

    Note over Dev,DS: Phase 2: Coding Agent MCP Tool Execution
    Dev->>Gateway: 19. Call MCP Tool (POST /mcp/query or SSE /mcp/sse with Bearer token)
    Gateway->>Gateway: 20. Extract Bearer token from Authorization header
    Gateway->>Redis: 21. Lookup HMAC-SHA3-512(mcp_token) & decrypt session payload
    Redis-->>Gateway: 22. Decrypted session (grafana_session, username)
    Gateway->>Gateway: 23. Mutate request: strip Authorization and client Grafana headers, inject Cookie: grafana_session
    Gateway->>MCP: 24. Reverse proxy HTTP request to upstream TARGET_MCP_URL (:8000)
    MCP->>Grafana: 25. Call Grafana API with forwarded grafana_session Cookie
    Grafana->>Grafana: 26. Lookup user OAuth token in user_auth table
    Grafana->>DS: 27. Forward query with header "Authorization: Bearer user_oauth_token"
    DS-->>Grafana: 28. Return data filtered by user OAuth claims
    Grafana-->>MCP: 29. Grafana API query response
    MCP-->>Gateway: 30. MCP tool response stream
    Gateway-->>Dev: 31. Stream reverse proxy response back to Coding Agent
```

---

## 4. Zero-Knowledge Cryptography Security Model

The system establishes multi-layered session security to ensure end-to-end protection:

### 4.1. Token Key Hashing
* **Algorithm**: `HMAC-SHA3-512` (FIPS 202).
* **Purpose**: Hashes client tokens to serve as lookup keys in Redis.
* **Properties**: Even if the entire Redis database is extracted or dumped, attackers cannot reverse engineer user tokens or perform offline rainbow table attacks without the Server Master Secret.

### 4.2. Session Data Encryption (Encryption at Rest)
* **Algorithm**: `XChaCha20-Poly1305` (Authenticated Encryption with Associated Data - AEAD).
* **Nonce Size**: 192-bit (24 bytes) random per write, eliminating nonce collision risks.
* **Encryption Key**: Independently derived per session from the client token using `HKDF-SHA3-512` (with Argon2id supported for master secret derivation).
* **Zero-Knowledge**: Only clients possessing a valid token can derive the key required to decrypt the session payload. The Redis server stores no decryption keys.
* **Distributed State**: All pending login states (`mcp:pending_auth:`) and authorization codes (`mcp:auth_code:`) are stored centrally in Redis with automatic TTLs, fully supporting horizontal autoscaling (Multi-replica / HPA).

### 4.3. Transport Encryption & Dynamic Mutual TLS (mTLS)
* **Transport Encryption**: Supports TLS 1.2+ for in-transit encryption against Redis servers (`REDIS_TLS_ENABLED`), with support for custom CA certificate bundles (`REDIS_CA_PATH`) or automatic fallback to host system root CAs.
* **Mutual TLS (mTLS)**: Supports client authentication via client certificate (`REDIS_CERT_PATH`) and private key (`REDIS_KEY_PATH`).
* **Zero-Downtime Dynamic Auto-Reload**: Implements Go's `crypto/tls.Config.GetClientCertificate` callback with thread-safe `KeyPairReloader`. File modification timestamps (`os.Stat`) are checked during TLS handshakes. When certificates or keys are rotated on disk (e.g. by cert-manager or Kubernetes projected volume updates), new connections automatically adopt the updated credentials without requiring a process restart. Disk reads and key parsing occur outside exclusive locks to eliminate contention during handshakes.
* **Fail-Safe Operation**: If a file read or parse error occurs during cert rotation (e.g., transient half-write or lock), the gateway logs a warning and retains the currently active valid certificate, preventing service degradation.

### 4.4. Token Lifetime, Families and Refresh
* **Bounded access tokens**: an access session expires at `min(now + SESSION_TTL, issue time + MAX_ACCESS_TOKEN_LIFETIME)`. Use of the session, keepalive rotation and open streams slide it only up to that bound (default 24 hours). The refresh token keeps working, so the client gets a new window without a new login while the Grafana session is alive.
* **Token families**: all tokens descending from one login share a family. A refresh checks the client binding without consuming anything, takes the rotation lock, renews the Grafana session (which proves it is alive), then swaps the old refresh token for the new one atomically and deletes the replaced access session.
* **Failure handling**: when Grafana or Redis is unavailable the answer is 503 `temporarily_unavailable` and the refresh token stays valid. Only a session that Grafana itself rejects ends the token.
* **Refresh lifetime cap**: the family start time is recorded at login (`family_started_at`) and copied by every refresh. A refresh after `MAX_REFRESH_TOKEN_LIFETIME` from that time answers `invalid_grant` and ends the login through the revocation path; the Redis TTL of refresh tokens and the family is the smaller of `REFRESH_TTL_DAYS` and the time left to the cap plus `MAX_ACCESS_TOKEN_LIFETIME`, so a refresh after the cap still finds the login to end. A login without a start time starts its clock at its first refresh.
* **Reuse detection** (RFC 9700 Section 4.14.2): an exchanged refresh token presented again after a 10-second grace period revokes the whole family.

---

## 5. Client Identification: CIMD, Static Client Registry and Stateless DCR

MCP clients identify themselves through one of three protocols, selected with `OAUTH_CLIENT_PROTOCOLS` (default `cimd,dcr`; parsed in [`pkg/clients/protocols.go`](pkg/clients/protocols.go), resolved with the legacy `CIMD_ENFORCEMENT` mapping in [`pkg/config/config.go`](pkg/config/config.go)):

- **`cimd`**: the `client_id` is a URL whose Client ID Metadata Document (`draft-ietf-oauth-client-id-metadata-document`) is fetched and verified, so the client needs no pre-registration.
- **`dcr`**: the `client_id` comes from an operator-managed static registry (`OAUTH_CLIENTS_FILE`). RFC 7591 Dynamic Client Registration (`POST /mcp/auth/register`) is a stateless facade over that registry: it hands out an existing public `client_id` and never stores a registration.
- **`unverified`**: any other `client_id`, including an empty one, is accepted without verification, limited to loopback redirects.

"Client verification required" means `unverified` is not enabled. The resolution logic lives in [`pkg/oauth/client_policy.go`](pkg/oauth/client_policy.go) and is applied at login, token and refresh. Revocation never checks admissibility. For a token bound to a `client_id`, it requires that `client_id` and compares it in constant time; a token bound to an empty `client_id` (issued while `unverified` was enabled) is revoked by presenting the token alone. Tokens of a client that was removed from the registry, or whose protocol was disabled, can therefore still be revoked. The proxy and ext_authz also check admissibility on every authenticated request: the next use of a removed client's token gets HTTP 401 `invalid_token` and ends that session.

### 5.1. Client Resolution & Redirect Validation Flow

```mermaid
flowchart TD
    Req["Client sends /mcp/auth/login?<br/>client_id=...&<br/>redirect_uri=..."]

    Req --> Empty{"client_id empty?"}
    Empty -->|"Yes"| EmptyUnverified{"unverified enabled?"}
    EmptyUnverified -->|"No"| Reject400["HTTP 400 Bad Request (invalid_client)"]
    EmptyUnverified -->|"Yes"| LoopbackGate{"redirect_uri is loopback?<br/>(no fragment)"}

    Empty -->|"No"| IsCIMD{"URL-shaped client_id<br/>and cimd enabled?"}
    IsCIMD -->|"Yes"| CIMDLoopback{"redirect_uri is loopback?<br/>(no fragment)"}
    IsCIMD -->|"No"| IsRegistry{"client_id in static registry<br/>and dcr enabled?"}
    IsRegistry -->|"Yes"| RegistryRedirect{"redirect_uri allowed for this entry?<br/>(own redirect_uris, or loopback policy)"}
    IsRegistry -->|"No"| Unverified{"unverified enabled?"}
    Unverified -->|"No"| Reject400
    Unverified -->|"Yes"| LoopbackGate

    LoopbackGate -->|"No"| RejectRedirect["HTTP 400 Bad Request (Invalid redirect_uri)"]
    LoopbackGate -->|"Yes"| Proceed
    RegistryRedirect -->|"No"| RejectRedirect
    RegistryRedirect -->|"Yes"| Proceed
    CIMDLoopback -->|"No"| RejectRedirect
    CIMDLoopback -->|"Yes"| CacheCheck{"In Cache?<br/>(L1 Memory / L2 Redis)"}

    CacheCheck -->|"Hit"| CheckDoc["Validate Document & redirect_uris"]
    CacheCheck -->|"Miss"| SafeDial["DNS Resolution & SSRF Filtering"]

    SafeDial -->|"Private/Loopback/Cloud-Metadata IP"| RejectSSRF["Block Outbound Fetch (SSRF Protection) -> HTTP 400"]
    SafeDial -->|"Safe Public IP"| Fetch["Dial Pinned IP (Max 64KB, 5s timeout, No Redirects)"]

    Fetch --> ParseJSON["Parse & Validate JSON: doc.client_id == requestedURL"]
    ParseJSON --> CacheSet["Cache with TTL (Cache-Control max-age or default 1h)"]
    CacheSet --> CheckDoc

    CheckDoc --> MatchURI{"redirect_uri authorized in doc.redirect_uris?<br/>(RFC 8252 Dynamic Loopback Port Matching)"}
    MatchURI -->|"No"| RejectURI["HTTP 400 Bad Request (invalid_client)"]
    MatchURI -->|"Yes"| Proceed["Consent page, then on Approve Grafana SSO login<br/>Callback re-checks the original redirect_uri"]
```

The token and refresh endpoints run the same resolution (without the redirect and CIMD fetch steps) before any authorization code or refresh token is consumed, so a rejected `client_id` never burns a single-use credential. On the callback, the original `redirect_uri` is re-checked against the current policy before an authorization code is stored; a rejection stores no code and still restores the user's original browser session, which matters while replicas disagree during a registry rollout. When the original session was restored, the dedicated Grafana session minted for the rejected login is logged out upstream (best effort); the original session is never logged out.

### 5.2. CIMD Defense-in-Depth
1. **SSRF Prevention & DNS Pinning**: Outbound fetches resolve hostnames via `net.Resolver` and inspect all returned IP addresses against a comprehensive CIDR blacklist:
   - IPv4: Loopback (`127.0.0.0/8`), Private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Link-local / Cloud metadata service (`169.254.0.0/16`, targeting `169.254.169.254`), Shared address space (`100.64.0.0/10`), Multicast, and Reserved networks.
   - IPv6: Loopback (`::1/128`), ULA (`fc00::/7`), Link-local (`fe80::/10`), Multicast (`ff00::/8`).
   - The connection dials the validated IP directly (`safeIP:port`), effectively defeating DNS Rebinding attacks.
   - Redirects are strictly prohibited on metadata fetches to prevent redirect-based SSRF.
2. **RFC 8252 Section 7.3 Ephemeral Port Compatibility**: Native MCP coding agents (Cursor, Claude Desktop, Antigravity) listen on random ephemeral loopback ports (`http://127.0.0.1:<port>/callback` or `http://localhost:<port>/callback`). `pkg/cimd` verifies that the scheme, host category (loopback), and path match an authorized loopback URI in the client document, allowing arbitrary local ports while strictly enforcing exact matching for non-loopback URLs.
3. **Two-Tier Cache (L1 Memory + L2 Redis)**: Eliminates redundant outbound fetches and protects client metadata servers from DoS. Bounded to 64KB per document with a 5-second HTTP deadline:
   - **L1 (In-Memory `MemoryCache`)**: Sub-microsecond local hits (< 1µs) with bounded capacity (10,000 entries) and automatic expiration pruning.
   - **L2 (Distributed `RedisCache`)**: Stored under `mcp:cimd:<sha256(clientID)>` with native Redis TTL, shared across horizontally scaled pods (HPA) and persistent across pod restarts.
   - **Graceful Fallback**: Automatically falls back to local in-memory caching if Redis is unconfigured or temporarily unavailable.

### 5.3. Static Registry and Stateless DCR

**Registry schema.** `OAUTH_CLIENTS_FILE` points to a single YAML document of the form `clients: [{client_id, client_name?, redirect_uris?}]`, loaded once at startup by [`pkg/clients/registry.go`](pkg/clients/registry.go) and only when `dcr` is enabled. Unknown keys, empty, duplicate, whitespace-containing or URL-shaped `client_id` values, an explicitly empty or null `redirect_uris` list, and redirect URIs that are not absolute `http`/`https` URIs without userinfo and without a fragment (plain `http` only for loopback hosts) are rejected, and server initialization fails. Entries that omit `redirect_uris` use the loopback policy (any loopback host, port and path). The implicit `grafana-mcp-cli` client uses the loopback policy and is always present while `dcr` is enabled; an entry with the same `client_id` replaces it.

**Registration matching** (`POST /mcp/auth/register`, [`pkg/oauth/register.go`](pkg/oauth/register.go)):
1. If every requested redirect URI is loopback, only `grafana-mcp-cli` is considered.
2. Otherwise, the first file entry with explicit `redirect_uris` that allows every requested URI wins.
3. Entries using the loopback policy (other than `grafana-mcp-cli`) are never returned; clients reach them only through a manually configured `client_id`.

The response always carries `token_endpoint_auth_method: "none"` and never a secret. Nothing is persisted: the only Redis write is the shared `mcp:ratelimit:login` counter. Because the registry is immutable configuration, every replica returns the same answer for the same request, and no cross-replica state or cleanup is needed.

**Redirect policy.** Registry clients may use only their own `redirect_uris` at login and on the callback re-check. Matching is exact, except that a registered loopback URI also matches a request that differs only in its port (RFC 8252 Section 7.3): scheme and host compare case-insensitively, the path and query string must be identical, and userinfo is rejected. This matcher lives in `clients.Client.AllowsRedirectURI` and is separate from the CIMD loopback matching in `pkg/cimd`; CIMD and unverified clients keep the global loopback-only gate. A non-loopback `https` redirect is therefore possible only when an operator declares it in the registry.

**Rejected alternatives:**
- *Stateful DCR in Redis*: depends on a durable store; a Redis eviction or flush turns registered clients into `invalid_client`, and many MCP clients do not re-register automatically.
- *Signed self-contained client IDs*: depends on `MCP_MASTER_SECRET`; key rotation invalidates every registration, and binding redirects into the ID adds nothing beyond the login redirect policy.

**Threat model.** A `client_id` is public and grants nothing by itself: every client is public, PKCE `S256` is mandatory, refresh tokens are single-use and bound to the issuing `client_id` when one was presented, and the only redirect targets beyond loopback come from operator configuration. Client secrets, DPoP and `private_key_jwt` are out of scope (tracked in issues #45, #46 and #47), as are RFC 7592 client management, wildcard redirects and software statements.

---

## 6. Unified Runtime & Operating Modes

The gateway is built as a single, multi-architecture static binary (`grafana-mcp-oauth`) packaged into a minimal Distroless runtime (`gcr.io/distroless/static-debian13:nonroot`). It supports three distinct modes:

1. **`proxy` Mode (`--mode=proxy`, default)**:
   - Starts an authenticated reverse proxy directly fronting stock `mcp-grafana` (`TARGET_MCP_URL`).
   - Serves OAuth 2.1 RFC 9728 discovery and PKCE endpoints on HTTP (`PORT`, default `8080`).
   - Validates incoming `Authorization: Bearer <token>`, decrypts user's `grafana_session` cookie via Zero-Knowledge session store, injects `Cookie: grafana_session=...`, strips `Authorization`, and proxies to upstream MCP.
   - Ideal for Kubernetes sidecar containers or standalone lightweight deployments without Envoy.

2. **`extauthz` Mode (`--mode=extauthz`)**:
   - Starts the Envoy gRPC external authorization server (`GRPC_PORT`, default `9001`).
   - Serves OAuth 2.1 discovery and PKCE endpoints on HTTP (`PORT`, default `8081`).
   - Serves the HTTP check (`/extauthz/check`) only when `EXTAUTHZ_HTTP_PORT` is set, on that separate internal listener: its response carries the Grafana session.
   - Ideal for centralized deployments behind Envoy Gateway, Traefik, or Ingress controllers.

3. **`all` Mode (`--mode=all`)**:
   - Enables both `proxy` and `extauthz` services concurrently in the same process.
   - Ideal for unified deployments, multi-tenant gateways, or local development environments.

### 6.1. Request Path Protections
- **Client headers**: [`pkg/headers`](pkg/headers/headers.go) names the headers a client must not control (`X-Grafana-*` except `X-Grafana-Org-Id`, and `X-Access-Token`). The proxy removes them before forwarding, including on retries and peer hops, and ext_authz lists them in `headers_to_remove`. The proxy also removes the hop-by-hop headers, and every header the client names in `Connection`, before injecting the session cookie and `X-Forwarded-User`, because the reverse proxy removes Connection-named headers after the injection.
- **Event streams**: the proxy re-checks the session of every open event stream, at the token's expiry and at least every 30 seconds, and closes the stream and the upstream request once the token is invalid.
- **Retries**: a request is resent after a backoff only when the upstream answers with a JSON-RPC error (no result) saying the session is still initializing, so a tool result that quotes that text is never executed twice.
- **Peer forwarding**: off unless `PEER_FORWARDING_ENABLED=true`; disabled, the proxy writes no MCP session pointers to Redis and returns a "session not found" answer unchanged. Enabled, it replays a request only when the upstream issues MCP session IDs and answers "session not found" (not with stock Streamable HTTP `mcp-grafana`). Peers are dialed only on private networks (`PEER_ALLOWED_CIDRS`), without redirects or proxy environment variables, and without the Grafana session cookie. The bearer token travels over the scheme of `INSTANCE_URL` and startup warns when that is plain HTTP; see [Multi-replica Operation and Peer Forwarding](README.md#26-multi-replica-operation-and-peer-forwarding).

---

## 7. Project File Layout

```
.
├── cmd
│   ├── demo-runner
│   │   └── main.go                 # Local demo simulation runner
│   └── grafana-mcp-oauth
│       └── main.go                 # Unified Gateway entrypoint (proxy, extauthz, all modes)
├── pkg
│   ├── cimd
│   │   ├── cache.go                # Cache interface and bounded MemoryCache with expiration pruning
│   │   ├── document.go             # CIMD Document model, RFC 8252 loopback matching & validation
│   │   ├── fetcher.go              # Document fetcher, URL syntax checks, Cache-Control parsing
│   │   ├── redis_cache.go          # Distributed Redis cache implementation (mcp:cimd:<sha256>)
│   │   ├── two_tier_cache.go       # Hybrid Two-Tier cache (L1 Memory + L2 Redis) coordinator
│   │   ├── ssrf.go                 # SSRF safe dialer, DNS pinning, private/cloud IP blacklist
│   │   └── cimd_test.go            # Comprehensive unit tests for CIMD validation, SSRF, & Redis cache
│   ├── clients
│   │   ├── protocols.go            # OAUTH_CLIENT_PROTOCOLS parsing and legacy CIMD_ENFORCEMENT mapping
│   │   ├── registry.go             # Static client registry (OAUTH_CLIENTS_FILE), redirect and /register matching
│   │   └── *_test.go               # Protocol, registry validation, and matching unit tests
│   ├── headers
│   │   ├── headers.go              # Client headers removed before requests reach mcp-grafana
│   │   └── headers_test.go         # Header removal tests
│   ├── config
│   │   ├── config.go               # Configuration loader supporting MODE, port, client protocol, and CIMD settings
│   │   └── config_test.go          # Config unit tests
│   ├── server
│   │   ├── server.go               # Unified Server managing HTTP Mux, gRPC, and Proxy
│   │   ├── server_test.go          # Unit tests verifying proxy, extauthz, and all modes
│   │   ├── tls.go                  # Redis TLS/mTLS config and thread-safe dynamic keypair reloader
│   │   └── tls_test.go             # Unit tests for TLS, custom CA, mTLS, and dynamic cert rotation
│   ├── crypto
│   │   ├── crypto.go               # HMAC-SHA3-512, HKDF, Argon2id, XChaCha20-Poly1305
│   │   └── crypto_test.go          # Unit tests for encryption, hashing, and tamper resistance
│   ├── extauthz
│   │   ├── server.go               # Envoy gRPC AuthorizationServer & HTTP check endpoint
│   │   └── server_test.go          # Unit tests for gRPC Check and header mutation
│   ├── oauth
│   │   ├── handler.go              # OAuth SSO login, callback, session harvesting, token and revocation
│   │   ├── consent.go              # Consent page and its Approve or Deny submission
│   │   ├── refresh.go              # Refresh token rotation and reuse detection
│   │   ├── rate_limit.go           # Redis rate limiting and client address resolution
│   │   ├── client_policy.go        # client_id resolution per protocol and per-client redirect policy
│   │   ├── register.go             # Stateless RFC 7591 /mcp/auth/register endpoint
│   │   └── *_test.go               # Unit tests for OAuth flow, client policy, registration, and auto-refresh
│   ├── proxy
│   │   ├── proxy.go                # Authenticated HTTP reverse proxy to stock mcp-grafana
│   │   ├── stream.go               # Event stream monitoring and termination
│   │   ├── upstream.go             # Initialization retry, transport path adaptation, peer forwarding
│   │   ├── peer.go                 # Network restrictions of the peer client
│   │   └── *_test.go               # Reverse proxy tests
│   └── store
│       ├── store.go                # Redis Session Store interface and Zero-Knowledge encryption
│       └── store_test.go           # Miniredis unit tests validating security at storage layer
├── deploy
│   ├── docker-compose.yml          # Mode extauthz: Envoy Gateway + grafana-mcp-oauth + Redis + Grafana
│   ├── docker-compose.sidecar.yml  # Mode proxy: Direct Sidecar Proxy + Redis + mcp-grafana
│   ├── k8s-sidecar.yaml            # Kubernetes sidecar pod deployment template
│   └── envoy
│       ├── envoy.yaml              # Envoy Proxy configuration with routing and ext_authz filter
│       └── gateway-api.yaml        # Kubernetes Gateway API manifests (Envoy Gateway)
├── test
│   ├── e2e_test.go                 # Comprehensive End-to-End integration test suite (both architectures)
│   ├── e2e_common.py               # Consent approval and credentials shared by the live-stack scripts
│   ├── test_*_e2e.py               # Live-stack end-to-end scripts
│   └── real_agent_flow.py          # Python simulation of coding agent PKCE loopback handshake
├── Dockerfile                      # Single multi-arch (amd64/arm64) Distroless Dockerfile
├── Makefile                        # Multi-arch build and test automation
├── ARCHITECTURE.md                 # Detailed architecture specification (this document)
└── README.md                       # Overview and quick-start deployment guide
```
