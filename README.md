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

### 2.1. Unified Gateway Binary & Image: `grafana-mcp-oauth` (Go 1.27.4)
Central service packaged into a **single, minimal Distroless image** (`gcr.io/distroless/static-debian12:nonroot`, <10MB) supporting **multi-architecture builds (`linux/amd64` and `linux/arm64`)** via Docker Buildx.

It operates in 3 distinct modes, configurable via CLI flag `--mode` or environment variable `MODE`:

| Mode | HTTP Port | gRPC Port (9001) | Reverse Proxy `/mcp/*` | ext_authz (gRPC + HTTP Check) | Use Case |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`proxy`** *(Default)* | 8080 | Disabled | Enabled (`TARGET_MCP_URL`) | Disabled | Standalone or Kubernetes Sidecar without Envoy |
| **`extauthz`** | 8081 | Enabled | Disabled | Enabled | Deployment behind Envoy Gateway or Ingress |
| **`all`** | 8080 | Enabled | Enabled (`TARGET_MCP_URL`) | Enabled | Hybrid / all-in-one local dev & versatile setups |

Key capabilities:
1. **MCP Dynamic OAuth Discovery (RFC 9728 & RFC 8414)**:
   - `GET /.well-known/oauth-protected-resource`: Provides protected resource metadata per RFC 9728 so MCP clients automatically discover the Authorization Server.
   - `GET /.well-known/oauth-authorization-server`: Provides `authorization_endpoint`, `token_endpoint`, and supports PKCE `S256`. Advertises only the public-client auth method `none`, plus `registration_endpoint` and `client_id_metadata_document_supported` depending on the enabled client protocols (see item 3).
2. **OAuth 2.1 PKCE Authorization Code Flow**:
   - `GET /mcp/auth/login`: Triggers browser authentication via Grafana Generic OAuth (`/login/generic_oauth?redirect=/mcp/auth/callback`). Enforces PKCE `S256` per RFC 9700. Prevents Open Redirect by validating `redirect_uri` against the client's redirect policy: loopback interfaces only (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) by default, and `https` only for redirect URIs declared on a static registry entry. URI fragments are always rejected. Sets browser cookie `mcp_auth_state` (SameSite=Lax, HttpOnly) to completely eliminate OAuth Login CSRF.
   - `GET /mcp/auth/callback`: Validates the `mcp_auth_state` cookie, captures the `grafana_session` cookie from Grafana's response, verifies identity via `/api/user` (strictly rejecting forged sessions), issues a single-use authorization code `mcp_code_...` encrypted and stored in Redis with a 5-minute TTL, re-checks the original `redirect_uri` against the client's redirect policy, then redirects back to the client.
   - `POST /mcp/auth/token`: Validates authorization code and `code_verifier` using constant-time comparison (`subtle.ConstantTimeCompare`), strictly verifies exact `redirect_uri` match per RFC 6749 Section 4.1.3, verifies `client_id` match when provided, and issues JSON `mcp_access_token` and `mcp_refresh_token` pairs with a `Cache-Control: no-store` header. Supports `grant_type=refresh_token` flow with atomic token rotation and proactive Grafana session liveness checks. Per RFC 6749 Section 5.2, an unknown, expired or already used refresh token, and a refresh token whose Grafana session has expired or was revoked, are rejected with HTTP 400 `invalid_grant`, which tells the client to start a new authorization flow.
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
Uses the official 100% stock Grafana Labs container image (`grafana/mcp-grafana:latest`). Leverages built-in capabilities in `mcp-grafana`'s Go codebase:
```bash
GRAFANA_URL=http://grafana:3000
GRAFANA_FORWARD_HEADERS=Cookie
```
`mcp-grafana` automatically recognizes the `grafana_session` cookie forwarded by Envoy and passes it unaltered to the Grafana API.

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

In this architecture, Envoy handles edge routing, Grafana web traffic bypasses auth, and MCP calls are protected via Envoy gRPC `ext_authz`:

```bash
cd deploy
docker compose up -d
```

Service Ports:
* **`:8080`**: Unified Envoy Gateway Ingress port (serving both Grafana Web and MCP).
* **`127.0.0.1:9901`**: Envoy Admin (listening strictly on localhost/loopback).

### 3.3. Running Architecture B: Direct Sidecar Proxy (`MODE=proxy`)

In this architecture, `grafana-mcp-oauth` runs as a lightweight direct reverse proxy sidecar fronting stock `mcp-grafana` without requiring Envoy:

```bash
cd deploy
docker compose -f docker-compose.sidecar.yml up -d
```

Service Ports:
* **`:8080`**: Front-door Proxy port for Coding Agents.

### 3.4. Production Kubernetes Deployment (Helm Chart)

For production deployments on a standard Kubernetes system, use the official Helm chart:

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

Features include dual-container sidecar architecture with strict loopback isolation (`127.0.0.1`), Kubernetes Gateway API (`HTTPRoute` v1) and Ingress support, official Linux Foundation Valkey session store with mTLS, restrictive NetworkPolicies, and hardened security contexts. See the [Helm Chart Documentation](charts/grafana-mcp/README.md) for complete details.

---

## 4. Client Configuration Guide (Fully Automated - Zero Token Entry)

Users **only need to enter the URL** into the MCP client configuration file.

### For Cursor (`.cursor/mcp.json`):
```json
{
  "mcpServers": {
    "grafana-remote": {
      "url": "http://<gateway-host>:8080/mcp/sse"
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
      "args": ["-y", "@modelcontextprotocol/server-sse", "http://<gateway-host>:8080/mcp/sse"]
    }
  }
}
```

### Automated Flow:
1. When the Agent first connects to `http://<gateway-host>:8080/mcp/sse`, the Gateway returns `401` along with `resource_metadata` discovery hints.
2. The Agent automatically fetches `/.well-known/oauth-protected-resource` and launches a temporary local web server on the developer's machine.
3. The default web browser automatically opens the Grafana SSO login page.
4. Upon successful authentication, the browser redirects the authorization code back to the local Agent.
5. The Agent automatically exchanges the code for tokens and persists them securely on your local machine.
6. All Prometheus/Loki queries from the Agent immediately execute with your exact user authorization and claims!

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
- [x] **`pkg/extauthz`**: Verifies gRPC Check requests, verifies RFC 9728 challenge headers on missing tokens, extracts Bearer tokens, strips Authorization headers, and injects `Cookie: grafana_session=...`.
- [x] **`test/e2e_test.go`**: Simulates the complete End-to-End flow: Web User, Coding Agent automated MCP OAuth Discovery, Envoy Gateway, `mcp-grafana`, CIMD enforcement, and Grafana Datasource OAuth Passthru.

## License

This project is licensed under the Apache 2.0 License - see the [LICENSE](LICENSE) file for details.
