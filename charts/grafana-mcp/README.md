# Grafana MCP Helm Chart (with OAuth 2.1 Sidecar Proxy)

[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/grafana-mcp)](https://artifacthub.io)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Production-grade Helm chart deploying the **Grafana Model Context Protocol (MCP) Server** with **`grafana-mcp-oauth`** running as an authenticated reverse proxy sidecar and a hardened **Valkey** session store (zero Bitnami dependencies).

Enables AI coding agents (**Cursor, Claude Desktop, Antigravity**) to connect remotely to Grafana MCP via **RFC 9728 & RFC 8414 OAuth 2.1 discovery** while preserving Grafana's native **Datasource OAuth Token Passthrough** (`oauth_pass_thru=true`).

---

## 1. Architectural Overview

```mermaid
flowchart TD
    subgraph Clients["Client Tier"]
        Agent["AI Coding Agent (Cursor / Claude / Antigravity)"]
    end

    subgraph K8s["Kubernetes Cluster"]
        Ingress["Ingress (mcp.company.com)"]
        Service["Service: grafana-mcp (:80 -> :8080)"]

        subgraph Pod["Pod: grafana-mcp-* (Architecture B: Sidecar Proxy)"]
            Proxy["Container 1: mcp-oauth-proxy (:8080)<br/>- Front Gateway & Authenticated Reverse Proxy<br/>- RFC 9728 & RFC 8414 Discovery & PKCE Login<br/>- Zero-Knowledge RFC 5869 Key Derivation<br/>- Resolves Bearer Token to grafana_session"]
            StockMCP["Container 2: stock-mcp-grafana (:8000)<br/>- args: --transport streamable-http --endpoint-path /mcp<br/>- GRAFANA_FORWARD_HEADERS=Cookie"]
        end

        subgraph Storage["Session Store Tier (Zero Bitnami)"]
            ValkeyPod["Valkey Subchart Pod (:6379)<br/>- TLS Encryption in-transit<br/>- Password Authentication (ACL)<br/>- Restrictive NetworkPolicy"]
            ExternalStore["External Valkey / Dragonfly / Redis"]
        end

        Grafana["Grafana Server (:3000)<br/>(Datasources with oauth_pass_thru=true)"]
    end

    Agent -->|"1. OAuth Discovery & PKCE /mcp/auth/*"| Ingress
    Ingress --> Service
    Service -->|"Port 8080"| Proxy
    Proxy <-->|"2. Store/Lookup Sessions (TLS + Auth)"| ValkeyPod
    Proxy -.->|"Optional External Fallback"| ExternalStore
    Proxy -->|"3. Reverse Proxy (:8000) with Cookie"| StockMCP
    StockMCP -->|"4. Forward with grafana_session Cookie"| Grafana
```

---

## 2. Key Features

- **Co-Located Sidecar:** Automatically provisions `mcp-oauth-proxy` (:8080) and unmodified `grafana/mcp-grafana` (:8000) within the same Pod. Localhost proxying incurs zero cluster network hop latency.
- **Zero-Manual-Input Client Experience:** Users simply input the MCP endpoint URL into their coding agent. Discovery, authorization URL negotiation, and token issuance occur automatically via browser PKCE login.
- **Zero-Knowledge RFC 5869 Security:** In-session Grafana tokens are encrypted using client-derived keys without requiring a cluster-wide master encryption secret or multi-pod secret synchronization.
- **Hardened Valkey Session Store (Zero Bitnami):** Bundles the official Linux Foundation [Valkey Helm chart](https://valkey.io/valkey-helm/) with mutual TLS (mTLS), password authentication, and fine-grained Kubernetes `NetworkPolicy` isolating Valkey port 6379 strictly to the proxy pods.
- **Production Kubernetes Primitives:** Complete templates for Ingress, ServiceAccount, HPA, PodDisruptionBudget, ServiceMonitor, and strict Pod Security Standards (`runAsNonRoot: true`, `drop: [ALL]`, `readOnlyRootFilesystem: true`).

---

## 3. Installation

### Quick Start (Bundled Valkey)

To deploy with in-cluster secure Valkey session storage:

```bash
# Add Valkey repository
helm repo add valkey https://valkey.io/valkey-helm/
helm repo update

# Build chart dependencies
helm dependency build charts/grafana-mcp

# Deploy chart
helm install grafana-mcp charts/grafana-mcp \
  --set oauthProxy.baseUrl="https://mcp.company.com" \
  --set grafana.url="http://grafana.monitoring.svc:3000" \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host="mcp.company.com"
```

### OCI Registry Deployment (Helm 4 / Helm 3.8+)

```bash
helm install grafana-mcp oci://ghcr.io/devopssavvy/charts/grafana-mcp \
  --version 0.2.1 \
  --set oauthProxy.baseUrl="https://mcp.company.com" \
  --set grafana.url="http://grafana.monitoring.svc:3000"
```

### Public URL

With `ingress.enabled` or `httpRoute.enabled`, `oauthProxy.baseUrl` is required and must start with `https://`: it is advertised to clients and decides whether the gateway's cookies are `Secure`. To serve plain HTTP anyway (testing only), set `COOKIE_SECURE` in `oauthProxy.extraEnv`.

### Upgrade notes

- Users see a consent page and click **Approve** before a client is authorized (`oauthProxy.consentEnabled`).
- Access tokens last at most `oauthProxy.maxAccessTokenLifetime` (24 hours); clients then use their refresh token.
- A release published through Ingress or HTTPRoute without an `https://` `oauthProxy.baseUrl` now fails to render.
- A login that keeps refreshing now ends after `oauthProxy.maxRefreshTokenLifetime` (30 days) from the login; the client then starts a new authorization. Raise the value to keep logins longer. Logins that exist at the upgrade start their 30 days at their first refresh. A rollback, or a rolling upgrade in which an old replica refreshes a token, starts that login's 30 days again, because the old release does not keep the start time. The value is a Go duration from `1s` to `87600h`; the chart rejects zero and values above that.
- The NetworkPolicy no longer allows all egress from the gateway pods. It allows DNS, Valkey, the other replicas (only with `oauthProxy.peerForwarding.enabled`) and the TCP ports in `networkPolicy.egress.ports`, plus the ports of `grafana.url` and of an external `redis.addr`. If Grafana's pods listen on a port other than its Service port, add that port. Use `networkPolicy.egress.extraRules` for anything else.
- The DNS rule allows the ports in `networkPolicy.egress.dnsPorts` (default `[53]`, UDP and TCP, any destination). NetworkPolicy matches the port the DNS pods listen on, so a cluster that uses another port lists it too. OpenShift's `dns-default` pods listen on 5353:

  ```yaml
  networkPolicy:
    egress:
      dnsPorts: [53, 5353]
  ```

  Anything else uncommon in your cluster (an extra namespace, a proxy, another service) goes into `networkPolicy.egress.extraRules`, which takes ordinary `NetworkPolicyEgressRule` objects. The chart has no per-distribution presets.
- In proxy mode `GET /mcp` is forwarded to the upstream's `/mcp` unchanged. An SSE-only upstream (`mcpGrafana.transport: sse`) answers `404` and the gateway then retries on `/mcp/sse`, so that upstream sees one extra request per `GET /mcp`.
- Set `oauthProxy.trustedProxies` to the addresses of your ingress, otherwise all users share one rate limit.
- Peer forwarding between replicas is off (`oauthProxy.peerForwarding.enabled`). Enable it, or use sticky routing on the MCP session ID, if you run several replicas with `mcpGrafana.transport: sse`; stock Streamable HTTP needs neither. The bearer token of a forwarded request travels over the scheme of `oauthProxy.instanceUrl`, plain HTTP by default.
- With `FORCE_DEDICATED_SESSION` (the default), a login in a browser without a restorable Grafana session leaves that browser signed out of Grafana. See [Grafana Session Modes](../../README.md#27-grafana-session-modes).

The gateway's behavior and its other environment variables are described in the [project README](../../README.md#25-security-behavior-and-settings). Running several `replicas` is covered in [Multi-replica Operation and Peer Forwarding](../../README.md#26-multi-replica-operation-and-peer-forwarding).

---

## 4. Configuration Examples

### Example A: External Valkey / Dragonfly / Redis

If you already operate an external Redis/Valkey cluster:

```yaml
valkey:
  enabled: false

redis:
  addr: "dragonfly.monitoring.svc.cluster.local:6379"
  existingSecret: "my-redis-secret"
  passwordKey: "redis-password"
  tls:
    enabled: true
    existingSecret: "my-redis-tls"

grafana:
  url: "http://grafana.monitoring.svc:3000"

oauthProxy:
  baseUrl: "https://mcp.mycompany.com"
```

### Example B: Custom Ingress with cert-manager TLS

```yaml
ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: mcp.company.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: mcp-tls-cert
      hosts:
        - mcp.company.com
```

### Example C: Kubernetes Gateway API (HTTPRoute)

Deploy with Kubernetes Gateway API (`gateway.networking.k8s.io/v1`) using Envoy Gateway, Cilium, or Istio.
By default, the HTTPRoute only intercepts MCP-specific prefixes (`/mcp` and RFC 9728 discovery endpoints), allowing Grafana web routes (`/`) to operate concurrently on the same Gateway without conflicts:

```yaml
httpRoute:
  enabled: true
  parentRefs:
    - name: eg
      namespace: default
      sectionName: http
  hostnames:
    - mcp.company.com
  # pathPrefixes defaults to:
  # - /mcp
  # - /.well-known/oauth-protected-resource
  # - /.well-known/oauth-authorization-server
```

### Example D: OAuth Client Registration (CIMD, DCR and static registry)

`oauthProxy.clientProtocols` selects how MCP clients identify themselves and renders `OAUTH_CLIENT_PROTOCOLS`:
`cimd` (Client ID Metadata Documents), `dcr` (stateless RFC 7591 `POST /mcp/auth/register`) and `unverified`
(accept unknown or empty client IDs). The default is `[cimd, dcr]`. Setting `[]` omits the variable, so the
binary default applies.

**Upgrade note:** the chart does not render its own `OAUTH_CLIENT_PROTOCOLS` when `oauthProxy.extraEnv` already
contains an entry named `OAUTH_CLIENT_PROTOCOLS` or the legacy `CIMD_ENFORCEMENT`. A release that set
`CIMD_ENFORCEMENT` through `extraEnv` therefore keeps its behaviour after `helm upgrade` without further changes;
migrating it to `clientProtocols` is recommended because `CIMD_ENFORCEMENT` is deprecated.

With `dcr` enabled, `/register` resolves requests against a static registry. The loopback client `grafana-mcp-cli`
is always implicit; list additional clients under `oauthProxy.oauthClients`:

```yaml
oauthProxy:
  clientProtocols: [cimd, dcr]
  oauthClients:
    - client_id: web-agent
      client_name: Web Agent
      redirect_uris:
        - https://agent.company.com/oauth/callback
    # No redirect_uris: any loopback redirect is allowed (manually configured clients only).
    # Omit the key for this policy; an explicit empty list makes the gateway refuse to start.
    - client_id: named-cli
```

The list is rendered to the ConfigMap `<fullname>-oauth-clients` (key `clients.yaml`), mounted read-only at
`/etc/grafana-mcp-oauth/clients.yaml` and exposed as `OAUTH_CLIENTS_FILE`. A `checksum/oauth-clients` pod
annotation rolls the pods whenever the registry changes, and the gateway refuses to start on an invalid file.

---

## 5. Values Reference

| Parameter | Description | Default |
|-----------|-------------|---------|
| `replicas` | Number of MCP Pod replicas | `1` |
| `image.repository` | Image repository for `mcp-oauth-proxy` | `ghcr.io/devopssavvy/grafana-mcp-oauth` |
| `image.tag` | Image tag for `mcp-oauth-proxy` (defaults to `.Chart.AppVersion`) | `""` |
| `image.pullPolicy` | Image pull policy | `IfNotPresent` |
| `oauthProxy.baseUrl` | Public MCP endpoint URL for OAuth discovery. Required, with `https://`, when `ingress.enabled` or `httpRoute.enabled` is true | `""` |
| `oauthProxy.maxAccessTokenLifetime` | Longest lifetime of an access token (Go duration), rendered as `MAX_ACCESS_TOKEN_LIFETIME` | `"24h"` |
| `oauthProxy.maxRefreshTokenLifetime` | Longest a login can keep refreshing, counted from the login (Go duration), rendered as `MAX_REFRESH_TOKEN_LIFETIME` | `"720h"` |
| `oauthProxy.consentEnabled` | Show the consent page before a client is authorized (`OAUTH_CONSENT_ENABLED`) | `true` |
| `oauthProxy.peerForwarding.enabled` | Let replicas replay a request to the replica that owns its MCP session (`PEER_FORWARDING_ENABLED`) | `false` |
| `oauthProxy.trustedProxies` | Addresses or CIDRs of the proxies in front of the gateway (`TRUSTED_PROXIES`) | `[]` |
| `oauthProxy.grafanaPublicUrl` | Public browser login URL for Grafana | `""` |
| `oauthProxy.masterSecret` | Optional static encryption secret (minimum 16 bytes). Omit for zero-knowledge mode | `""` |
| `oauthProxy.clientProtocols` | Accepted client protocols (`cimd`, `dcr`, `unverified`), rendered as `OAUTH_CLIENT_PROTOCOLS`. `[]` omits the variable, and so does an `extraEnv` entry named `OAUTH_CLIENT_PROTOCOLS` or `CIMD_ENFORCEMENT` | `["cimd", "dcr"]` |
| `oauthProxy.oauthClients` | Static DCR client registry (`client_id`, optional `client_name`, `redirect_uris`), mounted as `OAUTH_CLIENTS_FILE`. `grafana-mcp-cli` is implicit | `[]` |
| `mcpGrafana.image.repository` | Image repository for stock `mcp-grafana` | `grafana/mcp-grafana` |
| `mcpGrafana.image.tag` | Image tag for stock `mcp-grafana`, optionally with a digest | `"2.3.0@sha256:c27248b5..."` |
| `mcpGrafana.transport` | `streamable-http`, or `sse`, which does not forward the session cookie of message requests | `"streamable-http"` |
| `mcpGrafana.listenAddress` | Internal listen address strictly bound to loopback | `"127.0.0.1:8000"` |
| `mcpGrafana.disableWrite` | Disable write operations to Grafana | `false` |
| `mcpGrafana.disabledCategories` | Categories to disable (e.g. `[oncall, incident]`) | `[]` |
| `grafana.url` | Internal Grafana endpoint reachable by the pod | `"http://grafana:3000"` |
| `valkey.enabled` | Enable official bundled Valkey subchart (zero Bitnami) | `true` |
| `valkey.topology` | Valkey deployment topology (`standalone`, `replication`, `sentinel`) | `standalone` |
| `valkey.auth.enabled` | Enable Valkey password authentication | `true` |
| `valkey.tls.enabled` | Enable in-transit TLS / mTLS encryption for Valkey | `true` |
| `redis.tls.existingSecret` | Secret with mTLS certs (`ca.crt`, `client.crt`, `client.key`). Auto-generated if omitted | `""` |
| `networkPolicy.enabled` | Restrict Valkey ingress to the proxy pods, and the proxy pods' egress | `true` |
| `networkPolicy.egress.ports` | TCP ports the proxy pods may reach (link-local addresses are always excluded) | `[80, 443, 3000, 8443]` |
| `networkPolicy.egress.dnsPorts` | Ports DNS is allowed on, over UDP and TCP, to any destination | `[53]` |
| `networkPolicy.egress.extraRules` | Additional egress rules (`NetworkPolicyEgressRule` objects) | `[]` |
| `service.type` | Kubernetes Service type | `ClusterIP` |
| `service.port` | External service port mapping to proxy `:8080` | `80` |
| `ingress.enabled` | Enable Kubernetes Ingress resource | `false` |
| `httpRoute.enabled` | Enable Kubernetes Gateway API HTTPRoute resource (v1) | `false` |
| `httpRoute.parentRefs` | Gateway parent references for HTTPRoute attachment | `[{"name": "eg"}]` |
| `httpRoute.hostnames` | Hostnames matched by this HTTPRoute | `["mcp.company.com"]` |
| `httpRoute.pathPrefixes` | Specific path prefixes directed to MCP (avoids conflict with Grafana root `/`) | `["/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"]` |
| `httpRoute.rules` | Advanced custom routing rules (overrides `pathPrefixes` if specified) | `[]` |
| `serviceAccount.create` | Create dedicated ServiceAccount | `true` |
| `hpa.enabled` | Enable HorizontalPodAutoscaler | `false` |
| `serviceMonitor.enabled` | Enable Prometheus Operator ServiceMonitor | `false` |

---

## 6. Release & Versioning Lifecycle

This chart follows a decoupled release model separating application containers from Helm packaging:

- **Application Releases (`v*` tags):** Pushing a tag like `v0.2.0` triggers `.github/workflows/release.yml` to build and publish the multi-arch Docker image `ghcr.io/devopssavvy/grafana-mcp-oauth:v0.2.0`.
- **Chart Releases (Automated on Merge):**
  1. Bump `version` (and optionally update `appVersion`) in `charts/grafana-mcp/Chart.yaml`.
  2. When merged into `main`, `.github/workflows/helm-release.yml` checks if the version is new, packages the chart, pushes it to `oci://ghcr.io/devopssavvy/charts/grafana-mcp:<version>`, and automatically tags the commit as `chart-v<version>`.
  3. If `version` in `Chart.yaml` was not changed, publishing is skipped, preventing registry collisions or chart downgrades.
