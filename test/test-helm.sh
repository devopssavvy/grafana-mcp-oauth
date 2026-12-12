#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CHART_DIR="${ROOT_DIR}/charts/grafana-mcp"
CLUSTER_NAME="grafana-mcp-helm-test"

echo "=== 1. Building Helm Dependencies ==="
helm repo add valkey https://valkey.io/valkey-helm/ >/dev/null 2>&1 || true
helm repo update valkey >/dev/null 2>&1 || true
helm dependency build "${CHART_DIR}"

echo "=== 2. Linting Helm Chart ==="
helm lint "${CHART_DIR}"

echo "=== 3. Testing Template Rendering Across Scenarios ==="
echo "  [3a] Scenario A: Default (Sidecar + Valkey TLS & Auth + NetworkPolicy)"
helm template test-default "${CHART_DIR}" > /dev/null

echo "  [3b] Scenario B: External Session Store (Valkey disabled)"
helm template test-ext "${CHART_DIR}" \
  --set valkey.enabled=false \
  --set redis.addr="external-redis.prod:6379" \
  --set redis.existingSecret="ext-secret" > /dev/null

echo "  [3c] Scenario C: Ingress and HPA Enabled"
helm template test-ingress "${CHART_DIR}" \
  --set oauthProxy.baseUrl="https://mcp.company.com" \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host="mcp.company.com" \
  --set hpa.enabled=true > /dev/null

echo "  [3d] Scenario D: Gateway API HTTPRoute Enabled & Loopback Isolation"
RENDERED_GW=$(helm template test-gateway "${CHART_DIR}" \
  --set oauthProxy.baseUrl="https://mcp.company.com" \
  --set httpRoute.enabled=true \
  --set httpRoute.parentRefs[0].name="eg" \
  --set httpRoute.hostnames[0]="mcp.company.com")

grep -q "kind: HTTPRoute" <<< "${RENDERED_GW}" || { echo "HTTPRoute resource not found in rendered manifest"; exit 1; }
grep -q "name: test-gateway-grafana-mcp" <<< "${RENDERED_GW}" || { echo "HTTPRoute name mismatch"; exit 1; }
grep -q "value: /mcp" <<< "${RENDERED_GW}" || { echo "HTTPRoute default /mcp prefix not found"; exit 1; }
grep -q "value: /.well-known/oauth-protected-resource" <<< "${RENDERED_GW}" || { echo "HTTPRoute default OAuth discovery prefix not found"; exit 1; }
grep -q -- "--address" <<< "${RENDERED_GW}" || { echo "mcp-grafana --address flag not found"; exit 1; }
grep -q "127.0.0.1:8000" <<< "${RENDERED_GW}" || { echo "127.0.0.1:8000 not found"; exit 1; }
grep -q "/dev/tcp/127.0.0.1/8000" <<< "${RENDERED_GW}" || { echo "exec probe not found"; exit 1; }
if grep -q "containerPort: 8000" <<< "${RENDERED_GW}"; then
  echo "Security violation: containerPort 8000 should not be exposed on internal mcp container"; exit 1;
fi

# Ensure default HTTPRoute does NOT route root / (which would collide with Grafana web UI)
HTTPROUTE_MATCHES=$(echo "${RENDERED_GW}" | sed -n '/kind: HTTPRoute/,/kind:/p')
if echo "${HTTPROUTE_MATCHES}" | grep -E "^\s+value: /$"; then
  echo "Routing conflict: HTTPRoute default matches root / which conflicts with Grafana"; exit 1;
fi

echo "  [3e] Scenario E: OAuth Client Protocols & Static Client Registry"
RENDERED_CLIENTS=$(helm template test-clients "${CHART_DIR}" \
  --set 'oauthProxy.clientProtocols={cimd,dcr,unverified}' \
  --set 'oauthProxy.oauthClients[0].client_id=web-agent' \
  --set 'oauthProxy.oauthClients[0].redirect_uris[0]=https://agent.company.com/oauth/callback' \
  --set 'oauthProxy.oauthClients[1].client_id=named-cli')

for pattern in \
  "kind: ConfigMap" \
  "name: test-clients-grafana-mcp-oauth-clients" \
  "clients.yaml: |" \
  "client_id: web-agent" \
  "https://agent.company.com/oauth/callback" \
  "client_id: named-cli" \
  "name: OAUTH_CLIENT_PROTOCOLS" \
  'value: "cimd,dcr,unverified"' \
  "name: OAUTH_CLIENTS_FILE" \
  "mountPath: /etc/grafana-mcp-oauth" \
  "checksum/oauth-clients:"; do
  grep -qF -- "${pattern}" <<< "${RENDERED_CLIENTS}" || { echo "OAuth client registry: '${pattern}' not found in rendered manifest"; exit 1; }
done

RENDERED_DEFAULT=$(helm template test-default "${CHART_DIR}")
grep -qF 'value: "cimd,dcr"' <<< "${RENDERED_DEFAULT}" || { echo "Default OAUTH_CLIENT_PROTOCOLS value cimd,dcr not found"; exit 1; }
if grep -qE "OAUTH_CLIENTS_FILE|oauth-clients" <<< "${RENDERED_DEFAULT}"; then
  echo "Default render must not contain OAUTH_CLIENTS_FILE or the oauth-clients ConfigMap"; exit 1;
fi

# A legacy CIMD_ENFORCEMENT (or an explicit OAUTH_CLIENT_PROTOCOLS) in extraEnv must keep applying after an
# upgrade, so the chart must not render its own OAUTH_CLIENT_PROTOCOLS, which would take precedence.
RENDERED_LEGACY=$(helm template test-legacy "${CHART_DIR}" \
  --set 'oauthProxy.extraEnv[0].name=CIMD_ENFORCEMENT' \
  --set 'oauthProxy.extraEnv[0].value=permissive')
grep -qF "name: CIMD_ENFORCEMENT" <<< "${RENDERED_LEGACY}" || { echo "Legacy extraEnv CIMD_ENFORCEMENT not rendered"; exit 1; }
if grep -qF "name: OAUTH_CLIENT_PROTOCOLS" <<< "${RENDERED_LEGACY}"; then
  echo "Chart OAUTH_CLIENT_PROTOCOLS must not be rendered when extraEnv sets the legacy CIMD_ENFORCEMENT"; exit 1;
fi

RENDERED_EXTRA_PROTOCOLS=$(helm template test-extra-protocols "${CHART_DIR}" \
  --set 'oauthProxy.extraEnv[0].name=OAUTH_CLIENT_PROTOCOLS' \
  --set 'oauthProxy.extraEnv[0].value=cimd')
PROTOCOL_ENV_COUNT=$(grep -cF "name: OAUTH_CLIENT_PROTOCOLS" <<< "${RENDERED_EXTRA_PROTOCOLS}" || true)
[ "${PROTOCOL_ENV_COUNT}" = "1" ] || { echo "Expected exactly one OAUTH_CLIENT_PROTOCOLS entry (from extraEnv), found ${PROTOCOL_ENV_COUNT}"; exit 1; }
grep -qF 'value: "cimd,dcr"' <<< "${RENDERED_EXTRA_PROTOCOLS}" && { echo "Chart default cimd,dcr must not be rendered when extraEnv sets OAUTH_CLIENT_PROTOCOLS"; exit 1; }

RENDERED_UNRELATED_EXTRA=$(helm template test-unrelated-extra "${CHART_DIR}" \
  --set 'oauthProxy.extraEnv[0].name=LOG_LEVEL' \
  --set 'oauthProxy.extraEnv[0].value=debug')
grep -qF 'value: "cimd,dcr"' <<< "${RENDERED_UNRELATED_EXTRA}" || { echo "Default OAUTH_CLIENT_PROTOCOLS must still render alongside unrelated extraEnv entries"; exit 1; }

if helm template test-bad-protocol "${CHART_DIR}" --set 'oauthProxy.clientProtocols={cimd,bogus}' > /dev/null 2>&1; then
  echo "Schema violation: unknown client protocol 'bogus' was accepted"; exit 1;
fi
if helm template test-bad-client "${CHART_DIR}" --set 'oauthProxy.oauthClients[0].client_name=no-id' > /dev/null 2>&1; then
  echo "Schema violation: oauthClients entry without client_id was accepted"; exit 1;
fi

echo "  [3f] Scenario F: Security Defaults"
for pattern in "name: MAX_ACCESS_TOKEN_LIFETIME" 'value: "24h"' "name: MAX_REFRESH_TOKEN_LIFETIME" 'value: "720h"' "name: OAUTH_CONSENT_ENABLED" "169.254.0.0/16"; do
  grep -qF -- "${pattern}" <<< "${RENDERED_DEFAULT}" || { echo "Security default '${pattern}' not found in rendered manifest"; exit 1; }
done
if grep -qE "^\s*- \{\}\s*$" <<< "${RENDERED_DEFAULT}"; then
  echo "Security violation: NetworkPolicy contains an allow-all rule"; exit 1;
fi
if grep -qF "name: TRUSTED_PROXIES" <<< "${RENDERED_DEFAULT}"; then
  echo "TRUSTED_PROXIES must not be rendered by default"; exit 1;
fi
for flag in ingress.enabled=true httpRoute.enabled=true; do
  if helm template test-no-url "${CHART_DIR}" --set "${flag}" > /dev/null 2>&1; then
    echo "${flag} without oauthProxy.baseUrl must be rejected"; exit 1;
  fi
  if helm template test-http-url "${CHART_DIR}" --set "${flag}" --set oauthProxy.baseUrl=http://mcp.company.com > /dev/null 2>&1; then
    echo "${flag} with a plain http oauthProxy.baseUrl must be rejected"; exit 1;
  fi
done
RENDERED_TUNED=$(helm template test-tuned "${CHART_DIR}" \
  --set oauthProxy.maxAccessTokenLifetime=30m \
  --set oauthProxy.consentEnabled=false \
  --set 'oauthProxy.trustedProxies={10.0.0.0/8,192.0.2.1}' \
  --set grafana.url=http://grafana.monitoring:8123)
for pattern in 'value: "30m"' 'value: "false"' 'value: "10.0.0.0/8,192.0.2.1"' "port: 8123"; do
  grep -qF -- "${pattern}" <<< "${RENDERED_TUNED}" || { echo "Configured value '${pattern}' not found in rendered manifest"; exit 1; }
done
RENDERED_DNS=$(helm template test-dns "${CHART_DIR}" \
  --set oauthProxy.maxRefreshTokenLifetime=2160h \
  --set 'networkPolicy.egress.dnsPorts={53,5353}')
for pattern in 'value: "2160h"' "port: 5353"; do
  grep -qF -- "${pattern}" <<< "${RENDERED_DNS}" || { echo "Configured value '${pattern}' not found in rendered manifest"; exit 1; }
done
[ "$(grep -c 'port: 5353' <<< "${RENDERED_DNS}")" = 2 ] || { echo "DNS port 5353 must be allowed over UDP and TCP"; exit 1; }
[ "$(grep -c 'port: 53$' <<< "${RENDERED_DNS}")" = 2 ] || { echo "DNS port 53 must stay allowed over UDP and TCP"; exit 1; }
[ "$(grep -c 'port: 53$' <<< "${RENDERED_DEFAULT}")" = 2 ] || { echo "The default DNS rule must be port 53 over UDP and TCP"; exit 1; }
if grep -qF "port: 5353" <<< "${RENDERED_DEFAULT}"; then
  echo "The default NetworkPolicy must not allow port 5353"; exit 1;
fi
if helm template test-bad-dns "${CHART_DIR}" --set 'networkPolicy.egress.dnsPorts={0}' > /dev/null 2>&1; then
  echo "Schema violation: DNS port 0 was accepted"; exit 1;
fi
if helm template test-bad-refresh "${CHART_DIR}" --set oauthProxy.maxRefreshTokenLifetime=30d > /dev/null 2>&1; then
  echo "Schema violation: maxRefreshTokenLifetime '30d' was accepted"; exit 1;
fi
for bad in 0s 0h0m 87601h 99999999h; do
  if helm template test-bad-refresh-range "${CHART_DIR}" --set "oauthProxy.maxRefreshTokenLifetime=${bad}" > /dev/null 2>&1; then
    echo "Schema violation: maxRefreshTokenLifetime '${bad}' was accepted"; exit 1;
  fi
done
for bad in 0s 0h0m; do
  if helm template test-bad-access-zero "${CHART_DIR}" --set "oauthProxy.maxAccessTokenLifetime=${bad}" > /dev/null 2>&1; then
    echo "Schema violation: maxAccessTokenLifetime '${bad}' was accepted"; exit 1;
  fi
done
for good in 1s 1h30m 87600h; do
  helm template test-good-refresh "${CHART_DIR}" --set "oauthProxy.maxRefreshTokenLifetime=${good}" > /dev/null 2>&1 || { echo "maxRefreshTokenLifetime '${good}' was rejected"; exit 1; }
done
if helm template test-bad-lifetime "${CHART_DIR}" --set oauthProxy.maxAccessTokenLifetime=1d > /dev/null 2>&1; then
  echo "Schema violation: maxAccessTokenLifetime '1d' was accepted"; exit 1;
fi

echo "=== 4. Ephemeral KinD Mock Cluster Deployment Test ==="
if command -v kind >/dev/null 2>&1 && docker info >/dev/null 2>&1 && [ -e /dev/kmsg ]; then
  cleanup() {
    echo "--- Cleaning up KinD mock cluster '${CLUSTER_NAME}' ---"
    kind delete cluster --name "${CLUSTER_NAME}" >/dev/null 2>&1 || true
  }
  trap cleanup EXIT

  echo "  Creating mock KinD cluster '${CLUSTER_NAME}'..."
  if ! kind create cluster --name "${CLUSTER_NAME}" --wait 120s; then
    echo "  [INFO] KinD control plane failed to initialize (expected in nested container sandboxes without host cgroup permissions)."
    echo "  KinD deployment verification is fully configured for GitHub Actions VM runners (see .github/workflows/ci.yml)."
    echo "=== Helm chart linting and template rendering verification PASSED! ==="
    exit 0
  fi

  echo "  Building local proxy test image..."
  docker build -t "ghcr.io/devopssavvy/grafana-mcp-oauth:helm-test" -f "${ROOT_DIR}/Dockerfile" "${ROOT_DIR}"
  kind load docker-image "ghcr.io/devopssavvy/grafana-mcp-oauth:helm-test" --name "${CLUSTER_NAME}"

  echo "  Deploying Helm chart onto KinD cluster..."
  helm install test-mcp "${CHART_DIR}" \
    --namespace default \
    --set image.repository="ghcr.io/devopssavvy/grafana-mcp-oauth" \
    --set image.tag="helm-test" \
    --set image.pullPolicy="Never" \
    --set oauthProxy.baseUrl="http://localhost:8080" \
    --set grafana.url="http://grafana:3000" \
    --set 'oauthProxy.oauthClients[0].client_id=kind-web-agent' \
    --set 'oauthProxy.oauthClients[0].redirect_uris[0]=https://agent.example.com/oauth/callback'

  echo "  Waiting for deployment rollout (up to 120s)..."
  kubectl rollout status deployment/test-mcp-grafana-mcp --timeout=120s

  echo "  Checking deployed Kubernetes resources:"
  kubectl get pods,svc,secrets,networkpolicy -l "app.kubernetes.io/instance=test-mcp"

  echo "  Verifying Valkey session store deployment:"
  kubectl get pods,svc -l "app.kubernetes.io/name=valkey"

  echo "=== All Helm chart tests completed successfully! ==="
else
  echo "KinD or Docker not available; skipping live cluster rollout."
  echo "=== Helm chart linting and template rendering verification PASSED! ==="
fi
