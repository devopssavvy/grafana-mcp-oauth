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
  --set ingress.enabled=true \
  --set ingress.hosts[0].host="mcp.company.com" \
  --set hpa.enabled=true > /dev/null

echo "  [3d] Scenario D: Gateway API HTTPRoute Enabled & Loopback Isolation"
RENDERED_GW=$(helm template test-gateway "${CHART_DIR}" \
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
