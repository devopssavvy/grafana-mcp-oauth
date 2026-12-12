#!/usr/bin/env python3
"""
test_dcr_registration_e2e.py - Live E2E test for RFC 7591 Dynamic Client Registration (DCR)
backed by the static client registry, against the multi-replica stack
(deploy/docker-compose.multi.yml: Envoy :8080, 2 proxy replicas, Redis, real Grafana).

The stack must run with OAUTH_CLIENT_PROTOCOLS=cimd,dcr,unverified and the registry
deploy/clients.multi.yaml (e2e-web-app with an https redirect URI, e2e-named-cli with
the loopback policy).

Verifies:
1. RFC 8414 metadata advertises registration_endpoint, client_id_metadata_document_supported
   and only the "none" client auth method.
2. POST /mcp/auth/register with loopback URIs resolves to the implicit grafana-mcp-cli client.
3. Confidential auth methods requested at registration are downgraded to "none" and no secret is issued.
4. POST /mcp/auth/register with the registered https URI resolves to e2e-web-app.
5. Unknown or mixed redirect URIs return 400 invalid_redirect_uri; malformed bodies return
   400 invalid_client_metadata.
6. Full flow with the DCR-returned client_id: Grafana login -> PKCE login -> callback -> token
   -> MCP tool call through Envoy -> refresh with the same client_id.
7. e2e-web-app https flow: login accepted, callback Location targets the registered https URI
   with code and state (never followed; the host is fake), token exchange succeeds.
8. Per-client redirect enforcement at login (400) with a positive control for e2e-named-cli.
The consent page names the client and redirect URI; submissions without its cookie or from
another origin are rejected.
9. e2e-named-cli manual login with a loopback redirect completes the token exchange.
10. Token exchange of a registry client's code with a mismatched client_id returns 400 invalid_grant.
"""

import sys
import json
import base64
import hashlib
import secrets
import urllib.parse
import requests

from e2e_common import CONSENT_TOKEN, approve_consent, grafana_admin_password

# Cookies are bound to localhost because GRAFANA_PUBLIC_URL=http://localhost:8080.
BASE = "http://localhost:8080"
MCP_ENDPOINT = f"{BASE}/mcp"
REGISTER_ENDPOINT = f"{BASE}/mcp/auth/register"
TOKEN_ENDPOINT = f"{BASE}/mcp/auth/token"
LOGIN_ENDPOINT = f"{BASE}/mcp/auth/login"
GRAFANA_LOGIN_PREFIX = f"{BASE}/login/generic_oauth"

DEFAULT_CLI_CLIENT_ID = "grafana-mcp-cli"
WEB_CLIENT_ID = "e2e-web-app"
WEB_REDIRECT_URI = "https://app.e2e.example/oauth/callback"
NAMED_CLI_CLIENT_ID = "e2e-named-cli"
OPAQUE_CLIENT_ID = "claude-direct-agent"

REGISTERED_LOOPBACK_URI = "http://127.0.0.1:53682/callback"
EXPECTED_GRANT_TYPES = ["authorization_code", "refresh_token"]
MAX_REDIRECT_HOPS = 10
TIMEOUT = 10


# ------------------------------------------------------------------------------
# Output helpers
# ------------------------------------------------------------------------------
def banner(title):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def passed(msg):
    print(f"[PASS] {msg}")


def fail(msg):
    print(f"[FAIL] {msg}")
    sys.exit(1)


def redact(value, keep=12):
    """Return a truncated preview of a secret value; never print tokens or codes in full."""
    if not value:
        return "<empty>"
    return f"{value[:keep]}... (len={len(value)})"


def safe_json(resp):
    try:
        return resp.json()
    except ValueError:
        return None


def describe(resp):
    """Short diagnostic for a failed response without dumping large bodies."""
    return f"HTTP {resp.status_code} {resp.text.strip()[:300]}"


# ------------------------------------------------------------------------------
# OAuth / MCP helpers (same mechanics as the existing live scripts)
# ------------------------------------------------------------------------------
def new_pkce():
    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).decode("utf-8").replace("=", "")
    return code_verifier, code_challenge


def login_grafana(username="admin", password=None):
    """Logs into Grafana via Envoy and returns a requests.Session holding grafana_session."""
    password = password or grafana_admin_password()
    s = requests.Session()
    resp = s.post(
        f"{BASE}/login",
        json={"user": username, "password": password},
        headers={"Content-Type": "application/json"},
        timeout=TIMEOUT,
    )
    if resp.status_code != 200:
        fail(f"Grafana login failed: {describe(resp)}")
    grafana_session = s.cookies.get("grafana_session")
    if not grafana_session:
        fail("Grafana login did not set the grafana_session cookie")
    print(f"Obtained Grafana session cookie: {redact(grafana_session, 8)}")
    return s


def build_login_url(client_id, redirect_uri, code_challenge, state):
    query = urllib.parse.urlencode({
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state,
    })
    return f"{LOGIN_ENDPOINT}?{query}"


def follow_login(session, url, redirect_uri):
    """Follows the login redirect chain manually and stops at the client redirect.

    Never fetches the client redirect target, so it works for loopback URIs without a
    local listener and for the unresolvable https://app.e2e.example host. Returns
    (code, state, first_status).
    """
    first_status = None
    current = url
    for hop in range(MAX_REDIRECT_HOPS):
        resp = session.get(current, allow_redirects=False, timeout=TIMEOUT)
        if first_status is None:
            first_status = resp.status_code
        if hop == 0:
            nxt = approve_consent(session, resp, TIMEOUT)
        elif resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
            nxt = urllib.parse.urljoin(current, resp.headers["Location"])
        else:
            fail(f"Login chain stopped at hop {hop} ({current.split('?')[0]}): {describe(resp)}")
        if nxt.startswith(redirect_uri):
            params = urllib.parse.parse_qs(urllib.parse.urlparse(nxt).query)
            code = params.get("code", [None])[0]
            state = params.get("state", [None])[0]
            if not code:
                fail(f"Client redirect {redirect_uri} carries no authorization code")
            return code, state, first_status
        current = nxt
    fail(f"Login chain exceeded {MAX_REDIRECT_HOPS} redirects without reaching {redirect_uri}")
    return None, None, None  # unreachable; fail() exits


def authorize(session, client_id, redirect_uri):
    """Runs PKCE login for client_id and returns (code, code_verifier, first_status)."""
    code_verifier, code_challenge = new_pkce()
    state = secrets.token_urlsafe(16)
    url = build_login_url(client_id, redirect_uri, code_challenge, state)
    code, returned_state, first_status = follow_login(session, url, redirect_uri)
    if returned_state != state:
        fail(f"Client redirect state mismatch for {client_id}: expected the state sent at login")
    print(f"Received authorization code for {client_id}: {redact(code)}")
    return code, code_verifier, first_status


def exchange_code(client_id, code, redirect_uri, code_verifier):
    return requests.post(
        TOKEN_ENDPOINT,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": code_verifier,
        },
        timeout=TIMEOUT,
    )


def require_tokens(resp, label):
    if resp.status_code != 200:
        fail(f"{label}: expected HTTP 200, got {describe(resp)}")
    data = safe_json(resp) or {}
    if not data.get("access_token"):
        fail(f"{label}: response has no access_token")
    print(f"{label}: access_token {redact(data['access_token'], 15)}, expires_in={data.get('expires_in')}s")
    return data


def parse_mcp_body(resp):
    """Parses a Streamable HTTP response that is either JSON or a single SSE data event."""
    if "text/event-stream" in resp.headers.get("Content-Type", ""):
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                try:
                    return json.loads(line[len("data:"):].strip())
                except ValueError:
                    continue
        return None
    return safe_json(resp)


def mcp_tool_call(access_token, label):
    """MCP initialize + tools/call user_info through Envoy; fails on any auth error."""
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "dcr-e2e", "version": "1.0.0"},
        },
    }
    init_resp = requests.post(MCP_ENDPOINT, json=init_payload, headers=headers, timeout=TIMEOUT)
    if init_resp.status_code != 200:
        fail(f"{label}: MCP initialize failed: {describe(init_resp)}")
    passed(f"{label}: MCP initialize HTTP 200")

    call_payload = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "user_info", "arguments": {}},
    }
    resp = requests.post(MCP_ENDPOINT, json=call_payload, headers=headers, timeout=TIMEOUT)
    if resp.status_code != 200:
        fail(f"{label}: tools/call user_info failed: {describe(resp)}")
    data = parse_mcp_body(resp)
    if not isinstance(data, dict):
        fail(f"{label}: tools/call user_info returned an unparseable body: {describe(resp)}")
    result = data.get("result") or {}
    if data.get("error") or result.get("isError"):
        fail(f"{label}: tools/call user_info returned an error: {json.dumps(data)[:300]}")
    content = (result.get("content") or [{}])[0].get("text", "")
    if "Unauthorized" in content:
        fail(f"{label}: tools/call user_info returned Unauthorized: {content[:200]}")
    passed(f"{label}: tools/call user_info HTTP 200, preview: {content[:80]}...")


def register(body=None, raw=None):
    """POSTs a registration request; raw sends a literal (possibly malformed) JSON body."""
    if raw is not None:
        return requests.post(
            REGISTER_ENDPOINT,
            data=raw,
            headers={"Content-Type": "application/json"},
            timeout=TIMEOUT,
        )
    return requests.post(REGISTER_ENDPOINT, json=body, timeout=TIMEOUT)


def assert_registration(resp, expected_client_id, requested_uris, label):
    if resp.status_code != 201:
        fail(f"{label}: expected HTTP 201, got {describe(resp)}")
    data = safe_json(resp)
    if not isinstance(data, dict):
        fail(f"{label}: response is not a JSON object")
    secret_keys = [k for k in data if k.startswith("client_secret")]
    if secret_keys:
        fail(f"{label}: response must never carry a secret, found keys {secret_keys}")
    if data.get("client_id") != expected_client_id:
        fail(f"{label}: expected client_id {expected_client_id!r}, got {data.get('client_id')!r}")
    if data.get("token_endpoint_auth_method") != "none":
        fail(f"{label}: expected token_endpoint_auth_method 'none', got {data.get('token_endpoint_auth_method')!r}")
    if sorted(data.get("grant_types") or []) != sorted(EXPECTED_GRANT_TYPES):
        fail(f"{label}: unexpected grant_types {data.get('grant_types')!r}")
    if data.get("response_types") != ["code"]:
        fail(f"{label}: unexpected response_types {data.get('response_types')!r}")
    if data.get("redirect_uris") != requested_uris:
        fail(f"{label}: redirect_uris not echoed: {data.get('redirect_uris')!r}")
    issued_at = data.get("client_id_issued_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool) or issued_at <= 0:
        fail(f"{label}: client_id_issued_at must be a positive integer, got {issued_at!r}")
    if "no-store" not in resp.headers.get("Cache-Control", ""):
        fail(f"{label}: missing Cache-Control: no-store (got {resp.headers.get('Cache-Control')!r})")
    passed(f"{label}: HTTP 201 client_id={data['client_id']} auth_method=none, no secret, no-store")
    return data


def assert_error(resp, status, error, label):
    data = safe_json(resp) or {}
    if resp.status_code != status or data.get("error") != error:
        fail(f"{label}: expected HTTP {status} {error}, got {describe(resp)}")
    passed(f"{label}: HTTP {status} {error}")


# ------------------------------------------------------------------------------
# Test steps
# ------------------------------------------------------------------------------
def step_metadata():
    banner("Step 1: RFC 8414 authorization server metadata")
    resp = requests.get(f"{BASE}/.well-known/oauth-authorization-server", timeout=TIMEOUT)
    if resp.status_code != 200:
        fail(f"Metadata fetch failed: {describe(resp)}")
    meta = safe_json(resp) or {}
    if meta.get("registration_endpoint") != REGISTER_ENDPOINT:
        fail(f"registration_endpoint expected {REGISTER_ENDPOINT!r}, got {meta.get('registration_endpoint')!r}")
    passed(f"registration_endpoint = {meta['registration_endpoint']}")
    if meta.get("client_id_metadata_document_supported") is not True:
        fail("client_id_metadata_document_supported must be true while cimd is enabled")
    passed("client_id_metadata_document_supported = true")
    for key in ("token_endpoint_auth_methods_supported", "revocation_endpoint_auth_methods_supported"):
        if meta.get(key) != ["none"]:
            fail(f"{key} expected ['none'], got {meta.get(key)!r}")
        passed(f"{key} = ['none']")


def step_register_loopback():
    banner("Step 2: /register with loopback URIs resolves to grafana-mcp-cli")
    uris = [REGISTERED_LOOPBACK_URI]
    resp = register({"redirect_uris": uris, "client_name": "dcr-e2e"})
    data = assert_registration(resp, DEFAULT_CLI_CLIENT_ID, uris, "Register loopback")
    # Loopback-policy registry entries (e2e-named-cli) must never be returned by /register.
    uris_multi = ["http://localhost:41000/cb", "http://127.0.0.1:41001/other/path"]
    resp = register({"redirect_uris": uris_multi, "client_name": "dcr-e2e-multi"})
    assert_registration(resp, DEFAULT_CLI_CLIENT_ID, uris_multi, "Register multiple loopback URIs")
    return data["client_id"]


def step_secret_downgrade():
    banner("Step 3: confidential auth methods are downgraded to 'none' without a secret")
    uris = [REGISTERED_LOOPBACK_URI]
    for method in ("client_secret_post", "client_secret_basic"):
        resp = register({
            "redirect_uris": uris,
            "client_name": "dcr-e2e-confidential",
            "token_endpoint_auth_method": method,
            "grant_types": EXPECTED_GRANT_TYPES,
            "response_types": ["code"],
        })
        assert_registration(resp, DEFAULT_CLI_CLIENT_ID, uris, f"Register with {method}")


def step_register_https():
    banner("Step 4: /register with the registered https URI resolves to e2e-web-app")
    uris = [WEB_REDIRECT_URI]
    resp = register({"redirect_uris": uris, "client_name": "dcr-e2e-web"})
    assert_registration(resp, WEB_CLIENT_ID, uris, "Register https")


def step_register_rejections():
    banner("Step 5: /register rejections")
    evil = "https://evil.e2e.example/cb"
    assert_error(register({"redirect_uris": [evil]}), 400, "invalid_redirect_uri", "Unknown https URI")
    assert_error(
        register({"redirect_uris": [WEB_REDIRECT_URI, evil]}),
        400, "invalid_redirect_uri", "Known plus unknown https URI",
    )
    assert_error(register(raw="this is not json"), 400, "invalid_client_metadata", "Non-JSON body")
    assert_error(register({"redirect_uris": []}), 400, "invalid_client_metadata", "Empty redirect_uris")


def step_full_dcr_flow(dcr_client_id):
    banner(f"Step 6: full flow with the DCR-returned client_id '{dcr_client_id}'")
    session = login_grafana()
    # A different loopback port than the one registered proves RFC 8252 port-agnostic matching.
    redirect_uri = "http://127.0.0.1:53690/callback"
    code, verifier, _ = authorize(session, dcr_client_id, redirect_uri)
    passed("Login -> callback returned code and the original state to the loopback URI")

    tokens = require_tokens(exchange_code(dcr_client_id, code, redirect_uri, verifier), "Token exchange")
    passed("Authorization code exchanged with the DCR client_id")
    mcp_tool_call(tokens["access_token"], "DCR client")

    refresh_token = tokens.get("refresh_token")
    if not refresh_token:
        fail("Token response has no refresh_token")
    resp = requests.post(
        TOKEN_ENDPOINT,
        data={"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": dcr_client_id},
        timeout=TIMEOUT,
    )
    refreshed = require_tokens(resp, "Refresh")
    passed(f"Refresh grant with client_id {dcr_client_id} returned HTTP 200")
    mcp_tool_call(refreshed["access_token"], "DCR client after refresh")


def step_https_registry_flow():
    banner("Step 7: e2e-web-app login with its registered https redirect URI")
    session = login_grafana()
    code, verifier, first_status = authorize(session, WEB_CLIENT_ID, WEB_REDIRECT_URI)
    if first_status != 200:
        fail(f"Login for {WEB_CLIENT_ID} expected the consent page (HTTP 200), got {first_status}")
    passed(f"Consent approved; the redirect points at {WEB_REDIRECT_URI} with code and state")
    require_tokens(exchange_code(WEB_CLIENT_ID, code, WEB_REDIRECT_URI, verifier), "Token exchange (https client)")
    passed("Authorization code for e2e-web-app exchanged")


def step_redirect_rejections():
    banner("Step 8: per-client redirect enforcement at /mcp/auth/login")
    _, challenge = new_pkce()
    loopback = "http://127.0.0.1:41234/cb"
    cases = [
        (WEB_CLIENT_ID, "https://app.e2e.example/other", "e2e-web-app with an unregistered https URI"),
        (WEB_CLIENT_ID, loopback, "e2e-web-app with a loopback URI"),
        (DEFAULT_CLI_CLIENT_ID, WEB_REDIRECT_URI, "grafana-mcp-cli with an https URI"),
        (NAMED_CLI_CLIENT_ID, WEB_REDIRECT_URI, "e2e-named-cli with an https URI"),
        (OPAQUE_CLIENT_ID, WEB_REDIRECT_URI, "opaque unverified client with an https URI (global gate)"),
    ]
    for client_id, redirect_uri, label in cases:
        url = build_login_url(client_id, redirect_uri, challenge, secrets.token_urlsafe(16))
        resp = requests.get(url, allow_redirects=False, timeout=TIMEOUT)
        if resp.status_code != 400:
            fail(f"{label}: expected HTTP 400, got HTTP {resp.status_code} Location={resp.headers.get('Location')!r}")
        passed(f"{label}: HTTP 400 ({resp.text.strip()[:80]})")

    # Positive control without a Grafana session: the login must be accepted and sent to Grafana SSO.
    url = build_login_url(NAMED_CLI_CLIENT_ID, loopback, challenge, secrets.token_urlsafe(16))
    anonymous = requests.Session()
    location = approve_consent(anonymous, anonymous.get(url, allow_redirects=False, timeout=TIMEOUT), TIMEOUT)
    if not location.startswith(GRAFANA_LOGIN_PREFIX):
        fail(f"e2e-named-cli loopback control: expected {GRAFANA_LOGIN_PREFIX}, got {location.split('?')[0]!r}")
    passed("e2e-named-cli with a loopback URI: consent approved, then Grafana SSO")


def step_consent_protection():
    banner("Step 8b: the consent page names the client and cannot be submitted from elsewhere")
    session = login_grafana()
    _, challenge = new_pkce()
    redirect_uri = "http://127.0.0.1:41237/callback"
    url = build_login_url(NAMED_CLI_CLIENT_ID, redirect_uri, challenge, secrets.token_urlsafe(16))
    page = session.get(url, allow_redirects=False, timeout=TIMEOUT)
    if page.status_code != 200 or NAMED_CLI_CLIENT_ID not in page.text or redirect_uri not in page.text:
        fail(f"Consent page must name the client and redirect URI, got HTTP {page.status_code}")
    policy = page.headers.get("Content-Security-Policy", "")
    if "form-action 'self'" not in policy or "frame-ancestors 'none'" not in policy:
        fail(f"Consent page Content-Security-Policy is missing protections: {policy!r}")
    passed("Consent page names the client and redirect URI and sets a restrictive policy")

    form = {"consent_token": CONSENT_TOKEN.search(page.text).group(1), "decision": "approve"}
    consent_url = f"{BASE}/mcp/auth/consent"
    resp = requests.post(consent_url, data=form, allow_redirects=False, timeout=TIMEOUT)
    if resp.status_code != 403:
        fail(f"Submission without the consent cookie expected HTTP 403, got HTTP {resp.status_code}")
    passed("Submission without the consent cookie: HTTP 403")
    resp = session.post(consent_url, data=form, headers={"Origin": "https://other.e2e.example"},
                        allow_redirects=False, timeout=TIMEOUT)
    if resp.status_code != 403:
        fail(f"Cross-origin submission expected HTTP 403, got HTTP {resp.status_code}")
    passed("Cross-origin submission: HTTP 403")


def step_named_cli_flow():
    banner("Step 9: e2e-named-cli manual login with a loopback redirect")
    session = login_grafana()
    redirect_uri = "http://localhost:41235/named/callback"
    code, verifier, _ = authorize(session, NAMED_CLI_CLIENT_ID, redirect_uri)
    tokens = require_tokens(exchange_code(NAMED_CLI_CLIENT_ID, code, redirect_uri, verifier),
                            "Token exchange (e2e-named-cli)")
    passed("e2e-named-cli completed login and token exchange")
    mcp_tool_call(tokens["access_token"], "e2e-named-cli")


def step_mismatched_client_id():
    banner("Step 10: registry client code exchanged with a mismatched client_id")
    session = login_grafana()
    redirect_uri = "http://127.0.0.1:41236/callback"
    code, verifier, _ = authorize(session, NAMED_CLI_CLIENT_ID, redirect_uri)
    # e2e-web-app is a valid registry client, so client resolution succeeds and the binding check must reject.
    resp = exchange_code(WEB_CLIENT_ID, code, redirect_uri, verifier)
    assert_error(resp, 400, "invalid_grant", "Code issued to e2e-named-cli exchanged as e2e-web-app")


def main():
    print("=" * 80)
    print("DCR + STATIC CLIENT REGISTRY LIVE E2E (Envoy :8080, 2 replicas, real Grafana)")
    print("=" * 80)
    try:
        step_metadata()
        dcr_client_id = step_register_loopback()
        step_secret_downgrade()
        step_register_https()
        step_register_rejections()
        step_full_dcr_flow(dcr_client_id)
        step_https_registry_flow()
        step_redirect_rejections()
        step_consent_protection()
        step_named_cli_flow()
        step_mismatched_client_id()
    except requests.RequestException as exc:
        fail(f"HTTP request error: {exc}")

    print("\n" + "=" * 80)
    print("ALL DCR REGISTRATION E2E CHECKS PASSED")
    print("=" * 80)
    return 0


if __name__ == "__main__":
    sys.exit(main())
