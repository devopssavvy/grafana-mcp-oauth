#!/usr/bin/env python3
"""
test_client_cutoff_e2e.py - Live E2E test for ending the sessions of clients that the configured
client policy no longer admits, against the multi-replica stack
(deploy/docker-compose.multi.yml: Envoy :8080, 2 proxy replicas, Redis, real Grafana).

The stack must run with the default policy (OAUTH_CLIENT_PROTOCOLS=cimd,dcr,unverified and the
registry deploy/clients.multi.yaml). The script recreates ONLY mcp-proxy-1 and mcp-proxy-2 with the
restricted policy (OAUTH_CLIENT_PROTOCOLS=cimd,dcr and deploy/clients.multi.restricted.yaml) and
always restores the default policy in a finally block.

The stack must run with FORCE_DEDICATED_SESSION=false (shared browser session). With the dedicated
session mode the MCP login redirects to Grafana's generic_oauth SSO, which needs a working identity
provider that the multi-replica stack does not provide, so the login chain cannot complete.
Every session in this test is therefore a shared browser session, which the cut-off never logs out
upstream. The asynchronous upstream logout of a dedicated Grafana session is covered by the unit
tests in pkg/proxy and pkg/extauthz (against a mock Grafana), not by this e2e.

Verifies:
1. Default policy: MCP tool calls return 200 for e2e-named-cli (registry), claude-direct-agent
   (opaque unverified) and grafana-mcp-cli (implicit registry client).
2. Restricted policy: e2e-named-cli and claude-direct-agent get 401 invalid_token with
   error_description "client is no longer authorized"; a repeated request gets the ordinary 401
   without error_description because the session was deleted. grafana-mcp-cli stays 200.
3. Proxy logs contain exactly one cut-off Warn line per cut-off client across the replicas, and
   no "Failed to delete session" line.
4. After the default policy is restored, the refresh tokens of the cut-off clients are rejected
   with invalid_grant, while the refresh token of a control client that was never presented in
   the restricted window still succeeds. This proves the cut-off deleted the linked refresh tokens.
"""

import os
import re
import sys
import json
import time
import base64
import hashlib
import secrets
import shutil
import subprocess
import urllib.parse
from datetime import datetime, timezone

import requests

from e2e_common import approve_consent, grafana_admin_password

# Cookies are bound to localhost because GRAFANA_PUBLIC_URL=http://localhost:8080.
BASE = "http://localhost:8080"
MCP_ENDPOINT = f"{BASE}/mcp"
TOKEN_ENDPOINT = f"{BASE}/mcp/auth/token"
LOGIN_ENDPOINT = f"{BASE}/mcp/auth/login"
METADATA_ENDPOINT = f"{BASE}/.well-known/oauth-authorization-server"
TIMEOUT = 10
MAX_REDIRECT_HOPS = 10

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
COMPOSE_FILE = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "deploy", "docker-compose.multi.yml"))
PROXIES = ["mcp-proxy-1", "mcp-proxy-2"]
CLIENTS_MOUNT = "/etc/grafana-mcp-oauth/clients.yaml"
DEFAULT_PROTOCOLS = "cimd,dcr,unverified"
DEFAULT_CLIENTS_FILE = "./clients.multi.yaml"
RESTRICTED_PROTOCOLS = "cimd,dcr"
RESTRICTED_CLIENTS_FILE = "./clients.multi.restricted.yaml"

CLI_CLIENT_ID = "grafana-mcp-cli"  # implicit registry client, admitted while dcr is enabled
NAMED_CLIENT_ID = "e2e-named-cli"  # registry client, removed by the restricted registry
OPAQUE_CLIENT_ID = "claude-direct-agent"  # opaque unverified client, disabled by the restricted policy
CONTROL_CLIENT_ID = "claude-direct-agent-refresh-control"  # never presented in the restricted window

NAMED_REDIRECT_URI = "http://localhost:41301/named/callback"
CLI_REDIRECT_URI = "http://127.0.0.1:41302/callback"
OPAQUE_REDIRECT_URI = "http://127.0.0.1:41303/callback"
CONTROL_REDIRECT_URI = "http://127.0.0.1:41304/callback"

CUTOFF_MESSAGE = "Ended session of client no longer admissible"
CUTOFF_DESCRIPTION = "client is no longer authorized"
READY_STREAK = 6  # consecutive 200s through Envoy cover both round-robin replicas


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


def client_id_attr(client_id):
    """Match the exact client_id attribute as slog's TextHandler writes it: client_id=VALUE, or
    client_id="VALUE" when the value needs quoting, followed by a space or the end of the line.
    A prefix such as claude-direct-agent therefore never matches claude-direct-agent-refresh-control."""
    value = re.escape(client_id)
    return re.compile(rf'(?:^|\s)client_id=(?:{value}|"{value}")(?=\s|$)')


def safe_json(resp):
    try:
        return resp.json()
    except ValueError:
        return None


def describe(resp):
    """Short diagnostic for a failed response without dumping large bodies."""
    return f"HTTP {resp.status_code} {resp.text.strip()[:300]}"


# ------------------------------------------------------------------------------
# OAuth / MCP helpers (same mechanics as test_dcr_registration_e2e.py)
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
    if not s.cookies.get("grafana_session"):
        fail("Grafana login did not set the grafana_session cookie")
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

    Never fetches the client redirect target, so loopback URIs need no local listener.
    Returns (code, state).
    """
    current = url
    for hop in range(MAX_REDIRECT_HOPS):
        resp = session.get(current, allow_redirects=False, timeout=TIMEOUT)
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
            return code, state
        current = nxt
    fail(f"Login chain exceeded {MAX_REDIRECT_HOPS} redirects without reaching {redirect_uri}")
    return None, None  # unreachable; fail() exits


def authorize(session, client_id, redirect_uri):
    """Runs PKCE login for client_id and returns (code, code_verifier)."""
    code_verifier, code_challenge = new_pkce()
    state = secrets.token_urlsafe(16)
    url = build_login_url(client_id, redirect_uri, code_challenge, state)
    code, returned_state = follow_login(session, url, redirect_uri)
    if returned_state != state:
        fail(f"Client redirect state mismatch for {client_id}: expected the state sent at login")
    print(f"Received authorization code for {client_id}: {redact(code)}")
    return code, code_verifier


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


def refresh(client_id, refresh_token):
    return requests.post(
        TOKEN_ENDPOINT,
        data={"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id},
        timeout=TIMEOUT,
    )


def require_tokens(resp, label):
    if resp.status_code != 200:
        fail(f"{label}: expected HTTP 200, got {describe(resp)}")
    data = safe_json(resp) or {}
    if not data.get("access_token"):
        fail(f"{label}: response has no access_token")
    if not data.get("refresh_token"):
        fail(f"{label}: response has no refresh_token")
    print(f"{label}: access_token {redact(data['access_token'], 15)}, expires_in={data.get('expires_in')}s")
    return data


def assert_error(resp, status, error, label):
    data = safe_json(resp) or {}
    if resp.status_code != status or data.get("error") != error:
        fail(f"{label}: expected HTTP {status} {error}, got {describe(resp)}")
    passed(f"{label}: HTTP {status} {error}")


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


def mcp_headers(access_token):
    return {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }


def mcp_initialize_payload():
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "cutoff-e2e", "version": "1.0.0"},
        },
    }


def mcp_ok(access_token, label):
    """MCP initialize + tools/call user_info through Envoy; fails on any non-200 or tool error."""
    init_resp = requests.post(MCP_ENDPOINT, json=mcp_initialize_payload(),
                              headers=mcp_headers(access_token), timeout=TIMEOUT)
    if init_resp.status_code != 200:
        fail(f"{label}: MCP initialize failed: {describe(init_resp)}")
    call_payload = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "user_info", "arguments": {}},
    }
    resp = requests.post(MCP_ENDPOINT, json=call_payload, headers=mcp_headers(access_token), timeout=TIMEOUT)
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
    passed(f"{label}: MCP initialize and tools/call user_info HTTP 200")


def mcp_post(access_token):
    """Raw MCP initialize without assertions; the caller inspects the 401 challenge."""
    return requests.post(MCP_ENDPOINT, json=mcp_initialize_payload(),
                         headers=mcp_headers(access_token), timeout=TIMEOUT)


def assert_cutoff(resp, label, with_description):
    challenge = resp.headers.get("WWW-Authenticate", "")
    if resp.status_code != 401:
        fail(f"{label}: expected HTTP 401, got {describe(resp)}")
    if 'error="invalid_token"' not in challenge:
        fail(f"{label}: challenge lacks error=\"invalid_token\": {challenge!r}")
    if with_description:
        expected = f'error_description="{CUTOFF_DESCRIPTION}"'
        if expected not in challenge:
            fail(f"{label}: challenge lacks {expected}: {challenge!r}")
        passed(f"{label}: HTTP 401 invalid_token with error_description '{CUTOFF_DESCRIPTION}'")
    else:
        if "error_description" in challenge:
            fail(f"{label}: expected the ordinary 401 without error_description: {challenge!r}")
        passed(f"{label}: HTTP 401 invalid_token without error_description (session deleted)")


# ------------------------------------------------------------------------------
# Docker and proxy helpers
# ------------------------------------------------------------------------------
def docker_output(args, timeout=60):
    proc = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        fail(f"docker {' '.join(args[:2])} failed (exit {proc.returncode}): {proc.stderr.strip()[:300]}")
    return proc.stdout


def container_env(name):
    raw = docker_output(["inspect", "-f", "{{json .Config.Env}}", name], timeout=30)
    entries = json.loads(raw.strip() or "[]")
    return dict(entry.split("=", 1) for entry in entries if "=" in entry)


def container_clients_mount_source(name):
    raw = docker_output(["inspect", "-f", "{{json .Mounts}}", name], timeout=30)
    for mount in json.loads(raw.strip() or "[]"):
        if mount.get("Destination") == CLIENTS_MOUNT:
            return mount.get("Source", "")
    return ""


def check_running_policy(protocols, clients_file):
    """Proves the running proxies use the expected protocol set and registry file."""
    for name in PROXIES:
        env = container_env(name)
        if env.get("OAUTH_CLIENT_PROTOCOLS") != protocols:
            fail(f"{name}: OAUTH_CLIENT_PROTOCOLS is {env.get('OAUTH_CLIENT_PROTOCOLS')!r}, expected {protocols!r}")
        source = container_clients_mount_source(name)
        if not source or os.path.basename(source) != os.path.basename(clients_file):
            fail(f"{name}: clients registry mount is {source!r}, expected {clients_file!r}")
        passed(f"{name}: running OAUTH_CLIENT_PROTOCOLS={protocols}, registry {os.path.basename(source)}")


def utc_stamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def wait_ready(timeout=180):
    """Waits until Envoy serves the proxy-owned metadata endpoint READY_STREAK times in a row.

    /healthz is not usable here: Envoy routes only /.well-known/, /mcp and /mcp/auth to the
    proxies and sends everything else, including /healthz, to Grafana.
    """
    deadline = time.monotonic() + timeout
    streak = 0
    last = "no response yet"
    while time.monotonic() < deadline:
        try:
            resp = requests.get(METADATA_ENDPOINT, timeout=5)
            last = describe(resp)[:120]
            streak = streak + 1 if resp.status_code == 200 and isinstance(safe_json(resp), dict) else 0
        except requests.RequestException as exc:
            last = str(exc)[:120]
            streak = 0
        if streak >= READY_STREAK:
            passed(f"Proxies ready: {READY_STREAK} consecutive metadata responses through Envoy")
            return
        time.sleep(2)
    fail(f"Proxies not ready after {timeout}s (last: {last})")


def set_policy(protocols, clients_file, label):
    """Recreates only the two proxies with the given policy and returns the RFC3339 time before it."""
    banner(f"Recreating {' and '.join(PROXIES)} with the {label} policy")
    current = container_env(PROXIES[0])
    env = dict(os.environ)
    # Keep the mode the stack was started with; the compose default would otherwise be used.
    env.update({
        "OAUTH_CLIENT_PROTOCOLS": protocols,
        "OAUTH_CLIENTS_FILE_HOST": clients_file,
        "FORCE_DEDICATED_SESSION": current.get("FORCE_DEDICATED_SESSION", "true"),
        "GRAFANA_ROTATION_INTERVAL": current.get("GRAFANA_ROTATION_INTERVAL", "2s"),
    })
    since = utc_stamp()
    proc = subprocess.run(
        ["docker", "compose", "-f", COMPOSE_FILE, "up", "-d", "--no-deps", "--force-recreate", *PROXIES],
        env=env, capture_output=True, text=True, timeout=600,
    )
    if proc.returncode != 0:
        fail(f"docker compose recreate failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[-400:]}")
    passed(f"docker compose recreated {', '.join(PROXIES)}")
    wait_ready()
    check_running_policy(protocols, clients_file)
    return since


def read_logs(container, since):
    proc = subprocess.run(["docker", "logs", "--since", since, container],
                          capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        fail(f"docker logs {container} failed (exit {proc.returncode}): {proc.stderr.strip()[:200]}")
    return proc.stdout + proc.stderr


# ------------------------------------------------------------------------------
# Test steps
# ------------------------------------------------------------------------------
def step_default_tokens(tokens):
    banner("Step 1: default policy, tokens and MCP calls for A, B and C")
    check_running_policy(DEFAULT_PROTOCOLS, DEFAULT_CLIENTS_FILE)
    cases = [
        ("A", NAMED_CLIENT_ID, NAMED_REDIRECT_URI, "e2e-named-cli (registry, loopback)"),
        ("B", OPAQUE_CLIENT_ID, OPAQUE_REDIRECT_URI, "claude-direct-agent (opaque unverified)"),
        ("C", CLI_CLIENT_ID, CLI_REDIRECT_URI, "grafana-mcp-cli (implicit registry client)"),
        ("D", CONTROL_CLIENT_ID, CONTROL_REDIRECT_URI, "claude-direct-agent-refresh-control (refresh control)"),
    ]
    for key, client_id, redirect_uri, label in cases:
        session = login_grafana()
        code, verifier = authorize(session, client_id, redirect_uri)
        tokens[key] = require_tokens(exchange_code(client_id, code, redirect_uri, verifier),
                                     f"Token exchange for {label}")
        tokens[key]["client_id"] = client_id
        passed(f"{key}: tokens issued for {label}")
        if key != "D":
            mcp_ok(tokens[key]["access_token"], f"{key} {client_id} before the change")


def step_restricted_cutoff(tokens, restricted_since):
    banner("Step 3: restricted policy cuts off A and B and keeps C")
    for key, client_id in (("A", NAMED_CLIENT_ID), ("B", OPAQUE_CLIENT_ID)):
        access = tokens[key]["access_token"]
        assert_cutoff(mcp_post(access), f"{key} {client_id} first request", with_description=True)
        assert_cutoff(mcp_post(access), f"{key} {client_id} repeated request", with_description=False)
    mcp_ok(tokens["C"]["access_token"], f"C {CLI_CLIENT_ID} under the restricted policy")

    banner("Step 3b: proxy logs of the cut-off")
    # Shared browser sessions are never logged out upstream, so there is no asynchronous logout to
    # wait for. The dedicated-session upstream logout is covered by unit tests in pkg/proxy and
    # pkg/extauthz, because this stack has no identity provider for dedicated logins.
    print("Note: FORCE_DEDICATED_SESSION=false, so no upstream Grafana logout is expected here; the "
          "dedicated-session upstream logout is covered by unit tests in pkg/proxy and pkg/extauthz.")
    ended_lines = []
    for name in PROXIES:
        lines = read_logs(name, restricted_since).splitlines()
        ended = [line for line in lines if CUTOFF_MESSAGE in line]
        for line in ended:
            print(f"{name}: {line}")
        if any("Failed to delete session" in line for line in lines):
            fail(f"{name}: found a 'Failed to delete session' line")
        print(f"{name}: {len(ended)} cut-off line(s), no 'Failed to delete session'")
        ended_lines.extend(ended)
    for key, client_id in (("A", NAMED_CLIENT_ID), ("B", OPAQUE_CLIENT_ID)):
        matching = [line for line in ended_lines if client_id_attr(client_id).search(line)]
        if len(matching) != 1:
            fail(f"expected exactly one '{CUTOFF_MESSAGE}' line for {client_id} across both replicas, "
                 f"found {len(matching)}")
        passed(f"{key} {client_id}: one '{CUTOFF_MESSAGE}' Warn line across the replicas")
    passed("No 'Failed to delete session' line in either replica")


def step_restore_and_refresh(tokens):
    banner("Step 4: default policy restored, refresh tokens of the cut-off clients")
    set_policy(DEFAULT_PROTOCOLS, DEFAULT_CLIENTS_FILE, "default")
    for key, client_id in (("A", NAMED_CLIENT_ID), ("B", OPAQUE_CLIENT_ID)):
        resp = refresh(client_id, tokens[key]["refresh_token"])
        # An unknown or consumed refresh token is rejected with 400 invalid_grant (RFC 6749 Section 5.2).
        assert_error(resp, 400, "invalid_grant", f"Refresh of cut-off {key} {client_id}")
    resp = refresh(CONTROL_CLIENT_ID, tokens["D"]["refresh_token"])
    control = require_tokens(resp, "Refresh of control D")
    passed("Control refresh token (never presented in the restricted window) was accepted")
    mcp_ok(control["access_token"], "D control after refresh")


def main():
    if shutil.which("docker") is None:
        print("[-] The docker CLI is required to recreate the proxies and read their logs")
        return 1
    banner("CLIENT CUT-OFF LIVE E2E (Envoy :8080, 2 proxy replicas, real Grafana)")
    tokens = {}
    restricted = {"active": False}
    restricted_since = None
    try:
        step_default_tokens(tokens)

        restricted["active"] = True
        restricted_since = set_policy(RESTRICTED_PROTOCOLS, RESTRICTED_CLIENTS_FILE, "restricted")
        step_restricted_cutoff(tokens, restricted_since)

        step_restore_and_refresh(tokens)
        restricted["active"] = False
    except requests.RequestException as exc:
        fail(f"HTTP request error: {exc}")
    finally:
        if restricted["active"]:
            banner("Restoring the default policy after a failure")
            set_policy(DEFAULT_PROTOCOLS, DEFAULT_CLIENTS_FILE, "default (cleanup)")
            restricted["active"] = False

    print("\n" + "=" * 80)
    print("ALL CLIENT CUT-OFF E2E CHECKS PASSED")
    print("=" * 80)
    return 0


if __name__ == "__main__":
    sys.exit(main())
