#!/usr/bin/env python3
"""
test_multi_replica_e2e.py - End-to-end verification of multi-replica proxy + MCP combination.
Tests:
1. RFC 9728 & RFC 8414 OAuth discovery on front-door Envoy load balancer (:8080).
2. Stateless RFC 7591 /register consistency: loopback and https registrations sent through Envoy
   round-robin resolve to the same client_id on both replicas, proven by each replica's
   `docker logs` containing "Resolved dynamic client registration".
3. PKCE Authorization Code flow through Grafana SSO, receiving access token.
4. MCP Streamable HTTP initialize (POST /mcp) through Envoy; the replica that answers registers
   the Mcp-Session-Id in Redis and becomes the session owner.
5. notifications/initialized plus repeated tools/call requests (user_info, list_datasources) on the
   same Mcp-Session-Id, spread over both replicas by Envoy round-robin. Every call must succeed:
   the non-owner replica resolves the session owner from Redis and peer-forwards the request,
   so no request fails with HTTP 404 "session not found".
6. Each replica's `docker logs` proves it served authenticated POST /mcp requests of the session.
"""

import sys
import json
import base64
import hashlib
import secrets
import shutil
import subprocess
import threading
import urllib.parse
import requests
from datetime import datetime, timezone

ENVOY_BASE_URL = "http://127.0.0.1:8080"
MCP_BASE_URL = f"{ENVOY_BASE_URL}/mcp"

PROXY_CONTAINERS = ("mcp-proxy-1", "mcp-proxy-2")
DCR_LOG_MESSAGE = "Resolved dynamic client registration"
DCR_LOOPBACK_URIS = ["http://127.0.0.1:53682/callback"]
DCR_HTTPS_URIS = ["https://app.e2e.example/oauth/callback"]
DCR_REQUESTS_PER_KIND = 6
MCP_TOOL_CALLS = 10
MCP_SESSION_REGISTERED_LOG_MESSAGE = "Registered active MCP Streamable HTTP session in Redis"
MCP_FORWARD_LOG_MESSAGE = "Forwarding authenticated MCP request"
MCP_PEER_FORWARD_LOG_MESSAGE = "Cross-replica peer forwarding succeeded"

auth_code_received = None
callback_event = threading.Event()

class CallbackHandler:
    def __init__(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import socket
        outer = self
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                global auth_code_received
                parsed = urllib.parse.urlparse(self.path)
                params = urllib.parse.parse_qs(parsed.query)
                if "code" in params:
                    auth_code_received = params["code"][0]
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body><h1>Login Successful</h1></body></html>")
                    callback_event.set()
                else:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b"Missing code")
            def log_message(self, format, *args):
                pass

        class ReusableHTTPServer(HTTPServer):
            allow_reuse_address = True

        self.server = ReusableHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.server.timeout = 1.0

    def serve(self):
        while not callback_event.is_set():
            self.server.handle_request()
        self.server.server_close()

def read_container_logs(container, since):
    """Returns combined stdout/stderr of `docker logs --since` for a proxy replica, exiting on failure."""
    if shutil.which("docker") is None:
        print("[-] The docker CLI is required to read per-replica proxy logs but was not found in PATH")
        sys.exit(1)
    try:
        proc = subprocess.run(
            ["docker", "logs", "--since", since, container],
            capture_output=True, text=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        print(f"[-] docker logs {container} timed out")
        sys.exit(1)
    if proc.returncode != 0:
        print(f"[-] docker logs {container} failed (exit {proc.returncode}): {proc.stderr.strip()[:200]}")
        sys.exit(1)
    return proc.stdout + proc.stderr


def parse_jsonrpc_reply(resp, request_id):
    """Extracts the JSON-RPC reply from a Streamable HTTP response (plain JSON or SSE-framed)."""
    content_type = resp.headers.get("Content-Type", "")
    if content_type.startswith("text/event-stream"):
        for line in resp.text.splitlines():
            if not line.startswith("data:"):
                continue
            try:
                msg = json.loads(line[len("data:"):].strip())
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("id") == request_id:
                return msg
        return None
    if content_type.startswith("application/json"):
        try:
            msg = resp.json()
        except ValueError:
            return None
        return msg if isinstance(msg, dict) else None
    return None


def mcp_post(headers, payload):
    """POSTs one JSON-RPC message to the MCP endpoint through Envoy; returns (response, reply or None)."""
    try:
        resp = requests.post(MCP_BASE_URL, headers=headers, json=payload, timeout=30)
    except requests.RequestException as exc:
        print(f"[-] POST {MCP_BASE_URL} ({payload.get('method')}) failed: {exc}")
        sys.exit(1)
    if "id" not in payload:
        return resp, None
    return resp, parse_jsonrpc_reply(resp, payload["id"])


def find_session_owner(session_id, since):
    """Returns the proxy replica that registered the MCP session in Redis, exiting if none did."""
    for container in PROXY_CONTAINERS:
        for line in read_container_logs(container, since).splitlines():
            if MCP_SESSION_REGISTERED_LOG_MESSAGE in line and f"session_id={session_id}" in line:
                return container
    print(f"[-] No replica logged '{MCP_SESSION_REGISTERED_LOG_MESSAGE}' for session {session_id[:8]}...")
    sys.exit(1)


def verify_dcr_consistency(registration_endpoint):
    """Sends loopback and https registrations through Envoy and proves both replicas resolved them."""
    since = datetime.now(timezone.utc).isoformat()
    cases = [
        (DCR_LOOPBACK_URIS, "grafana-mcp-cli"),
        (DCR_HTTPS_URIS, "e2e-web-app"),
    ]
    for uris, expected_client_id in cases:
        for i in range(1, DCR_REQUESTS_PER_KIND + 1):
            r = requests.post(
                registration_endpoint,
                json={"redirect_uris": uris, "client_name": "multi-replica-dcr"},
                timeout=10,
            )
            body = r.json() if r.headers.get("Content-Type", "").startswith("application/json") else {}
            if r.status_code != 201 or body.get("client_id") != expected_client_id:
                print(f"[-] /register {uris[0]} attempt {i}: expected 201 {expected_client_id}, "
                      f"got {r.status_code} {r.text.strip()[:200]}")
                sys.exit(1)
            if any(k.startswith("client_secret") for k in body):
                print(f"[-] /register {uris[0]} attempt {i}: response must never carry a client secret")
                sys.exit(1)
        print(f"[+] {DCR_REQUESTS_PER_KIND}x /register {uris[0]} -> client_id={expected_client_id}")

    for container in PROXY_CONTAINERS:
        hits = read_container_logs(container, since).count(DCR_LOG_MESSAGE)
        if hits < 1:
            print(f"[-] {container} logged no '{DCR_LOG_MESSAGE}' since {since}; "
                  "round-robin did not reach this replica or /register did not resolve there")
            sys.exit(1)
        print(f"[+] {container}: '{DCR_LOG_MESSAGE}' logged {hits} time(s)")
    print("[+] Stateless /register returns identical client_ids from both replicas")


def main():
    print("=" * 70)
    print("MULTI-REPLICA E2E TEST: 2 REPLICAS OF PROXY + MCP BEHIND ENVOY")
    print("=" * 70)

    # 1. Unauthenticated discovery probe
    sse_url = f"{MCP_BASE_URL}/sse"
    print(f"[*] Probing {sse_url} for RFC 9728 discovery challenge...")
    resp = requests.get(sse_url, allow_redirects=False)
    if resp.status_code != 401:
        print(f"[-] Expected 401 Unauthorized, got {resp.status_code}")
        sys.exit(1)

    www_auth = resp.headers.get("WWW-Authenticate", "")
    print(f"[+] Received WWW-Authenticate: {www_auth}")
    meta_url = None
    for part in www_auth.split(","):
        if "resource_metadata=" in part:
            meta_url = part.split("resource_metadata=")[1].strip(' "')
    if not meta_url:
        meta_url = f"{ENVOY_BASE_URL}/.well-known/oauth-protected-resource"

    # 2. RFC 9728 Resource Discovery
    print(f"[*] Fetching resource metadata from {meta_url}...")
    res_meta = requests.get(meta_url).json()
    auth_server_base = res_meta["authorization_servers"][0]

    # 3. RFC 8414 Auth Server Discovery
    as_meta_url = f"{auth_server_base}/.well-known/oauth-authorization-server"
    print(f"[*] Fetching authorization server metadata from {as_meta_url}...")
    as_meta = requests.get(as_meta_url).json()
    auth_endpoint = as_meta["authorization_endpoint"]
    token_endpoint = as_meta["token_endpoint"]

    # 3b. Stateless DCR consistency across replicas
    registration_endpoint = as_meta.get("registration_endpoint")
    if not registration_endpoint:
        print("[-] RFC 8414 metadata does not advertise registration_endpoint (is dcr enabled?)")
        sys.exit(1)
    print(f"[*] Verifying stateless /register consistency across replicas via {registration_endpoint}...")
    verify_dcr_consistency(registration_endpoint)

    # 4. Generate PKCE and initiate login
    cb_server = CallbackHandler()
    redirect_uri = f"http://127.0.0.1:{cb_server.port}/callback"
    t = threading.Thread(target=cb_server.serve, daemon=True)
    t.start()

    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).decode("utf-8").replace("=", "")
    state = secrets.token_urlsafe(16)

    auth_query = urllib.parse.urlencode({
        "client_id": "multi-replica-agent",
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state,
    })
    full_auth_url = f"{auth_endpoint}?{auth_query}"
    print(f"[*] Navigating browser to Grafana SSO login: {full_auth_url}")

    # Use Orca browser directly (which has the logged-in Grafana session)
    cmd = ["orca", "goto", "--url", full_auth_url]
    print(f"[*] Navigating Orca browser: {' '.join(cmd)}")
    subp = subprocess.run(cmd, capture_output=True, text=True)
    if subp.stderr:
        print(f"[*] Orca stderr: {subp.stderr.strip()}")

    if not callback_event.wait(timeout=15):
        print("[-] Timed out waiting for OAuth callback!")
        sys.exit(1)

    print(f"[+] Successfully received OAuth authorization code: {auth_code_received[:12]}... (len={len(auth_code_received)})")

    # 5. Token Exchange
    print(f"[*] Exchanging authorization code for MCP Bearer Token at {token_endpoint}...")
    token_resp = requests.post(token_endpoint, data={
        "grant_type": "authorization_code",
        "client_id": "multi-replica-agent",
        "code": auth_code_received,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    })
    if token_resp.status_code != 200:
        print(f"[-] Token exchange failed: {token_resp.status_code} {token_resp.text}")
        sys.exit(1)

    token_data = token_resp.json()
    access_token = token_data["access_token"]
    print(f"[+] Acquired MCP Bearer Token: {access_token[:16]}... (len={len(access_token)})")

    # 6. MCP Streamable HTTP initialize via Envoy. A stateful upstream returns Mcp-Session-Id and the
    #    answering replica registers itself in Redis as the session owner; a stateless upstream
    #    returns no session id and every replica can serve the bearer's Redis-backed session.
    print(f"\n[*] Initializing MCP Streamable HTTP session via {MCP_BASE_URL}...")
    mcp_headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    session_since = datetime.now(timezone.utc).isoformat()
    init_resp, init_msg = mcp_post(mcp_headers, {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "multi-replica-test", "version": "1.0"},
        },
    })
    if init_resp.status_code != 200 or not init_msg or "result" not in init_msg:
        print(f"[-] FAILED on initialize: {init_resp.status_code} {init_resp.text.strip()[:300]}")
        sys.exit(1)
    mcp_session_id = init_resp.headers.get("Mcp-Session-Id", "")
    server_info = init_msg["result"].get("serverInfo", {})
    print(f"[+] initialize -> HTTP 200, server={server_info.get('name')} v{server_info.get('version')}")
    owner = None
    if mcp_session_id:
        owner = find_session_owner(mcp_session_id, session_since)
        print(f"[+] Mcp-Session-Id={mcp_session_id[:8]}... registered in Redis by owner replica: {owner}")
        mcp_headers["Mcp-Session-Id"] = mcp_session_id
    else:
        print("[*] Upstream MCP server is stateless (no Mcp-Session-Id); cross-replica continuity relies on "
              "the bearer token's Redis-backed session, so no peer forwarding is expected")
    notif_resp, _ = mcp_post(mcp_headers, {"jsonrpc": "2.0", "method": "notifications/initialized"})
    if notif_resp.status_code not in (200, 202):
        print(f"[-] FAILED on notifications/initialized: {notif_resp.status_code} {notif_resp.text.strip()[:300]}")
        sys.exit(1)
    print(f"[+] notifications/initialized -> HTTP {notif_resp.status_code}")

    # 7. Tool calls on the same session; Envoy round-robin spreads them across BOTH replicas
    print(f"\n[*] Dispatching {MCP_TOOL_CALLS} tools/call requests on the same MCP session through Envoy:")
    tools = [("user_info", {}), ("list_datasources", {})]
    for i in range(MCP_TOOL_CALLS):
        tool_name, args = tools[i % len(tools)]
        req_id = 10 + i
        resp, msg = mcp_post(mcp_headers, {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": args},
        })
        if resp.status_code != 200 or not msg:
            print(f"[-] FAILED tools/call {tool_name} id={req_id}: {resp.status_code} {resp.text.strip()[:300]}")
            sys.exit(1)
        if msg.get("id") != req_id or "error" in msg:
            print(f"[-] FAILED tools/call {tool_name} id={req_id}: unexpected JSON-RPC reply {json.dumps(msg)[:300]}")
            sys.exit(1)
        result = msg.get("result", {})
        content = (result.get("content") or [{}])[0].get("text", "")
        if result.get("isError") or "Unauthorized" in content:
            print(f"[-] FAILED tools/call {tool_name} id={req_id}: tool error {content[:200]}")
            sys.exit(1)
        print(f"  [{i + 1:02d}/{MCP_TOOL_CALLS}] tools/call {tool_name} (id={req_id}) -> HTTP 200 OK")

    # 8. Prove both replicas served requests of this session
    print("\n[*] Verifying per-replica proxy logs for this MCP session...")
    peer_forwards = 0
    for container in PROXY_CONTAINERS:
        logs = read_container_logs(container, session_since)
        served = sum(
            1 for line in logs.splitlines()
            if MCP_FORWARD_LOG_MESSAGE in line and "method=POST" in line and "path=/mcp" in line
        )
        forwarded = sum(
            1 for line in logs.splitlines()
            if mcp_session_id and MCP_PEER_FORWARD_LOG_MESSAGE in line and f"session_id={mcp_session_id}" in line
        )
        peer_forwards += forwarded
        role = "any" if owner is None else ("owner" if container == owner else "peer")
        if served < 1:
            print(f"[-] {container} ({role}) served no authenticated POST /mcp requests since {session_since}; "
                  "round-robin did not reach this replica")
            sys.exit(1)
        if owner is not None and container != owner and forwarded < 1:
            print(f"[-] {container} (peer) logged no '{MCP_PEER_FORWARD_LOG_MESSAGE}' for the session; "
                  "requests landing on the non-owner replica were not routed to the owner")
            sys.exit(1)
        forward_note = "" if owner is None else f", peer-forwarded {forwarded} to the owner replica"
        print(f"[+] {container} ({role}): served {served} authenticated POST /mcp request(s){forward_note}")

    routing = "stateless upstream" if owner is None else f"{peer_forwards} cross-replica peer forward(s)"
    print(f"\n[+] One MCP session served by both replicas ({routing}), zero 404 session-not-found errors")
    print("=" * 70)
    print("✓ MULTI-REPLICA END-TO-END VERIFICATION PASSED (ZERO 404 ERRORS)!")
    print("=" * 70)

if __name__ == "__main__":
    main()
