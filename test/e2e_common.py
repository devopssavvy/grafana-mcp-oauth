"""Helpers shared by the live E2E scripts."""

import hashlib
import html
import json
import os
import re
import subprocess
import time
import urllib.parse

CONSENT_TOKEN = re.compile(r'name="consent_token" value="([^"]+)"')
REFRESH_URL = re.compile(r'http-equiv="refresh" content="0;url=([^"]+)"')
APPROVE_BUTTON = "document.querySelector('button[value=approve]')"


def grafana_admin_password():
    """Returns the Grafana admin password the stack was started with."""
    password = os.environ.get("GF_ADMIN_PASSWORD")
    if not password:
        raise SystemExit("GF_ADMIN_PASSWORD must be set to the value the stack was started with")
    return password


def approve_consent(session, page, timeout=10):
    """Approves the consent page returned by /mcp/auth/login.

    Returns the URL the approval sends the browser to: Grafana SSO or the client redirect URI.
    """
    match = CONSENT_TOKEN.search(page.text)
    if page.status_code != 200 or not match:
        raise RuntimeError(f"Expected the consent page, got HTTP {page.status_code}: {page.text.strip()[:200]}")
    url = urllib.parse.urljoin(page.url, "consent")
    parsed = urllib.parse.urlparse(url)
    resp = session.post(
        url,
        data={"consent_token": match.group(1), "decision": "approve"},
        headers={"Origin": f"{parsed.scheme}://{parsed.netloc}"},
        allow_redirects=False,
        timeout=timeout,
    )
    refresh = REFRESH_URL.search(resp.text)
    if resp.status_code != 200 or not refresh:
        raise RuntimeError(f"Consent approval failed: HTTP {resp.status_code}: {resp.text.strip()[:200]}")
    return urllib.parse.urljoin(url, html.unescape(refresh.group(1)))


def login_and_approve(session, auth_url, timeout=10):
    """Opens auth_url with the user's browser session, approves consent and follows the redirects."""
    page = session.get(auth_url, allow_redirects=False, timeout=timeout)
    return session.get(approve_consent(session, page, timeout), allow_redirects=True, timeout=timeout)


def _orca_eval(expression):
    proc = subprocess.run(["orca", "eval", "--expression", expression, "--json"],
                          capture_output=True, text=True, timeout=30)
    try:
        return str(json.loads(proc.stdout)["result"]["result"])
    except (ValueError, KeyError, TypeError):
        return ""


def orca_login_and_approve(auth_url, done, timeout=15):
    """Opens auth_url in the active Orca browser tab and clicks Approve on the consent page.

    `done` is the threading.Event the loopback callback listener sets.
    """
    subprocess.run(["orca", "goto", "--url", auth_url], capture_output=True, text=True, timeout=60)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not done.is_set():
        if _orca_eval(f"{APPROVE_BUTTON} ? 'present' : 'absent'") == "present":
            _orca_eval(f"{APPROVE_BUTTON}.click()")
            print("[+] Clicked Approve on the consent page in the Orca browser")
            return
        time.sleep(0.5)
    print("[-] The consent page did not appear in the Orca browser")


def session_ref(session_id):
    """The short reference the proxy logs instead of an MCP session ID."""
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:12]
