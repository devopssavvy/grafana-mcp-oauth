package oauth

import (
	"crypto/subtle"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/crypto"
	"grafana-mcp-oauth/pkg/store"
)

const (
	consentCookiePrefix = "mcp_consent_"
	consentPath         = "/mcp/auth"
	// pageContentSecurityPolicy keeps the consent form on this origin and the page out of frames.
	pageContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

// redirectFunc sends the browser to location.
type redirectFunc func(w http.ResponseWriter, r *http.Request, location string)

func redirectFound(w http.ResponseWriter, r *http.Request, location string) {
	// #nosec G710 -- callers pass a redirect_uri that passed the client's redirect policy, or the configured Grafana URL
	http.Redirect(w, r, location, http.StatusFound)
}

// redirectByRefresh navigates from a page instead of answering the consent form with a redirect.
// Browsers apply the form-action directive to every redirect that follows a form submission, and the
// Grafana single sign-on chain crosses origins this gateway cannot know.
func redirectByRefresh(w http.ResponseWriter, _ *http.Request, location string) {
	writePageHeaders(w)
	w.WriteHeader(http.StatusOK)
	escaped := html.EscapeString(location)
	// #nosec G705 -- location is escaped, and is either a validated client redirect_uri or the configured Grafana URL
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>Grafana MCP Login</title></head>
<body style="font-family:sans-serif;background:#111;color:#eee;padding:40px;">
<p>Redirecting. <a style="color:#8ab4f8" href="%s">Continue</a> if nothing happens.</p>
</body>
</html>`, escaped, escaped)
}

func writePageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Content-Security-Policy", pageContentSecurityPolicy)
}

type consentPage struct {
	Token       string
	ClientName  string
	ClientID    string
	Origin      string
	RedirectURI string
	Grafana     string
}

var consentTemplate = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Authorize MCP client</title></head>
<body style="font-family:sans-serif;background:#111;color:#eee;padding:24px;max-width:36rem;margin:auto;overflow-wrap:anywhere;">
<h2>Authorize MCP client</h2>
<p>An application asks to use Grafana at <code>{{.Grafana}}</code> with your account and permissions.</p>
<dl>
<dt>Client</dt><dd><strong>{{.ClientName}}</strong> ({{.Origin}})</dd>
<dt>Client ID</dt><dd><code>{{.ClientID}}</code></dd>
<dt>Redirect URI</dt><dd><code>{{.RedirectURI}}</code></dd>
</dl>
<p>Approve only if you started this login yourself.</p>
<form method="post" action="consent">
<input type="hidden" name="consent_token" value="{{.Token}}">
<button type="submit" name="decision" value="approve" style="padding:10px 24px;margin-right:12px;">Approve</button>
<button type="submit" name="decision" value="deny" style="padding:10px 24px;">Deny</button>
</form>
</body>
</html>`))

// consentCookieName is distinct per request, so logins started in parallel do not overwrite each other.
func consentCookieName(token string) string {
	return consentCookiePrefix + LogRef(token)
}

func (h *Handler) consentCookie(name, value string, maxAge int) *http.Cookie {
	// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     consentPath,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   h.cfg.CookieSecure,
		MaxAge:   maxAge,
	}
}

// requestConsent stores the authorization request and shows the user which client and redirect URI
// they are about to authorize. Nothing is issued until the page is submitted.
func (h *Handler) requestConsent(w http.ResponseWriter, r *http.Request, req *store.PendingAuthRequest, clientName, origin string) {
	token, err := crypto.GenerateRandomToken("mcp_cs_", 32)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	req.AwaitingConsent = true
	req.CreatedAt = time.Now()
	if err := h.store.SavePendingAuth(r.Context(), token, req, h.cfg.PendingAuthTTL); err != nil {
		h.cfg.Logger.Error("Failed to save authorization request awaiting consent", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	clientID := req.ClientID
	if clientID == "" {
		clientID = "(none)"
	}
	if clientName == "" {
		clientName = "Unnamed client"
	}

	http.SetCookie(w, h.consentCookie(consentCookieName(token), token, int(h.cfg.PendingAuthTTL.Seconds())))
	writePageHeaders(w)
	w.WriteHeader(http.StatusOK)
	if err := consentTemplate.Execute(w, consentPage{
		Token:       token,
		ClientName:  BoundedLogValue(clientName),
		ClientID:    BoundedLogValue(clientID),
		Origin:      origin,
		RedirectURI: req.RedirectURI,
		Grafana:     h.cfg.GrafanaPublicURL,
	}); err != nil {
		h.cfg.Logger.Warn("Failed to render consent page", "error", err)
	}
}

// consentOrigin tells the user how much the shown client name can be trusted.
func consentOrigin(kind clients.Kind) string {
	switch kind {
	case clients.KindRegistry:
		return "registered by the administrator"
	case clients.KindCIMD:
		return "name declared by the client's metadata document"
	default:
		return "unverified, self-declared"
	}
}

// sameOriginSubmission rejects a form posted from another site. The consent token in the matching
// cookie is the primary protection; this also covers an origin able to plant cookies on this host.
func (h *Handler) sameOriginSubmission(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	base, err := url.Parse(h.cfg.BaseURL)
	return err == nil && strings.EqualFold(u.Scheme, base.Scheme) && strings.EqualFold(u.Host, base.Host)
}

// HandleConsent processes the Approve or Deny submission of the consent page.
func (h *Handler) HandleConsent(w http.ResponseWriter, r *http.Request) {
	if !h.admitRequest(w, r, h.consentLimiter, "/mcp/auth/consent", func() {
		http.Error(w, "rate_limit_exceeded: too many requests, please try again later", http.StatusTooManyRequests)
	}) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid_request: invalid form data", http.StatusBadRequest)
		return
	}
	token := r.PostFormValue("consent_token")
	cookie, err := r.Cookie(consentCookieName(token))
	if token == "" || err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) != 1 || !h.sameOriginSubmission(r) {
		h.cfg.Logger.Warn("Consent submission rejected: cross-site or missing consent cookie")
		http.Error(w, "Authorization failed: this request did not come from your consent page. Start the login again.", http.StatusForbidden)
		return
	}
	http.SetCookie(w, h.consentCookie(cookie.Name, "", -1))

	req, err := h.store.GetAndDeletePendingAuth(r.Context(), token)
	if err != nil || !req.AwaitingConsent {
		http.Error(w, "Authorization request expired or already answered. Start the login again.", http.StatusBadRequest)
		return
	}
	// The client policy may have changed while the page was open
	redirectTarget, err := url.Parse(req.RedirectURI)
	if err != nil || !h.redirectAllowed(req.ClientID, req.RedirectURI) {
		http.Error(w, "invalid redirect target: not allowed for this client", http.StatusBadRequest)
		return
	}

	if r.PostFormValue("decision") != "approve" {
		q := redirectTarget.Query()
		q.Set("error", "access_denied")
		if req.ClientState != "" {
			q.Set("state", req.ClientState)
		}
		redirectTarget.RawQuery = q.Encode()
		redirectByRefresh(w, r, redirectTarget.String())
		return
	}

	req.AwaitingConsent = false
	h.authorize(w, r, req, redirectByRefresh)
}
