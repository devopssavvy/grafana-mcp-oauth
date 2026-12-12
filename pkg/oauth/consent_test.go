package oauth_test

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/oauth"
)

var (
	consentTokenField = regexp.MustCompile(`name="consent_token" value="([^"]+)"`)
	refreshTarget     = regexp.MustCompile(`http-equiv="refresh" content="0;url=([^"]+)"`)
)

const consentRedirectURI = "http://127.0.0.1:9911/cb"

func newConsentEnv(t *testing.T, dedicated bool) (*tokenEnv, *http.ServeMux) {
	e := newTokenEnv(t, func(c *oauth.Config) {
		c.DisableConsent = false
		c.ForceDedicatedSession = dedicated
		c.BaseURL = "http://gw.example"
	})
	mux := http.NewServeMux()
	e.h.RegisterRoutes(mux)
	return e, mux
}

func serve(mux *http.ServeMux, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

func consentLogin(mux *http.ServeMux, clientID string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	_, challenge := generateTestPKCE()
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {consentRedirectURI}, "state": {"client-state"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	req := httptest.NewRequest(http.MethodGet, "http://gw.example/mcp/auth/login?"+q.Encode(), nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return serve(mux, req)
}

func consentSubmission(t *testing.T, page *httptest.ResponseRecorder, decision string) *http.Request {
	t.Helper()
	match := consentTokenField.FindStringSubmatch(page.Body.String())
	require.NotNil(t, match, "consent form expected")
	form := url.Values{"consent_token": {match[1]}, "decision": {decision}}
	req := httptest.NewRequest(http.MethodPost, "http://gw.example/mcp/auth/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://gw.example")
	for _, c := range page.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

func refreshLocation(t *testing.T, w *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	match := refreshTarget.FindStringSubmatch(w.Body.String())
	require.NotNil(t, match, "redirect page expected")
	u, err := url.Parse(html.UnescapeString(match[1]))
	require.NoError(t, err)
	return u
}

var browserCookie = &http.Cookie{Name: "grafana_session", Value: "browser_session_value_1"}

func TestConsent_NothingIsIssuedBeforeApproval(t *testing.T) {
	for _, dedicated := range []bool{false, true} {
		_, mux := newConsentEnv(t, dedicated)
		page := consentLogin(mux, `<script>x</script>`, browserCookie)

		require.Equal(t, http.StatusOK, page.Code)
		assert.Empty(t, page.Header().Get("Location"))
		body := page.Body.String()
		assert.Contains(t, body, consentRedirectURI)
		assert.Contains(t, body, "&lt;script&gt;", "client_id is shown escaped")
		assert.NotContains(t, body, "<script>")
		assert.NotContains(t, body, "mcp_code_")
		assert.Contains(t, page.Header().Get("Content-Security-Policy"), "form-action 'self'")
		assert.Equal(t, "DENY", page.Header().Get("X-Frame-Options"))

		cookies := page.Result().Cookies()
		require.Len(t, cookies, 1)
		assert.Equal(t, http.SameSiteStrictMode, cookies[0].SameSite)
		assert.True(t, cookies[0].HttpOnly)
	}
}

func TestConsent_ApproveWithSharedSessionIssuesACode(t *testing.T) {
	e, mux := newConsentEnv(t, false)
	req := consentSubmission(t, consentLogin(mux, "cli", browserCookie), "approve")
	req.AddCookie(browserCookie)

	target := refreshLocation(t, serve(mux, req))
	assert.Equal(t, "127.0.0.1:9911", target.Host)
	assert.Equal(t, "client-state", target.Query().Get("state"))

	authCode, err := e.st.GetAuthCode(context.Background(), target.Query().Get("code"))
	require.NoError(t, err)
	assert.True(t, authCode.SharedBrowserSession)
}

func TestConsent_ApproveInDedicatedModeStartsGrafanaLogin(t *testing.T) {
	_, mux := newConsentEnv(t, true)
	req := consentSubmission(t, consentLogin(mux, "cli"), "approve")

	w := serve(mux, req)
	target := refreshLocation(t, w)
	assert.Equal(t, "/login/generic_oauth", target.Path)

	callback := httptest.NewRequest(http.MethodGet, "http://gw.example"+target.Query().Get("redirectTo"), nil)
	for _, c := range w.Result().Cookies() {
		if c.Name == "mcp_auth_state" {
			callback.AddCookie(c)
		}
	}
	callback.AddCookie(&http.Cookie{Name: "grafana_session", Value: "newly_minted_session_value"})
	done := serve(mux, callback)
	require.Equal(t, http.StatusFound, done.Code)
	assert.Contains(t, done.Header().Get("Location"), consentRedirectURI+"?code=")
}

func TestConsent_Deny(t *testing.T) {
	_, mux := newConsentEnv(t, false)
	req := consentSubmission(t, consentLogin(mux, "cli", browserCookie), "deny")
	req.AddCookie(browserCookie)

	target := refreshLocation(t, serve(mux, req))
	assert.Equal(t, "access_denied", target.Query().Get("error"))
	assert.Equal(t, "client-state", target.Query().Get("state"))
	assert.Empty(t, target.Query().Get("code"))
}

func TestConsent_CSRFProtection(t *testing.T) {
	_, mux := newConsentEnv(t, false)

	for name, tamper := range map[string]func(*http.Request){
		"no consent cookie": func(r *http.Request) { r.Header.Del("Cookie") },
		"cross-site fetch":  func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"same-site sibling": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"foreign origin":    func(r *http.Request) { r.Header.Set("Origin", "http://elsewhere.example") },
		"opaque origin":     func(r *http.Request) { r.Header.Set("Origin", "null") },
	} {
		req := consentSubmission(t, consentLogin(mux, "cli", browserCookie), "approve")
		tamper(req)
		w := serve(mux, req)
		assert.Equal(t, http.StatusForbidden, w.Code, name)
		assert.NotContains(t, w.Body.String(), "mcp_code_", name)
	}

	// Another request's cookie does not authorize this one
	other := consentLogin(mux, "cli")
	req := consentSubmission(t, consentLogin(mux, "cli"), "approve")
	req.Header.Del("Cookie")
	req.AddCookie(other.Result().Cookies()[0])
	assert.Equal(t, http.StatusForbidden, serve(mux, req).Code)

	t.Run("an approval is single use", func(t *testing.T) {
		page := consentLogin(mux, "cli", browserCookie)
		first := consentSubmission(t, page, "approve")
		require.Equal(t, http.StatusOK, serve(mux, first).Code)
		assert.Equal(t, http.StatusBadRequest, serve(mux, consentSubmission(t, page, "approve")).Code)
	})

	t.Run("a consent token is not a callback state", func(t *testing.T) {
		page := consentLogin(mux, "cli")
		token := consentTokenField.FindStringSubmatch(page.Body.String())[1]
		callback := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+token, nil)
		callback.AddCookie(&http.Cookie{Name: "mcp_auth_state", Value: token})
		callback.AddCookie(browserCookie)
		w := serve(mux, callback)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Empty(t, w.Header().Get("Location"))
	})
}

func TestCallback_WhoKeepsTheGrafanaSession(t *testing.T) {
	const minted = "newly_minted_session_value"
	for _, tc := range []struct {
		name       string
		dedicated  bool
		original   string
		returned   string
		wantShared bool
		wantCookie string // "" untouched, "cleared", or the restored value
	}{
		{"dedicated without a browser session clears the cookie", true, "", minted, false, "cleared"},
		{"dedicated restores the browser session", true, "browser_session_value_1", minted, false, "browser_session_value_1"},
		{"no new session minted is shared and left alone", true, "browser_session_value_1", "browser_session_value_1", true, ""},
		{"shared mode leaves the new session with the browser", false, "", minted, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newConsentEnv(t, tc.dedicated)
			h := newTokenEnvHandlerWithoutConsent(t, e, tc.dedicated)

			_, challenge := generateTestPKCE()
			q := url.Values{
				"client_id": {"cli"}, "redirect_uri": {consentRedirectURI}, "prompt": {"login"},
				"code_challenge": {challenge}, "code_challenge_method": {"S256"},
			}
			login := httptest.NewRequest(http.MethodGet, "/mcp/auth/login?"+q.Encode(), nil)
			if tc.original != "" {
				login.AddCookie(&http.Cookie{Name: "grafana_session", Value: tc.original})
			}
			lw := httptest.NewRecorder()
			h.HandleLogin(lw, login)
			require.Equal(t, http.StatusFound, lw.Code)

			callback := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback", nil)
			for _, c := range lw.Result().Cookies() {
				if c.Name == "mcp_auth_state" {
					callback.AddCookie(c)
					callback.URL.RawQuery = "mcp_state=" + c.Value
				}
			}
			callback.AddCookie(&http.Cookie{Name: "grafana_session", Value: tc.returned})
			cw := httptest.NewRecorder()
			h.HandleCallback(cw, callback)
			require.Equal(t, http.StatusFound, cw.Code, cw.Body.String())

			got := ""
			for _, c := range cw.Result().Cookies() {
				if c.Name == "grafana_session" {
					got = c.Value
					if c.MaxAge < 0 {
						got = "cleared"
					}
				}
			}
			assert.Equal(t, tc.wantCookie, got)

			location, err := url.Parse(cw.Header().Get("Location"))
			require.NoError(t, err)
			authCode, err := e.st.GetAuthCode(context.Background(), location.Query().Get("code"))
			require.NoError(t, err)
			assert.Equal(t, tc.wantShared, authCode.SharedBrowserSession)
		})
	}
}

func newTokenEnvHandlerWithoutConsent(t *testing.T, e *tokenEnv, dedicated bool) *oauth.Handler {
	return oauth.NewHandler(oauth.Config{
		GrafanaURL:            e.grafana.server.URL,
		CIMDEnforcement:       "disabled",
		ForceDedicatedSession: dedicated,
		DisableConsent:        true,
	}, e.st)
}
