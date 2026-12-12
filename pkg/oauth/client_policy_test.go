package oauth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

const policyRegistryYAML = `
clients:
  - client_id: web-app
    client_name: Web App
    redirect_uris:
      - https://app.example.com/oauth/callback
  - client_id: named-cli
    client_name: Named CLI
`

const (
	policyLoopbackURI   = "http://127.0.0.1:53682/callback"
	policyRegisteredURI = "https://app.example.com/oauth/callback"
	policyForeignURI    = "https://evil.example.com/callback"
)

type policyEnv struct {
	h           *oauth.Handler
	cfg         oauth.Config
	st          *store.RedisSessionStore
	mockGrafana *httptest.Server
	cimdID      string
}

// newPolicyEnv builds a handler with the given protocols and the policy test registry, backed by
// the shared mock Grafana and miniredis from setupOAuthTestEnv plus a mock CIMD document server.
func newPolicyEnv(t *testing.T, protocols clients.Protocols, mutate ...func(*oauth.Config)) *policyEnv {
	t.Helper()
	base, st, mockGrafana := setupOAuthTestEnv(t)
	base.Close()
	t.Cleanup(mockGrafana.Close)

	mockCIMD := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/client.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":     fmt.Sprintf("http://%s/oauth/client.json", r.Host),
			"client_name":   "CIMD Client",
			"redirect_uris": []string{"http://127.0.0.1/callback"},
		})
	}))
	t.Cleanup(mockCIMD.Close)

	reg, err := clients.ParseRegistry([]byte(policyRegistryYAML))
	require.NoError(t, err)

	cfg := oauth.Config{
		DisableConsent:        true,
		BaseURL:               "http://localhost:8080",
		GrafanaURL:            mockGrafana.URL,
		GrafanaPublicURL:      mockGrafana.URL,
		CallbackBaseURL:       "http://localhost:8080/mcp/auth/callback",
		SessionTTL:            time.Hour,
		RefreshTTL:            24 * time.Hour,
		HTTPClient:            mockGrafana.Client(),
		RateLimitLoginRPM:     1000,
		RateLimitTokenRPM:     1000,
		ClientProtocols:       protocols,
		ClientRegistry:        reg,
		CIMDAllowInsecureHTTP: true,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	h := oauth.NewHandler(cfg, st)
	t.Cleanup(h.Close)
	return &policyEnv{h: h, cfg: cfg, st: st, mockGrafana: mockGrafana, cimdID: mockCIMD.URL + "/oauth/client.json"}
}

// replica returns a second handler that shares this environment's Redis store and mock Grafana but
// runs with a different client configuration, like a replica that has already picked up a changed
// registry or protocol set during a rollout.
func (e *policyEnv) replica(t *testing.T, protocols clients.Protocols, registryYAML string) *oauth.Handler {
	t.Helper()
	reg, err := clients.ParseRegistry([]byte(registryYAML))
	require.NoError(t, err)
	cfg := e.cfg
	cfg.ClientProtocols = protocols
	cfg.ClientRegistry = reg
	h := oauth.NewHandler(cfg, e.st)
	t.Cleanup(h.Close)
	return h
}

// authCodeKeys returns the authorization code keys currently stored in Redis.
func (e *policyEnv) authCodeKeys(t *testing.T) []string {
	t.Helper()
	keys, err := e.st.Client().Keys(context.Background(), "mcp:auth_code:*").Result()
	require.NoError(t, err)
	return keys
}

func (e *policyEnv) login(clientID, redirectURI, state string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	_, challenge := generateTestPKCE()
	q := url.Values{
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if clientID != "" {
		q.Set("client_id", clientID)
	}
	if state != "" {
		q.Set("state", state)
	}
	req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login?"+q.Encode(), nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.h.HandleLogin(rec, req)
	return rec
}

func (e *policyEnv) token(form url.Values) *httptest.ResponseRecorder {
	return tokenOn(e.h, form)
}

func (e *policyEnv) revoke(form url.Values) *httptest.ResponseRecorder {
	return revokeOn(e.h, form)
}

func tokenOn(h *oauth.Handler, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.HandleToken(rec, req)
	return rec
}

func revokeOn(h *oauth.Handler, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.HandleRevoke(rec, req)
	return rec
}

// callbackOn delivers the Grafana SSO callback for a login response to handler h, using the
// dedicated MCP Grafana session cookie.
func callbackOn(t *testing.T, h *oauth.Handler, loginRec *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "mcp_auth_state" {
			stateCookie = c
		}
	}
	require.NotNil(t, stateCookie)

	cbReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+stateCookie.Value, nil)
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})
	cbRec := httptest.NewRecorder()
	h.HandleCallback(cbRec, cbReq)
	return cbRec
}

// completeLogin runs login and callback and returns the authorization code redirect location.
func (e *policyEnv) completeLogin(t *testing.T, clientID, redirectURI, state string) *url.URL {
	t.Helper()
	rec := e.login(clientID, redirectURI, state)
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	cbRec := callbackOn(t, e.h, rec)
	require.Equal(t, http.StatusFound, cbRec.Code, cbRec.Body.String())
	loc, err := url.Parse(cbRec.Header().Get("Location"))
	require.NoError(t, err)
	return loc
}

func (e *policyEnv) saveRefreshSession(t *testing.T, refreshToken, clientID string) {
	t.Helper()
	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		ClientID:       clientID,
		GrafanaSession: "valid_grafana_session_123",
		AccessToken:    "mcp_at_for_" + refreshToken,
		RefreshToken:   refreshToken,
		ExpiresAt:      time.Now().Add(time.Hour),
	}
	ctx := context.Background()
	require.NoError(t, e.st.SaveSession(ctx, sess.AccessToken, sess, time.Hour))
	require.NoError(t, e.st.SaveRefreshTokenSession(ctx, refreshToken, sess, 24*time.Hour))
}

// Login outcomes asserted by the protocol matrix.
const (
	ok           = "302"
	badClient    = "invalid_client"
	loopbackOnly = "only local loopback"
	notReg       = "not registered for this client_id"
)

func TestClientPolicy_LoginMatrix(t *testing.T) {
	type outcomes [3]string // loopback, registered https, foreign https
	sets := []struct {
		name      string
		protocols clients.Protocols
		expect    map[string]outcomes
	}{
		{
			name:      "cimd,dcr",
			protocols: clients.Protocols{CIMD: true, DCR: true},
			expect: map[string]outcomes{
				"empty":           {badClient, badClient, badClient},
				"opaque":          {badClient, badClient, badClient},
				"grafana-mcp-cli": {ok, notReg, notReg},
				"web-app":         {notReg, ok, notReg},
				"named-cli":       {ok, notReg, notReg},
				"url":             {ok, loopbackOnly, loopbackOnly},
			},
		},
		{
			name:      "cimd",
			protocols: clients.Protocols{CIMD: true},
			expect: map[string]outcomes{
				"empty":           {badClient, badClient, badClient},
				"opaque":          {badClient, badClient, badClient},
				"grafana-mcp-cli": {badClient, badClient, badClient},
				"web-app":         {badClient, badClient, badClient},
				"named-cli":       {badClient, badClient, badClient},
				"url":             {ok, loopbackOnly, loopbackOnly},
			},
		},
		{
			name:      "dcr",
			protocols: clients.Protocols{DCR: true},
			expect: map[string]outcomes{
				"empty":           {badClient, badClient, badClient},
				"opaque":          {badClient, badClient, badClient},
				"grafana-mcp-cli": {ok, notReg, notReg},
				"web-app":         {notReg, ok, notReg},
				"named-cli":       {ok, notReg, notReg},
				"url":             {badClient, badClient, badClient},
			},
		},
		{
			name:      "unverified",
			protocols: clients.Protocols{Unverified: true},
			expect: map[string]outcomes{
				"empty":           {ok, loopbackOnly, loopbackOnly},
				"opaque":          {ok, loopbackOnly, loopbackOnly},
				"grafana-mcp-cli": {ok, loopbackOnly, loopbackOnly},
				"web-app":         {ok, loopbackOnly, loopbackOnly},
				"named-cli":       {ok, loopbackOnly, loopbackOnly},
				"url":             {ok, loopbackOnly, loopbackOnly},
			},
		},
		{
			name:      "cimd,dcr,unverified",
			protocols: clients.Protocols{CIMD: true, DCR: true, Unverified: true},
			expect: map[string]outcomes{
				"empty":           {ok, loopbackOnly, loopbackOnly},
				"opaque":          {ok, loopbackOnly, loopbackOnly},
				"grafana-mcp-cli": {ok, notReg, notReg},
				"web-app":         {notReg, ok, notReg},
				"named-cli":       {ok, notReg, notReg},
				"url":             {ok, loopbackOnly, loopbackOnly},
			},
		},
	}
	redirects := [3]string{policyLoopbackURI, policyRegisteredURI, policyForeignURI}

	for _, set := range sets {
		t.Run(set.name, func(t *testing.T) {
			env := newPolicyEnv(t, set.protocols)
			clientIDs := map[string]string{
				"empty":           "",
				"opaque":          "opaque-agent",
				"grafana-mcp-cli": clients.DefaultCLIClientID,
				"web-app":         "web-app",
				"named-cli":       "named-cli",
				"url":             env.cimdID,
			}
			for label, want := range set.expect {
				for i, redirect := range redirects {
					rec := env.login(clientIDs[label], redirect, "")
					name := fmt.Sprintf("client=%s redirect=%s", label, redirect)
					if want[i] == ok {
						assert.Equal(t, http.StatusFound, rec.Code, "%s: %s", name, rec.Body.String())
						assert.Contains(t, rec.Header().Get("Location"), "/login/generic_oauth", name)
						continue
					}
					assert.Equal(t, http.StatusBadRequest, rec.Code, name)
					assert.Contains(t, rec.Body.String(), want[i], name)
				}
			}
		})
	}
}

func TestClientPolicy_CallbackRedirectsToRegisteredHTTPSURI(t *testing.T) {
	env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true})

	loc := env.completeLogin(t, "web-app", policyRegisteredURI, "client-state-1")
	assert.Equal(t, "https", loc.Scheme)
	assert.Equal(t, "app.example.com", loc.Host)
	assert.Equal(t, "/oauth/callback", loc.Path)
	assert.True(t, strings.HasPrefix(loc.Query().Get("code"), "mcp_code_"))
	assert.Equal(t, "client-state-1", loc.Query().Get("state"))
}

func TestClientPolicy_SharedSessionShortcutRedirectsToRegisteredHTTPSURI(t *testing.T) {
	env := newPolicyEnv(t, clients.Protocols{DCR: true}, func(c *oauth.Config) { c.ForceDedicatedSession = false })

	rec := env.login("web-app", policyRegisteredURI, "st-2", &http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	loc, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "app.example.com", loc.Host)
	assert.NotEmpty(t, loc.Query().Get("code"))
	assert.Equal(t, "st-2", loc.Query().Get("state"))
}

func TestClientPolicy_RegistryClientCodeExchangeAndRefresh(t *testing.T) {
	env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true})
	verifier, _ := generateTestPKCE()

	loc := env.completeLogin(t, "web-app", policyRegisteredURI, "")
	code := loc.Query().Get("code")

	// Mismatched (but registered) client_id is rejected with invalid_grant
	mismatch := env.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"redirect_uri": {policyRegisteredURI}, "client_id": {"named-cli"},
	})
	assert.Equal(t, http.StatusBadRequest, mismatch.Code)
	assert.Contains(t, mismatch.Body.String(), "invalid_grant")

	loc = env.completeLogin(t, "web-app", policyRegisteredURI, "")
	rec := env.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "code_verifier": {verifier},
		"redirect_uri": {policyRegisteredURI}, "client_id": {"web-app"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var tok oauth.TokenResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&tok))
	require.NotEmpty(t, tok.RefreshToken)

	sess, err := env.st.GetSession(context.Background(), tok.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, "web-app", sess.ClientID)

	refresh := env.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}, "client_id": {"web-app"}})
	require.Equal(t, http.StatusOK, refresh.Code, refresh.Body.String())
	var refreshed oauth.TokenResponse
	require.NoError(t, json.NewDecoder(refresh.Body).Decode(&refreshed))

	mismatchRefresh := env.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshed.RefreshToken}, "client_id": {"named-cli"}})
	assert.Equal(t, http.StatusBadRequest, mismatchRefresh.Code)
	assert.Contains(t, mismatchRefresh.Body.String(), "invalid_grant")
}

func TestClientPolicy_VerificationRequiredRejectsMissingClientID(t *testing.T) {
	env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true})
	verifier, _ := generateTestPKCE()

	t.Run("token", func(t *testing.T) {
		loc := env.completeLogin(t, clients.DefaultCLIClientID, policyLoopbackURI, "")
		code := loc.Query().Get("code")
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {policyLoopbackURI}}
		rec := env.token(form)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
		assert.Contains(t, rec.Body.String(), "client_id parameter is required")

		// The code was not consumed by the rejected request
		form.Set("client_id", clients.DefaultCLIClientID)
		assert.Equal(t, http.StatusOK, env.token(form).Code)
	})

	t.Run("refresh", func(t *testing.T) {
		env.saveRefreshSession(t, "mcp_rt_policy_missing", "web-app")
		rec := env.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"mcp_rt_policy_missing"}})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
	})

	t.Run("revoke", func(t *testing.T) {
		env.saveRefreshSession(t, "mcp_rt_policy_revoke", "web-app")
		rec := env.revoke(url.Values{"token": {"mcp_rt_policy_revoke"}})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
	})
}

func TestClientPolicy_UnknownClientIDRejected(t *testing.T) {
	env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true})

	t.Run("refresh keeps the refresh token usable", func(t *testing.T) {
		env.saveRefreshSession(t, "mcp_rt_policy_unknown", "web-app")
		rec := env.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"mcp_rt_policy_unknown"}, "client_id": {"unknown-app"}})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
		assert.Contains(t, rec.Body.String(), "not recognized")

		retry := env.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"mcp_rt_policy_unknown"}, "client_id": {"web-app"}})
		assert.Equal(t, http.StatusOK, retry.Code, retry.Body.String())
	})

	t.Run("code exchange", func(t *testing.T) {
		rec := env.token(url.Values{"grant_type": {"authorization_code"}, "code": {"mcp_code_whatever"}, "client_id": {"unknown-app"}})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
	})

	t.Run("revoke", func(t *testing.T) {
		env.saveRefreshSession(t, "mcp_rt_policy_unknown_revoke", "web-app")
		// An unknown client_id still fails the binding check against the session's client_id
		rec := env.revoke(url.Values{"token": {"mcp_rt_policy_unknown_revoke"}, "client_id": {"unknown-app"}})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_grant")
		assert.Contains(t, rec.Body.String(), "client_id mismatch")

		revoked := env.revoke(url.Values{"token": {"mcp_rt_policy_unknown_revoke"}, "client_id": {"web-app"}})
		assert.Equal(t, http.StatusOK, revoked.Code)
		_, err := env.st.GetRefreshSession(context.Background(), "mcp_rt_policy_unknown_revoke")
		assert.Error(t, err)
	})
}

func TestClientPolicy_MetadataPerProtocolSet(t *testing.T) {
	sets := []clients.Protocols{
		{CIMD: true, DCR: true},
		{CIMD: true},
		{DCR: true},
		{Unverified: true},
		{CIMD: true, DCR: true, Unverified: true},
	}
	for _, p := range sets {
		t.Run(p.String(), func(t *testing.T) {
			env := newPolicyEnv(t, p)
			rec := httptest.NewRecorder()
			env.h.HandleAuthorizationServerMetadata(rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
			require.Equal(t, http.StatusOK, rec.Code)
			var meta map[string]any
			require.NoError(t, json.NewDecoder(rec.Body).Decode(&meta))

			assert.Equal(t, []any{"none"}, meta["token_endpoint_auth_methods_supported"])
			assert.Equal(t, []any{"none"}, meta["revocation_endpoint_auth_methods_supported"])

			if p.CIMD {
				assert.Equal(t, true, meta["client_id_metadata_document_supported"])
			} else {
				assert.NotContains(t, meta, "client_id_metadata_document_supported")
			}
			if p.DCR {
				assert.Equal(t, "http://localhost:8080/mcp/auth/register", meta["registration_endpoint"])
			} else {
				assert.NotContains(t, meta, "registration_endpoint")
			}
		})
	}
}

func TestClientPolicy_RegisterRouteGating(t *testing.T) {
	body := `{"redirect_uris":["http://127.0.0.1:5000/callback"]}`
	for _, tc := range []struct {
		protocols clients.Protocols
		want      int
	}{
		{clients.Protocols{CIMD: true}, http.StatusNotFound},
		{clients.Protocols{CIMD: true, Unverified: true}, http.StatusNotFound},
		{clients.Protocols{CIMD: true, DCR: true}, http.StatusCreated},
	} {
		t.Run(tc.protocols.String(), func(t *testing.T) {
			env := newPolicyEnv(t, tc.protocols)
			mux := http.NewServeMux()
			env.h.RegisterRoutes(mux)

			req := httptest.NewRequest(http.MethodPost, "/mcp/auth/register", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
		})
	}
}

func TestClientPolicy_LegacyCIMDEnforcementFallback(t *testing.T) {
	// A handler configured only through the legacy field keeps the legacy behaviour and exposes no DCR.
	env := newPolicyEnv(t, clients.Protocols{}, func(c *oauth.Config) { c.CIMDEnforcement = "required" })
	rec := env.login(clients.DefaultCLIClientID, policyLoopbackURI, "")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_client")

	env = newPolicyEnv(t, clients.Protocols{}, func(c *oauth.Config) { c.CIMDEnforcement = "permissive" })
	rec = env.login("opaque-agent", policyLoopbackURI, "")
	assert.Equal(t, http.StatusFound, rec.Code)
}

// registryWithoutWebApp keeps named-cli but drops web-app, as after an operator removed the client.
const registryWithoutWebApp = `
clients:
  - client_id: named-cli
`

// registryWithMovedWebApp keeps web-app but registers a different redirect URI for it.
const registryWithMovedWebApp = `
clients:
  - client_id: web-app
    redirect_uris:
      - https://app.example.com/oauth/new-callback
`

func TestClientPolicy_CallbackRejectsRedirectNoLongerAllowed(t *testing.T) {
	cases := []struct {
		name      string
		protocols clients.Protocols
		registry  string
	}{
		{name: "client removed from the registry", protocols: clients.Protocols{CIMD: true, DCR: true}, registry: registryWithoutWebApp},
		{name: "registered redirect URI changed", protocols: clients.Protocols{CIMD: true, DCR: true}, registry: registryWithMovedWebApp},
		{name: "dcr protocol disabled", protocols: clients.Protocols{CIMD: true}, registry: policyRegistryYAML},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true}, func(c *oauth.Config) { c.ForceDedicatedSession = true })
			changed := env.replica(t, tc.protocols, tc.registry)

			loginRec := env.login("web-app", policyRegisteredURI, "st-cb", &http.Cookie{Name: "grafana_session", Value: "original_browser_session"})
			require.Equal(t, http.StatusFound, loginRec.Code, loginRec.Body.String())

			cbRec := callbackOn(t, changed, loginRec)
			assert.Equal(t, http.StatusBadRequest, cbRec.Code)
			assert.Contains(t, cbRec.Body.String(), "not allowed for this client")
			assert.Empty(t, cbRec.Header().Get("Location"))
			assert.Empty(t, env.authCodeKeys(t), "a rejected callback must not leave an authorization code in Redis")

			var restored string
			for _, c := range cbRec.Result().Cookies() {
				if c.Name == "grafana_session" {
					restored = c.Value
				}
			}
			assert.Equal(t, "original_browser_session", restored, "the user's original browser session is restored on rejection")
		})
	}
}

// logoutRecordingGrafana is a mock Grafana that accepts the dedicated and original_* sessions on
// /api/user and records the session cookie of every /logout call. With failLogout set, /logout drops
// the connection so the upstream logout returns an error.
type logoutRecordingGrafana struct {
	srv        *httptest.Server
	failLogout bool
	mu         sync.Mutex
	loggedOut  []string
}

func newLogoutRecordingGrafana(t *testing.T, failLogout bool) *logoutRecordingGrafana {
	t.Helper()
	g := &logoutRecordingGrafana{failLogout: failLogout}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("grafana_session")
		switch r.URL.Path {
		case "/api/user":
			if err != nil || (cookie.Value != "valid_grafana_session_123" && !strings.HasPrefix(cookie.Value, "original_")) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(oauth.GrafanaUser{ID: 42, Login: "bob", OrgID: 1})
		case "/logout":
			if err == nil {
				g.mu.Lock()
				g.loggedOut = append(g.loggedOut, cookie.Value)
				g.mu.Unlock()
			}
			if g.failLogout {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, hjErr := hj.Hijack(); hjErr == nil {
						_ = conn.Close()
						return
					}
				}
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *logoutRecordingGrafana) logouts() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.loggedOut...)
}

func TestClientPolicy_RejectedCallbackLogsOutDedicatedSession(t *testing.T) {
	cases := []struct {
		name            string
		originalSession string
		failLogout      bool
		wantLogouts     []string
	}{
		{
			name:            "dedicated session is logged out after the original session is restored",
			originalSession: "original_browser_session",
			wantLogouts:     []string{"valid_grafana_session_123"},
		},
		{
			name:            "upstream logout failure still rejects the callback",
			originalSession: "original_browser_session",
			failLogout:      true,
			wantLogouts:     []string{"valid_grafana_session_123"},
		},
		{
			name:        "session is kept when there is no original browser session to restore",
			wantLogouts: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			grafana := newLogoutRecordingGrafana(t, tc.failLogout)
			env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true}, func(c *oauth.Config) {
				c.ForceDedicatedSession = true
				c.GrafanaURL = grafana.srv.URL
				c.GrafanaPublicURL = grafana.srv.URL
				c.HTTPClient = grafana.srv.Client()
			})
			changed := env.replica(t, clients.Protocols{CIMD: true, DCR: true}, registryWithoutWebApp)

			var cookies []*http.Cookie
			if tc.originalSession != "" {
				cookies = append(cookies, &http.Cookie{Name: "grafana_session", Value: tc.originalSession})
			}
			loginRec := env.login("web-app", policyRegisteredURI, "st-logout", cookies...)
			require.Equal(t, http.StatusFound, loginRec.Code, loginRec.Body.String())

			cbRec := callbackOn(t, changed, loginRec)
			assert.Equal(t, http.StatusBadRequest, cbRec.Code)
			assert.Contains(t, cbRec.Body.String(), "not allowed for this client")

			var restored string
			for _, c := range cbRec.Result().Cookies() {
				if c.Name == "grafana_session" {
					restored = c.Value
				}
			}
			assert.Equal(t, tc.originalSession, restored)

			// The HTTP client may retry an idempotent GET once after a dropped connection, so compare
			// the distinct sessions that were logged out.
			logouts := grafana.logouts()
			var distinct []string
			for _, v := range logouts {
				if !slices.Contains(distinct, v) {
					distinct = append(distinct, v)
				}
			}
			assert.Equal(t, tc.wantLogouts, distinct)
			assert.NotContains(t, logouts, "original_browser_session", "the user's original browser session is never logged out")
		})
	}
}

func TestClientPolicy_ProtocolChangeBetweenLoginAndToken(t *testing.T) {
	permissive := clients.Protocols{CIMD: true, DCR: true, Unverified: true}
	verifier, _ := generateTestPKCE()

	t.Run("code issued without client_id is not redeemable once verification is required", func(t *testing.T) {
		env := newPolicyEnv(t, permissive)
		strict := env.replica(t, clients.Protocols{CIMD: true, DCR: true}, policyRegistryYAML)

		loc := env.completeLogin(t, "", policyLoopbackURI, "")
		form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {policyLoopbackURI}}
		rec := tokenOn(strict, form)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "client_id parameter is required")

		// The rejection ran before the code was consumed
		assert.Equal(t, http.StatusOK, env.token(form).Code)
	})

	t.Run("refresh without client_id is rejected once verification is required", func(t *testing.T) {
		env := newPolicyEnv(t, permissive)
		strict := env.replica(t, clients.Protocols{CIMD: true, DCR: true}, policyRegistryYAML)

		env.saveRefreshSession(t, "mcp_rt_policy_downgrade", "")
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"mcp_rt_policy_downgrade"}}
		rec := tokenOn(strict, form)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")

		assert.Equal(t, http.StatusOK, env.token(form).Code, "the refresh token was not consumed by the rejection")
	})

	t.Run("code for a client removed from the registry is not redeemable", func(t *testing.T) {
		env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true})
		removed := env.replica(t, clients.Protocols{CIMD: true, DCR: true}, registryWithoutWebApp)

		loc := env.completeLogin(t, "web-app", policyRegisteredURI, "")
		form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {policyRegisteredURI}, "client_id": {"web-app"}}
		rec := tokenOn(removed, form)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
		assert.Contains(t, rec.Body.String(), "not recognized")
	})
}

func TestClientPolicy_RevokeByInadmissibleClient(t *testing.T) {
	cases := []struct {
		name      string
		protocols clients.Protocols
		registry  string
	}{
		{name: "client removed from the registry", protocols: clients.Protocols{CIMD: true, DCR: true}, registry: registryWithoutWebApp},
		{name: "dcr protocol disabled", protocols: clients.Protocols{CIMD: true}, registry: policyRegistryYAML},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true})
			changed := env.replica(t, tc.protocols, tc.registry)
			ctx := context.Background()

			env.saveRefreshSession(t, "mcp_rt_policy_removed", "web-app")

			// A different client_id still fails the binding check and revokes nothing
			mismatch := revokeOn(changed, url.Values{"token": {"mcp_rt_policy_removed"}, "client_id": {"named-cli"}})
			assert.Equal(t, http.StatusBadRequest, mismatch.Code)
			assert.Contains(t, mismatch.Body.String(), "invalid_grant")
			_, err := env.st.GetRefreshSession(ctx, "mcp_rt_policy_removed")
			require.NoError(t, err)

			// The client_id bound to the session can still revoke its own token
			rec := revokeOn(changed, url.Values{"token": {"mcp_rt_policy_removed"}, "client_id": {"web-app"}})
			assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			_, err = env.st.GetRefreshSession(ctx, "mcp_rt_policy_removed")
			assert.Error(t, err)
			_, err = env.st.GetSession(ctx, "mcp_at_for_mcp_rt_policy_removed")
			assert.Error(t, err, "the paired access token is revoked too")

			// Token and refresh grants keep rejecting the inadmissible client
			env.saveRefreshSession(t, "mcp_rt_policy_removed_refresh", "web-app")
			refresh := tokenOn(changed, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"mcp_rt_policy_removed_refresh"}, "client_id": {"web-app"}})
			assert.Equal(t, http.StatusBadRequest, refresh.Code)
			assert.Contains(t, refresh.Body.String(), "invalid_client")
		})
	}

	t.Run("token bound to an empty client_id stays revocable once verification is required", func(t *testing.T) {
		env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true, Unverified: true})
		strict := env.replica(t, clients.Protocols{CIMD: true, DCR: true}, policyRegistryYAML)
		ctx := context.Background()

		for _, tc := range []struct {
			name     string
			clientID string
		}{
			{name: "no client_id", clientID: ""},
			{name: "arbitrary client_id", clientID: "some-unrelated-client"},
			{name: "registered client_id", clientID: "web-app"},
		} {
			refreshToken := "mcp_rt_empty_bound_" + strings.ReplaceAll(tc.name, " ", "_")
			env.saveRefreshSession(t, refreshToken, "")

			form := url.Values{"token": {refreshToken}}
			if tc.clientID != "" {
				form.Set("client_id", tc.clientID)
			}
			rec := revokeOn(strict, form)
			assert.Equal(t, http.StatusOK, rec.Code, "%s: %s", tc.name, rec.Body.String())
			_, err := env.st.GetRefreshSession(ctx, refreshToken)
			assert.Error(t, err, "%s: refresh token is revoked", tc.name)
			_, err = env.st.GetSession(ctx, "mcp_at_for_"+refreshToken)
			assert.Error(t, err, "%s: paired access token is revoked", tc.name)
		}
	})

	t.Run("unknown token without client_id is still rejected when verification is required", func(t *testing.T) {
		env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true})
		rec := env.revoke(url.Values{"token": {"mcp_rt_does_not_exist"}})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "client_id parameter is required")
	})

	t.Run("bound token keeps the binding once verification is required", func(t *testing.T) {
		env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true, Unverified: true})
		strict := env.replica(t, clients.Protocols{CIMD: true, DCR: true}, policyRegistryYAML)
		ctx := context.Background()
		env.saveRefreshSession(t, "mcp_rt_bound_strict", "web-app")

		missing := revokeOn(strict, url.Values{"token": {"mcp_rt_bound_strict"}})
		assert.Equal(t, http.StatusBadRequest, missing.Code)
		assert.Contains(t, missing.Body.String(), "client_id parameter is required")

		mismatch := revokeOn(strict, url.Values{"token": {"mcp_rt_bound_strict"}, "client_id": {"named-cli"}})
		assert.Equal(t, http.StatusBadRequest, mismatch.Code)
		assert.Contains(t, mismatch.Body.String(), "invalid_grant")

		_, err := env.st.GetRefreshSession(ctx, "mcp_rt_bound_strict")
		require.NoError(t, err, "rejected revocations leave the bound token in place")

		rec := revokeOn(strict, url.Values{"token": {"mcp_rt_bound_strict"}, "client_id": {"web-app"}})
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		_, err = env.st.GetRefreshSession(ctx, "mcp_rt_bound_strict")
		assert.Error(t, err)
	})

	t.Run("client_id stays mandatory when verification is required", func(t *testing.T) {
		env := newPolicyEnv(t, clients.Protocols{CIMD: true, DCR: true})
		changed := env.replica(t, clients.Protocols{CIMD: true, DCR: true}, registryWithoutWebApp)
		env.saveRefreshSession(t, "mcp_rt_policy_removed_missing", "web-app")
		rec := revokeOn(changed, url.Values{"token": {"mcp_rt_policy_removed_missing"}})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "client_id parameter is required")
	})
}
