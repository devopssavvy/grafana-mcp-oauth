package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/config"
	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

func setupOAuthTestEnv(t *testing.T) (*oauth.Handler, *store.RedisSessionStore, *httptest.Server) {
	// Mock Grafana Server
	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user" {
			cookie, err := r.Cookie("grafana_session")
			if err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"Unauthorized"}`))
				return
			}
			if cookie.Value == "valid_grafana_session_123" || strings.HasPrefix(cookie.Value, "original_") || cookie.Value == "valid_grafana_session_default" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(oauth.GrafanaUser{
					ID:    42,
					Email: "bob@company.com",
					Name:  "Bob Developer",
					Login: "bob",
					OrgID: 1,
				})
				return
			}
			if cookie.Value == "mismatched_user_session" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(oauth.GrafanaUser{
					ID:    99,
					Email: "alice@company.com",
					Name:  "Alice Admin",
					Login: "alice",
					OrgID: 1,
				})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Unauthorized"}`))
			return
		}
		if r.URL.Path == "/logout" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("super-secret-master-salt-1234567890"))
	require.NoError(t, err)

	cfg := oauth.Config{
		DisableConsent:   true,
		BaseURL:          "http://localhost:8080",
		GrafanaURL:       mockGrafana.URL,
		GrafanaPublicURL: mockGrafana.URL,
		CallbackBaseURL:  "http://localhost:8080/mcp/auth/callback",
		SessionTTL:       1 * time.Hour,
		RefreshTTL:       24 * time.Hour,
		HTTPClient:       mockGrafana.Client(),
		CIMDEnforcement:  "disabled",
	}

	h := oauth.NewHandler(cfg, st)
	return h, st, mockGrafana
}

func generateTestPKCE() (verifier string, challenge string) {
	verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	hSha := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hSha[:])
	return
}

func TestHandler_RFC9728_ProtectedResourceMetadata(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
	w := httptest.NewRecorder()

	h.HandleProtectedResourceMetadata(w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	var meta map[string]interface{}
	err := json.NewDecoder(w.Body).Decode(&meta)
	require.NoError(t, err)

	assert.Equal(t, "http://localhost:8080/mcp", meta["resource"])
	authServers, ok := meta["authorization_servers"].([]interface{})
	require.True(t, ok)
	assert.Contains(t, authServers, "http://localhost:8080")
}

func TestHandler_RFC8414_AuthorizationServerMetadata(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	w := httptest.NewRecorder()

	h.HandleAuthorizationServerMetadata(w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	var meta map[string]interface{}
	err := json.NewDecoder(w.Body).Decode(&meta)
	require.NoError(t, err)

	assert.Equal(t, "http://localhost:8080", meta["issuer"])
	assert.Equal(t, "http://localhost:8080/mcp/auth/login", meta["authorization_endpoint"])
	assert.Equal(t, "http://localhost:8080/mcp/auth/token", meta["token_endpoint"])
	assert.Equal(t, []interface{}{"S256"}, meta["code_challenge_methods_supported"])
}

func TestHandler_LoginRedirect_OpenRedirectProtection_And_PKCE(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	_, challenge := generateTestPKCE()

	// 1. Missing PKCE challenge must be rejected with 400 Bad Request
	reqNoPKCE := httptest.NewRequest(http.MethodGet, "/mcp/auth/login?redirect_uri=http://localhost:54321/callback", nil)
	wNoPKCE := httptest.NewRecorder()
	h.HandleLogin(wNoPKCE, reqNoPKCE)
	assert.Equal(t, http.StatusBadRequest, wNoPKCE.Code)
	assert.Contains(t, wNoPKCE.Body.String(), "code_challenge is required")

	// 2. Plain PKCE method must be rejected with 400 Bad Request (OAuth 2.1 BCP)
	reqPlainPKCE := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mcp/auth/login?redirect_uri=http://localhost:54321/callback&code_challenge=%s&code_challenge_method=plain", challenge), nil)
	wPlainPKCE := httptest.NewRecorder()
	h.HandleLogin(wPlainPKCE, reqPlainPKCE)
	assert.Equal(t, http.StatusBadRequest, wPlainPKCE.Code)
	assert.Contains(t, wPlainPKCE.Body.String(), "code_challenge_method must be S256")

	// 3. Malicious external redirect_uri must be rejected with 400 Bad Request
	reqMalicious := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mcp/auth/login?redirect_uri=https://evil.attacker.com/steal&code_challenge=%s&code_challenge_method=S256", challenge), nil)
	wMalicious := httptest.NewRecorder()
	h.HandleLogin(wMalicious, reqMalicious)
	assert.Equal(t, http.StatusBadRequest, wMalicious.Code)

	// 4. Valid loopback redirect_uri with S256 PKCE must succeed with 302 to Grafana and set mcp_auth_state cookie
	reqValid := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mcp/auth/login?redirect_uri=http://localhost:54321/callback&state=client_state_xyz&code_challenge=%s&code_challenge_method=S256", challenge), nil)
	wValid := httptest.NewRecorder()
	h.HandleLogin(wValid, reqValid)

	assert.Equal(t, http.StatusFound, wValid.Code)
	location := wValid.Header().Get("Location")
	assert.True(t, strings.HasPrefix(location, mockGrafana.URL+"/login/generic_oauth?redirect="))
	assert.True(t, strings.Contains(location, "mcp_state"))

	// Verify state cookie is set
	cookies := wValid.Result().Cookies()
	var stateCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "mcp_auth_state" {
			stateCookie = c
			break
		}
	}
	require.NotNil(t, stateCookie)
	assert.NotEmpty(t, stateCookie.Value)
	assert.True(t, stateCookie.HttpOnly)
}

func TestHandler_Callback_CSRFProtection_And_SessionValidation(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	_, challenge := generateTestPKCE()

	// 1. Initiate login
	loginReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mcp/auth/login?redirect_uri=http://localhost:54321/callback&state=s1&code_challenge=%s&code_challenge_method=S256", challenge), nil)
	loginRec := httptest.NewRecorder()
	h.HandleLogin(loginRec, loginReq)

	loc := loginRec.Header().Get("Location")
	u, _ := url.Parse(loc)
	cbURL, _ := url.Parse(u.Query().Get("redirect"))
	mcpState := cbURL.Query().Get("mcp_state")

	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "mcp_auth_state" {
			stateCookie = c
			break
		}
	}
	require.NotNil(t, stateCookie)

	// 2. Callback without state cookie (CSRF attack attempt) -> Rejected with 400
	cbReqNoCookie := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+mcpState, nil)
	cbReqNoCookie.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})
	cbRecNoCookie := httptest.NewRecorder()
	h.HandleCallback(cbRecNoCookie, cbReqNoCookie)
	assert.Equal(t, http.StatusBadRequest, cbRecNoCookie.Code)
	assert.Contains(t, cbRecNoCookie.Body.String(), "CSRF detected")

	// 3. Callback with state cookie but fake/expired Grafana session -> Rejected with 401
	cbReqFakeSession := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+mcpState, nil)
	cbReqFakeSession.AddCookie(stateCookie)
	cbReqFakeSession.AddCookie(&http.Cookie{Name: "grafana_session", Value: "forged_or_expired_cookie_token"})
	cbRecFakeSession := httptest.NewRecorder()
	h.HandleCallback(cbRecFakeSession, cbReqFakeSession)
	assert.Equal(t, http.StatusUnauthorized, cbRecFakeSession.Code)
}

func TestHandler_FullPKCE_AuthorizationCodeGrant(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	// 1. Client prepares PKCE: verifier and S256 challenge
	verifier, challenge := generateTestPKCE()

	loginURL := fmt.Sprintf("/mcp/auth/login?response_type=code&client_id=cursor&redirect_uri=http://127.0.0.1:45678/callback&code_challenge=%s&code_challenge_method=S256&state=state_abc", challenge)
	loginReq := httptest.NewRequest(http.MethodGet, loginURL, nil)
	loginRec := httptest.NewRecorder()
	h.HandleLogin(loginRec, loginReq)

	loc := loginRec.Header().Get("Location")
	u, _ := url.Parse(loc)
	cbURL, _ := url.Parse(u.Query().Get("redirect"))
	mcpState := cbURL.Query().Get("mcp_state")

	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "mcp_auth_state" {
			stateCookie = c
			break
		}
	}
	require.NotNil(t, stateCookie)

	// 2. Callback from Grafana with valid session and CSRF state cookie
	cbReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+mcpState, nil)
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(&http.Cookie{
		Name:  "grafana_session",
		Value: "valid_grafana_session_123",
	})
	cbRec := httptest.NewRecorder()
	h.HandleCallback(cbRec, cbReq)

	assert.Equal(t, http.StatusFound, cbRec.Code)
	agentTarget, err := url.Parse(cbRec.Header().Get("Location"))
	require.NoError(t, err)

	authCode := agentTarget.Query().Get("code")
	require.NotEmpty(t, authCode)
	assert.Equal(t, "state_abc", agentTarget.Query().Get("state"))

	// 3a. Token exchange with mismatched redirect_uri -> Rejected with 400
	formBadURI := url.Values{}
	formBadURI.Set("grant_type", "authorization_code")
	formBadURI.Set("code", authCode)
	formBadURI.Set("code_verifier", verifier)
	formBadURI.Set("client_id", "cursor")
	formBadURI.Set("redirect_uri", "http://127.0.0.1:9999/callback") // mismatch!

	tokenReqBad := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(formBadURI.Encode()))
	tokenReqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenRecBad := httptest.NewRecorder()
	h.HandleToken(tokenRecBad, tokenReqBad)
	assert.Equal(t, http.StatusBadRequest, tokenRecBad.Code)
	assert.Contains(t, tokenRecBad.Body.String(), "redirect_uri mismatch")

	// 3b. Redo callback to get a new one-time auth code (since old one was consumed)
	// (Re-initiate login to get fresh state)
	loginRec2 := httptest.NewRecorder()
	h.HandleLogin(loginRec2, loginReq)
	u2, _ := url.Parse(loginRec2.Header().Get("Location"))
	cbURL2, _ := url.Parse(u2.Query().Get("redirect"))
	mcpState2 := cbURL2.Query().Get("mcp_state")

	var stateCookie2 *http.Cookie
	for _, c := range loginRec2.Result().Cookies() {
		if c.Name == "mcp_auth_state" {
			stateCookie2 = c
			break
		}
	}
	cbReq2 := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+mcpState2, nil)
	cbReq2.AddCookie(stateCookie2)
	cbReq2.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})
	cbRec2 := httptest.NewRecorder()
	h.HandleCallback(cbRec2, cbReq2)
	agentTarget2, _ := url.Parse(cbRec2.Header().Get("Location"))
	authCode2 := agentTarget2.Query().Get("code")

	// 3c. Valid token exchange via POST /mcp/auth/token with matching client_id
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", authCode2)
	form.Set("code_verifier", verifier)
	form.Set("client_id", "cursor")
	form.Set("redirect_uri", "http://127.0.0.1:45678/callback")

	tokenReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenRec := httptest.NewRecorder()
	h.HandleToken(tokenRec, tokenReq)

	assert.Equal(t, http.StatusOK, tokenRec.Code)
	assert.Equal(t, "no-store", tokenRec.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", tokenRec.Header().Get("Pragma"))

	var tokResp oauth.TokenResponse
	err = json.NewDecoder(tokenRec.Body).Decode(&tokResp)
	require.NoError(t, err)

	assert.NotEmpty(t, tokResp.AccessToken)
	assert.NotEmpty(t, tokResp.RefreshToken)
	assert.Equal(t, "Bearer", tokResp.TokenType)

	// 4. Verify session exists in store with grafana_session
	sess, err := st.GetSession(tokenReq.Context(), tokResp.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, "bob", sess.Username)
	assert.Equal(t, "valid_grafana_session_123", sess.GrafanaSession)
}

func TestHandler_AuthCodeGrant_ClientIDBinding_StrictEnforcement(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	verifier, challenge := generateTestPKCE()

	// 1. Issue authorization code bound to client_id "bound-agent-client"
	authCode := "mcp_code_bound_test_123"
	authCtx := &store.AuthCodeContext{
		GrafanaSession:      "valid_grafana_session_123",
		UserInfo:            &store.GrafanaUser{ID: 10, Login: "alice", Email: "alice@example.com"},
		ClientID:            "bound-agent-client",
		RedirectURI:         "http://127.0.0.1:54321/callback",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(time.Minute),
	}
	err := st.SaveAuthCode(t.Context(), authCode, authCtx, time.Minute)
	require.NoError(t, err)

	// Case A: Missing client_id on code exchange must be rejected with 400 invalid_client
	formMissing := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"code_verifier": {verifier},
		"redirect_uri":  {"http://127.0.0.1:54321/callback"},
	}
	reqMissing := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(formMissing.Encode()))
	reqMissing.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recMissing := httptest.NewRecorder()
	h.HandleToken(recMissing, reqMissing)
	assert.Equal(t, http.StatusBadRequest, recMissing.Code)
	assert.Contains(t, recMissing.Body.String(), "invalid_client")
	assert.Contains(t, recMissing.Body.String(), "client_id parameter is required")

	// Re-save code for next case (since code is consumed atomically on attempt)
	err = st.SaveAuthCode(t.Context(), authCode, authCtx, time.Minute)
	require.NoError(t, err)

	// Case B: Mismatched client_id on code exchange must be rejected with 400 invalid_grant
	formMismatch := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"code_verifier": {verifier},
		"client_id":     {"attacker-client"},
		"redirect_uri":  {"http://127.0.0.1:54321/callback"},
	}
	reqMismatch := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(formMismatch.Encode()))
	reqMismatch.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recMismatch := httptest.NewRecorder()
	h.HandleToken(recMismatch, reqMismatch)
	assert.Equal(t, http.StatusBadRequest, recMismatch.Code)
	assert.Contains(t, recMismatch.Body.String(), "invalid_grant")
	assert.Contains(t, recMismatch.Body.String(), "client_id mismatch")

	// Re-save code for successful case
	err = st.SaveAuthCode(t.Context(), authCode, authCtx, time.Minute)
	require.NoError(t, err)

	// Case C: Matching client_id succeeds
	formValid := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"code_verifier": {verifier},
		"client_id":     {"bound-agent-client"},
		"redirect_uri":  {"http://127.0.0.1:54321/callback"},
	}
	reqValid := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(formValid.Encode()))
	reqValid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recValid := httptest.NewRecorder()
	h.HandleToken(recValid, reqValid)
	assert.Equal(t, http.StatusOK, recValid.Code)
}

func TestHandler_RefreshTokenGrant(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	ctx := t.Context()
	oldAccessToken := "mcp_at_old_token_111"
	oldRefreshToken := "mcp_rt_old_refresh_222"

	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		GrafanaSession: "valid_grafana_session_123",
		RefreshToken:   oldRefreshToken,
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	err := st.SaveSession(ctx, oldAccessToken, sess, 1*time.Hour)
	require.NoError(t, err)
	err = st.SaveRefreshTokenSession(ctx, oldRefreshToken, sess, 24*time.Hour)
	require.NoError(t, err)

	// Case 1: Valid refresh token exchange
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", oldRefreshToken)

	tokenReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenRec := httptest.NewRecorder()

	h.HandleToken(tokenRec, tokenReq)

	assert.Equal(t, http.StatusOK, tokenRec.Code)
	assert.Equal(t, "no-store", tokenRec.Header().Get("Cache-Control"))

	var resp oauth.TokenResponse
	err = json.NewDecoder(tokenRec.Body).Decode(&resp)
	require.NoError(t, err)

	assert.NotEmpty(t, resp.AccessToken)
	assert.NotEqual(t, oldAccessToken, resp.AccessToken)
	assert.NotEmpty(t, resp.RefreshToken)
	assert.NotEqual(t, oldRefreshToken, resp.RefreshToken)

	// Verify old refresh token was consumed (atomic single-use rotation)
	_, err = st.GetAndDeleteRefreshSession(ctx, oldRefreshToken)
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken)

	// Verify new access token is active
	newSess, err := st.GetSession(ctx, resp.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, "bob", newSess.Username)
	assert.Equal(t, "valid_grafana_session_123", newSess.GrafanaSession)

	// Case 2: a consumed refresh token is rejected with 400 invalid_grant (RFC 6749 Section 5.2)
	reuseForm := url.Values{}
	reuseForm.Set("grant_type", "refresh_token")
	reuseForm.Set("refresh_token", oldRefreshToken)
	reuseReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(reuseForm.Encode()))
	reuseReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reuseRec := httptest.NewRecorder()
	h.HandleToken(reuseRec, reuseReq)
	assert.Equal(t, http.StatusBadRequest, reuseRec.Code)
	assert.Contains(t, reuseRec.Body.String(), `"error":"invalid_grant"`)
	assert.Contains(t, reuseRec.Body.String(), "refresh token is invalid, expired, or already used")

	// Case 3: Grafana session expired (rotation unsupported, user lookup fails) -> 400 invalid_grant
	expiredAccessToken := "mcp_at_expired_grafana"
	expiredRefreshToken := "mcp_rt_expired_grafana"
	expiredSess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		GrafanaSession: "expired_or_revoked_session",
		RefreshToken:   expiredRefreshToken,
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	_ = st.SaveSession(ctx, expiredAccessToken, expiredSess, 1*time.Hour)
	_ = st.SaveRefreshTokenSession(ctx, expiredRefreshToken, expiredSess, 24*time.Hour)

	formExpired := url.Values{}
	formExpired.Set("grant_type", "refresh_token")
	formExpired.Set("refresh_token", expiredRefreshToken)

	tokenReqExpired := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(formExpired.Encode()))
	tokenReqExpired.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenRecExpired := httptest.NewRecorder()

	h.HandleToken(tokenRecExpired, tokenReqExpired)
	assert.Equal(t, http.StatusBadRequest, tokenRecExpired.Code)
	assert.Contains(t, tokenRecExpired.Body.String(), `"error":"invalid_grant"`)
	assert.Contains(t, tokenRecExpired.Body.String(), "associated Grafana session has expired or was revoked")
}

func TestHandler_BodySizeLimit_OnTokenEndpoint(t *testing.T) {
	h, _, _ := setupOAuthTestEnv(t)
	defer h.Close()

	// Send an oversized body (> 64KB)
	hugeData := strings.Repeat("a", 70*1024)
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("huge", hugeData)

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleToken(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "body exceeds size limit")
}

func TestHandler_InvalidGrafanaSessionFormat(t *testing.T) {
	h, st, _ := setupOAuthTestEnv(t)
	defer h.Close()

	ctx := context.Background()
	state := "mcp_st_session_format_test"
	reqAuth := &store.PendingAuthRequest{
		ClientID:            "client-1",
		RedirectURI:         "http://127.0.0.1:4000/cb",
		CodeChallenge:       "challenge_val",
		CodeChallengeMethod: "S256",
		CreatedAt:           time.Now(),
	}
	err := st.SavePendingAuth(ctx, state, reqAuth, 10*time.Minute)
	require.NoError(t, err)

	// Callback with malicious/malformed cookie containing injection characters
	req := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+state, nil)
	req.AddCookie(&http.Cookie{Name: "mcp_auth_state", Value: state})
	req.AddCookie(&http.Cookie{Name: "grafana_session", Value: "session; injected_attr=1\r\n"})
	rec := httptest.NewRecorder()

	h.HandleCallback(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid session token format")
}

func TestHandler_RateLimiting(t *testing.T) {
	h, _, _ := setupOAuthTestEnv(t)
	defer h.Close()

	// Exhaust rate limit on /mcp/auth/login (limit 60 reqs/min)
	clientIP := "198.51.100.5"
	var lastCode int
	for i := 0; i < 65; i++ {
		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login?redirect_uri=http://localhost:54321/cb&code_challenge=xyz&code_challenge_method=S256", nil)
		req.RemoteAddr = clientIP + ":12345"
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)
		lastCode = rec.Code
	}

	assert.Equal(t, http.StatusTooManyRequests, lastCode, "Request exceeding rate limit must receive 429 Too Many Requests")
}

func TestHandler_CIMD_Enforcement(t *testing.T) {
	// Set up mock Grafana server
	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(oauth.GrafanaUser{
				ID:    1,
				Login: "alice",
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mockGrafana.Close()

	// Set up mock CIMD server
	mockCIMD := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/client.json" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"client_id":     fmt.Sprintf("http://%s/oauth/client.json", r.Host),
				"client_name":   "Valid MCP Client",
				"redirect_uris": []string{"http://127.0.0.1/callback", "http://localhost/callback"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockCIMD.Close()

	validClientID := fmt.Sprintf("%s/oauth/client.json", mockCIMD.URL)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("super-secret-master-salt-1234567890"))
	require.NoError(t, err)

	verifier, challenge := generateTestPKCE()

	t.Run("required mode: missing client_id is rejected", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:        true,
			BaseURL:               "http://localhost:8080",
			GrafanaURL:            mockGrafana.URL,
			CIMDEnforcement:       "required",
			CIMDAllowInsecureHTTP: true,
		}, st)
		defer h.Close()

		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login?redirect_uri=http://127.0.0.1:54321/callback&code_challenge="+challenge+"&code_challenge_method=S256", nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "client_id is required")
	})

	t.Run("required mode: non-URL client_id is rejected", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:        true,
			BaseURL:               "http://localhost:8080",
			GrafanaURL:            mockGrafana.URL,
			CIMDEnforcement:       "required",
			CIMDAllowInsecureHTTP: true,
		}, st)
		defer h.Close()

		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login?client_id=plain-string-agent&redirect_uri=http://127.0.0.1:54321/callback&code_challenge="+challenge+"&code_challenge_method=S256", nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
	})

	t.Run("required mode: redirect_uri not in metadata is rejected", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:        true,
			BaseURL:               "http://localhost:8080",
			GrafanaURL:            mockGrafana.URL,
			CIMDEnforcement:       "required",
			CIMDAllowInsecureHTTP: true,
		}, st)
		defer h.Close()

		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mcp/auth/login?client_id=%s&redirect_uri=http://127.0.0.1:54321/unauthorized-path&code_challenge=%s&code_challenge_method=S256", url.QueryEscape(validClientID), challenge), nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "client metadata document could not be fetched or verified")
	})

	t.Run("required mode: valid CIMD with dynamic loopback port succeeds", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:        true,
			BaseURL:               "http://localhost:8080",
			GrafanaURL:            mockGrafana.URL,
			CIMDEnforcement:       "required",
			CIMDAllowInsecureHTTP: true,
		}, st)
		defer h.Close()

		// Uses ephemeral port 59182 on 127.0.0.1, matching document's http://127.0.0.1/callback per RFC 8252 Sec 7.3
		loginURI := fmt.Sprintf("/mcp/auth/login?client_id=%s&redirect_uri=%s&code_challenge=%s&code_challenge_method=S256",
			url.QueryEscape(validClientID),
			url.QueryEscape("http://127.0.0.1:59182/callback"),
			challenge,
		)
		req := httptest.NewRequest(http.MethodGet, loginURI, nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Contains(t, rec.Header().Get("Location"), "/login/generic_oauth")

		// Extract mcp_auth_state cookie
		var stateCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "mcp_auth_state" {
				stateCookie = c
				break
			}
		}
		require.NotNil(t, stateCookie)

		// Complete callback
		cbReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+stateCookie.Value, nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_session_12345"})
		cbRec := httptest.NewRecorder()
		h.HandleCallback(cbRec, cbReq)

		assert.Equal(t, http.StatusFound, cbRec.Code)
		cbLoc := cbRec.Header().Get("Location")
		assert.Contains(t, cbLoc, "http://127.0.0.1:59182/callback?code=mcp_code_")

		u, err := url.Parse(cbLoc)
		require.NoError(t, err)
		authCode := u.Query().Get("code")
		require.NotEmpty(t, authCode)

		// Token exchange with matching client_id
		tokenBody := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {authCode},
			"code_verifier": {verifier},
			"redirect_uri":  {"http://127.0.0.1:59182/callback"},
			"client_id":     {validClientID},
		}
		tokReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(tokenBody.Encode()))
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokRec := httptest.NewRecorder()
		h.HandleToken(tokRec, tokReq)

		assert.Equal(t, http.StatusOK, tokRec.Code)
		var tokResp oauth.TokenResponse
		err = json.NewDecoder(tokRec.Body).Decode(&tokResp)
		require.NoError(t, err)
		assert.NotEmpty(t, tokResp.AccessToken)
	})

	t.Run("token exchange with mismatched client_id fails", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:        true,
			BaseURL:               "http://localhost:8080",
			GrafanaURL:            mockGrafana.URL,
			CIMDEnforcement:       "required",
			CIMDAllowInsecureHTTP: true,
		}, st)
		defer h.Close()

		loginURI := fmt.Sprintf("/mcp/auth/login?client_id=%s&redirect_uri=%s&code_challenge=%s&code_challenge_method=S256",
			url.QueryEscape(validClientID),
			url.QueryEscape("http://127.0.0.1:59182/callback"),
			challenge,
		)
		req := httptest.NewRequest(http.MethodGet, loginURI, nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		var stateCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "mcp_auth_state" {
				stateCookie = c
				break
			}
		}
		require.NotNil(t, stateCookie)

		cbReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+stateCookie.Value, nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_session_12345"})
		cbRec := httptest.NewRecorder()
		h.HandleCallback(cbRec, cbReq)
		require.Equal(t, http.StatusFound, cbRec.Code)

		u, err := url.Parse(cbRec.Header().Get("Location"))
		require.NoError(t, err)
		authCode := u.Query().Get("code")

		// Token exchange with wrong client_id
		tokenBody := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {authCode},
			"code_verifier": {verifier},
			"redirect_uri":  {"http://127.0.0.1:59182/callback"},
			"client_id":     {"https://imposter.example.com/client.json"},
		}
		tokReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(tokenBody.Encode()))
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokRec := httptest.NewRecorder()
		h.HandleToken(tokRec, tokReq)

		assert.Equal(t, http.StatusBadRequest, tokRec.Code)
		assert.Contains(t, tokRec.Body.String(), "client_id mismatch")
	})

	t.Run("token exchange missing client_id under required mode is rejected", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:        true,
			BaseURL:               "http://localhost:8080",
			GrafanaURL:            mockGrafana.URL,
			CIMDEnforcement:       "required",
			CIMDAllowInsecureHTTP: true,
		}, st)
		defer h.Close()

		loginURI := fmt.Sprintf("/mcp/auth/login?client_id=%s&redirect_uri=%s&code_challenge=%s&code_challenge_method=S256",
			url.QueryEscape(validClientID),
			url.QueryEscape("http://127.0.0.1:59182/callback"),
			challenge,
		)
		req := httptest.NewRequest(http.MethodGet, loginURI, nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		var stateCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "mcp_auth_state" {
				stateCookie = c
				break
			}
		}
		require.NotNil(t, stateCookie)

		cbReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+stateCookie.Value, nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_session_12345"})
		cbRec := httptest.NewRecorder()
		h.HandleCallback(cbRec, cbReq)
		require.Equal(t, http.StatusFound, cbRec.Code)

		u, err := url.Parse(cbRec.Header().Get("Location"))
		require.NoError(t, err)
		authCode := u.Query().Get("code")

		// Token exchange without client_id parameter
		tokenBody := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {authCode},
			"code_verifier": {verifier},
			"redirect_uri":  {"http://127.0.0.1:59182/callback"},
		}
		tokReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(tokenBody.Encode()))
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokRec := httptest.NewRecorder()
		h.HandleToken(tokRec, tokReq)

		assert.Equal(t, http.StatusBadRequest, tokRec.Code)
		assert.Contains(t, tokRec.Body.String(), "client_id parameter is required")
	})

	t.Run("token exchange with valid client_id stores client_id in session", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:        true,
			BaseURL:               "http://localhost:8080",
			GrafanaURL:            mockGrafana.URL,
			CIMDEnforcement:       "required",
			CIMDAllowInsecureHTTP: true,
		}, st)
		defer h.Close()

		loginURI := fmt.Sprintf("/mcp/auth/login?client_id=%s&redirect_uri=%s&code_challenge=%s&code_challenge_method=S256",
			url.QueryEscape(validClientID),
			url.QueryEscape("http://127.0.0.1:59182/callback"),
			challenge,
		)
		req := httptest.NewRequest(http.MethodGet, loginURI, nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		var stateCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "mcp_auth_state" {
				stateCookie = c
				break
			}
		}
		require.NotNil(t, stateCookie)

		cbReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+stateCookie.Value, nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_session_12345"})
		cbRec := httptest.NewRecorder()
		h.HandleCallback(cbRec, cbReq)
		require.Equal(t, http.StatusFound, cbRec.Code)

		u, err := url.Parse(cbRec.Header().Get("Location"))
		require.NoError(t, err)
		authCode := u.Query().Get("code")

		// Token exchange with valid client_id parameter
		tokenBody := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {authCode},
			"code_verifier": {verifier},
			"redirect_uri":  {"http://127.0.0.1:59182/callback"},
			"client_id":     {validClientID},
		}
		tokReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(tokenBody.Encode()))
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokRec := httptest.NewRecorder()
		h.HandleToken(tokRec, tokReq)

		assert.Equal(t, http.StatusOK, tokRec.Code)
		var resp oauth.TokenResponse
		require.NoError(t, json.NewDecoder(tokRec.Body).Decode(&resp))
		assert.NotEmpty(t, resp.AccessToken)

		sess, err := st.GetSession(context.Background(), resp.AccessToken)
		require.NoError(t, err)
		assert.Equal(t, validClientID, sess.ClientID)
	})

	t.Run("RFC 8414 metadata advertises CIMD support", func(t *testing.T) {
		hRequired := oauth.NewHandler(oauth.Config{
			DisableConsent:  true,
			BaseURL:         "http://localhost:8080",
			CIMDEnforcement: "required",
		}, st)
		defer hRequired.Close()

		rec := httptest.NewRecorder()
		hRequired.HandleAuthorizationServerMetadata(rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		var meta map[string]interface{}
		err := json.NewDecoder(rec.Body).Decode(&meta)
		require.NoError(t, err)
		assert.Equal(t, true, meta["client_id_metadata_document_supported"])

		hDisabled := oauth.NewHandler(oauth.Config{
			DisableConsent:  true,
			BaseURL:         "http://localhost:8080",
			CIMDEnforcement: "disabled",
		}, st)
		defer hDisabled.Close()

		rec2 := httptest.NewRecorder()
		hDisabled.HandleAuthorizationServerMetadata(rec2, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
		var meta2 map[string]interface{}
		err = json.NewDecoder(rec2.Body).Decode(&meta2)
		require.NoError(t, err)
		assert.Nil(t, meta2["client_id_metadata_document_supported"])
	})
}

func TestHandler_RefreshToken_CIMD_Required(t *testing.T) {
	_, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	h := oauth.NewHandler(oauth.Config{
		DisableConsent:   true,
		BaseURL:          "http://localhost:8080",
		GrafanaURL:       mockGrafana.URL,
		GrafanaPublicURL: mockGrafana.URL,
		SessionTTL:       1 * time.Hour,
		RefreshTTL:       24 * time.Hour,
		CIMDEnforcement:  "required",
		HTTPClient:       mockGrafana.Client(),
	}, st)
	defer h.Close()

	ctx := context.Background()
	clientID := "https://trusted-client.example.com/client.json"

	t.Run("missing client_id is rejected with 400 invalid_client", func(t *testing.T) {
		rt := "mcp_rt_req_missing"
		sess := &store.SessionData{
			UserID:         "42",
			Username:       "bob",
			ClientID:       clientID,
			GrafanaSession: "valid_grafana_session_123",
			RefreshToken:   rt,
			ExpiresAt:      time.Now().Add(1 * time.Hour),
		}
		require.NoError(t, st.SaveSession(ctx, "mcp_at_req_missing", sess, 1*time.Hour))
		require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()

		h.HandleToken(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
		assert.Contains(t, rec.Body.String(), "client_id parameter is required")

		// Verify refresh token was NOT prematurely consumed, allowing client to retry with valid client_id
		retryForm := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
			"client_id":     {clientID},
		}
		retryReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(retryForm.Encode()))
		retryReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		retryRec := httptest.NewRecorder()
		h.HandleToken(retryRec, retryReq)
		assert.Equal(t, http.StatusOK, retryRec.Code)
	})

	t.Run("mismatched client_id is rejected with 400 invalid_grant", func(t *testing.T) {
		rt := "mcp_rt_req_mismatch"
		sess := &store.SessionData{
			UserID:         "42",
			Username:       "bob",
			ClientID:       clientID,
			GrafanaSession: "valid_grafana_session_123",
			RefreshToken:   rt,
			ExpiresAt:      time.Now().Add(1 * time.Hour),
		}
		require.NoError(t, st.SaveSession(ctx, "mcp_at_req_mismatch", sess, 1*time.Hour))
		require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
			"client_id":     {"https://rogue-client.example.com/client.json"},
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()

		h.HandleToken(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_grant")
		assert.Contains(t, rec.Body.String(), "client_id mismatch")
	})

	t.Run("matching client_id succeeds and preserves client_id", func(t *testing.T) {
		rt := "mcp_rt_req_match"
		sess := &store.SessionData{
			UserID:         "42",
			Username:       "bob",
			ClientID:       clientID,
			GrafanaSession: "valid_grafana_session_123",
			RefreshToken:   rt,
			ExpiresAt:      time.Now().Add(1 * time.Hour),
		}
		require.NoError(t, st.SaveSession(ctx, "mcp_at_req_match", sess, 1*time.Hour))
		require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
			"client_id":     {clientID},
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()

		h.HandleToken(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)

		var resp oauth.TokenResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.NotEmpty(t, resp.AccessToken)
		assert.NotEmpty(t, resp.RefreshToken)

		// Verify client_id in newly issued access token session
		newSess, err := st.GetSession(ctx, resp.AccessToken)
		require.NoError(t, err)
		assert.Equal(t, clientID, newSess.ClientID)

		// Verify client_id in rotated refresh token session
		rotSess, err := st.GetAndDeleteRefreshSession(ctx, resp.RefreshToken)
		require.NoError(t, err)
		assert.Equal(t, clientID, rotSess.ClientID)
	})

	t.Run("empty session client_id is rejected with 400 invalid_grant when CIMD is required", func(t *testing.T) {
		rt := "mcp_rt_req_empty_sess"
		sess := &store.SessionData{
			UserID:         "42",
			Username:       "bob",
			ClientID:       "", // Empty client_id in stored session
			GrafanaSession: "valid_grafana_session_123",
			RefreshToken:   rt,
			ExpiresAt:      time.Now().Add(1 * time.Hour),
		}
		require.NoError(t, st.SaveSession(ctx, "mcp_at_req_empty_sess", sess, 1*time.Hour))
		require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
			"client_id":     {clientID},
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()

		h.HandleToken(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_grant")
		assert.Contains(t, rec.Body.String(), "client_id mismatch")
	})
}

func TestHandler_RefreshToken_CIMD_Permissive(t *testing.T) {
	_, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	h := oauth.NewHandler(oauth.Config{
		DisableConsent:   true,
		BaseURL:          "http://localhost:8080",
		GrafanaURL:       mockGrafana.URL,
		GrafanaPublicURL: mockGrafana.URL,
		SessionTTL:       1 * time.Hour,
		RefreshTTL:       24 * time.Hour,
		CIMDEnforcement:  "permissive",
		HTTPClient:       mockGrafana.Client(),
	}, st)
	defer h.Close()

	ctx := context.Background()
	clientID := "https://trusted-client.example.com/client.json"

	t.Run("missing client_id is allowed under permissive mode for non-CIMD session", func(t *testing.T) {
		rt := "mcp_rt_perm_missing"
		sess := &store.SessionData{
			UserID:         "42",
			Username:       "bob",
			ClientID:       "", // Non-CIMD session
			GrafanaSession: "valid_grafana_session_123",
			RefreshToken:   rt,
			ExpiresAt:      time.Now().Add(1 * time.Hour),
		}
		require.NoError(t, st.SaveSession(ctx, "mcp_at_perm_missing", sess, 1*time.Hour))
		require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()

		h.HandleToken(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("missing client_id is rejected under permissive mode when session has bound client_id", func(t *testing.T) {
		rt := "mcp_rt_perm_bound_missing"
		sess := &store.SessionData{
			UserID:         "42",
			Username:       "bob",
			ClientID:       clientID, // CIMD-bound session
			GrafanaSession: "valid_grafana_session_123",
			RefreshToken:   rt,
			ExpiresAt:      time.Now().Add(1 * time.Hour),
		}
		require.NoError(t, st.SaveSession(ctx, "mcp_at_perm_bound_missing", sess, 1*time.Hour))
		require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()

		h.HandleToken(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_client")
	})

	t.Run("mismatched client_id is rejected under permissive mode", func(t *testing.T) {
		rt := "mcp_rt_perm_mismatch"
		sess := &store.SessionData{
			UserID:         "42",
			Username:       "bob",
			ClientID:       clientID,
			GrafanaSession: "valid_grafana_session_123",
			RefreshToken:   rt,
			ExpiresAt:      time.Now().Add(1 * time.Hour),
		}
		require.NoError(t, st.SaveSession(ctx, "mcp_at_perm_mismatch", sess, 1*time.Hour))
		require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
			"client_id":     {"https://rogue-client.example.com/client.json"},
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()

		h.HandleToken(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid_grant")
		assert.Contains(t, rec.Body.String(), "client_id mismatch")
	})
}

func TestHandler_CookieSecure_Configuration(t *testing.T) {
	_, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	challenge := "E9Melhoa2OwvFrGMTJguCH5rtx64KAIUUrJJiah95_I"

	t.Run("CookieSecure false sets cookie Secure false", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:   true,
			BaseURL:          "http://localhost:8080",
			GrafanaURL:       mockGrafana.URL,
			GrafanaPublicURL: mockGrafana.URL,
			CallbackBaseURL:  "http://localhost:8080/mcp/auth/callback",
			CookieSecure:     false,
			PendingAuthTTL:   5 * time.Minute,
			CIMDEnforcement:  "disabled",
		}, st)
		defer h.Close()

		loginURI := fmt.Sprintf("/mcp/auth/login?redirect_uri=%s&code_challenge=%s&code_challenge_method=S256",
			url.QueryEscape("http://127.0.0.1:59182/callback"),
			challenge,
		)
		req := httptest.NewRequest(http.MethodGet, loginURI, nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		var stateCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "mcp_auth_state" {
				stateCookie = c
				break
			}
		}
		require.NotNil(t, stateCookie)
		assert.False(t, stateCookie.Secure, "CookieSecure=false should yield Secure=false")

		// Callback clearing cookie
		cbReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+stateCookie.Value, nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})
		cbRec := httptest.NewRecorder()
		h.HandleCallback(cbRec, cbReq)

		var clearCookie *http.Cookie
		for _, c := range cbRec.Result().Cookies() {
			if c.Name == "mcp_auth_state" {
				clearCookie = c
				break
			}
		}
		require.NotNil(t, clearCookie)
		assert.False(t, clearCookie.Secure, "Cookie deletion should match CookieSecure=false")
	})

	t.Run("CookieSecure true sets cookie Secure true", func(t *testing.T) {
		h := oauth.NewHandler(oauth.Config{
			DisableConsent:   true,
			BaseURL:          "https://example.com",
			GrafanaURL:       mockGrafana.URL,
			GrafanaPublicURL: mockGrafana.URL,
			CallbackBaseURL:  "https://example.com/mcp/auth/callback",
			CookieSecure:     true,
			PendingAuthTTL:   5 * time.Minute,
			CIMDEnforcement:  "disabled",
		}, st)
		defer h.Close()

		loginURI := fmt.Sprintf("/mcp/auth/login?redirect_uri=%s&code_challenge=%s&code_challenge_method=S256",
			url.QueryEscape("http://127.0.0.1:59182/callback"),
			challenge,
		)
		req := httptest.NewRequest(http.MethodGet, loginURI, nil)
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)
		require.Equal(t, http.StatusFound, rec.Code)

		var stateCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "mcp_auth_state" {
				stateCookie = c
				break
			}
		}
		require.NotNil(t, stateCookie)
		assert.True(t, stateCookie.Secure, "CookieSecure=true should yield Secure=true")

		// Callback clearing cookie
		cbReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+stateCookie.Value, nil)
		cbReq.AddCookie(stateCookie)
		cbReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})
		cbRec := httptest.NewRecorder()
		h.HandleCallback(cbRec, cbReq)

		var clearCookie *http.Cookie
		for _, c := range cbRec.Result().Cookies() {
			if c.Name == "mcp_auth_state" {
				clearCookie = c
				break
			}
		}
		require.NotNil(t, clearCookie)
		assert.True(t, clearCookie.Secure, "Cookie deletion should match CookieSecure=true")
	})
}

func TestHandler_RateLimiter_ForwardedHeaders_UntrustedPeer(t *testing.T) {
	_, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	// Rate limit login to 2 RPM
	h := oauth.NewHandler(oauth.Config{
		DisableConsent:    true,
		BaseURL:           "http://localhost:8080",
		GrafanaURL:        mockGrafana.URL,
		GrafanaPublicURL:  mockGrafana.URL,
		CallbackBaseURL:   "http://localhost:8080/mcp/auth/callback",
		RateLimitLoginRPM: 2,
		CIMDEnforcement:   "disabled",
		TrustedProxies:    config.ParseTrustedProxies("10.0.0.0/8"),
	}, st)
	defer h.Close()

	challenge := "E9Melhoa2OwvFrGMTJguCH5rtx64KAIUUrJJiah95_I"
	loginURI := fmt.Sprintf("/mcp/auth/login?redirect_uri=%s&code_challenge=%s&code_challenge_method=S256",
		url.QueryEscape("http://127.0.0.1:59182/callback"),
		challenge,
	)

	// Attacker at 203.0.113.1 attempts to bypass rate limiting by rotating X-Forwarded-For
	for i := 1; i <= 2; i++ {
		req := httptest.NewRequest(http.MethodGet, loginURI, nil)
		req.RemoteAddr = "203.0.113.1:12345"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		rec := httptest.NewRecorder()
		h.HandleLogin(rec, req)
		assert.Equal(t, http.StatusFound, rec.Code)
	}

	// Third request from same RemoteAddr with a different spoofed XFF must be rate limited!
	reqBlocked := httptest.NewRequest(http.MethodGet, loginURI, nil)
	reqBlocked.RemoteAddr = "203.0.113.1:12345"
	reqBlocked.Header.Set("X-Forwarded-For", "198.51.100.99")
	recBlocked := httptest.NewRecorder()
	h.HandleLogin(recBlocked, reqBlocked)
	assert.Equal(t, http.StatusTooManyRequests, recBlocked.Code)
}

func TestHandler_Login_GrafanaRedirectionParametersAndCookies(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	_, challenge := generateTestPKCE()

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mcp/auth/login?redirect_uri=http://localhost:54321/callback&state=state_test&code_challenge=%s&code_challenge_method=S256", challenge), nil)
	rec := httptest.NewRecorder()
	h.HandleLogin(rec, req)

	assert.Equal(t, http.StatusFound, rec.Code)
	location := rec.Header().Get("Location")
	locURL, err := url.Parse(location)
	require.NoError(t, err)

	// Grafana expects redirectTo or redirect_to query parameters
	redirectToParam := locURL.Query().Get("redirectTo")
	redirect_toParam := locURL.Query().Get("redirect_to")
	assert.NotEmpty(t, redirectToParam, "redirectTo parameter must be set for Grafana compatibility")
	assert.NotEmpty(t, redirect_toParam, "redirect_to parameter must be set for Grafana compatibility")

	// Grafana's ValidateRedirectTo requires relative path (starts with /), not absolute URL
	assert.True(t, strings.HasPrefix(redirectToParam, "/mcp/auth/callback"), "redirectTo must be a relative path for Grafana ValidateRedirectTo")
	assert.True(t, strings.HasPrefix(redirect_toParam, "/mcp/auth/callback"), "redirect_to must be a relative path for Grafana ValidateRedirectTo")

	// Verify redirect_to and redirectTo cookies are set with Path: "/"
	cookies := rec.Result().Cookies()
	var redirectToCookie, redirect_toCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "redirectTo" {
			redirectToCookie = c
		}
		if c.Name == "redirect_to" {
			redirect_toCookie = c
		}
	}
	require.NotNil(t, redirectToCookie, "redirectTo cookie must be set for Grafana")
	require.NotNil(t, redirect_toCookie, "redirect_to cookie must be set for Grafana")
	assert.Equal(t, "/", redirectToCookie.Path)
	assert.Equal(t, "/", redirect_toCookie.Path)
}

func TestHandler_Login_ActiveGrafanaSession_ImmediateAuthorization(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	verifier, challenge := generateTestPKCE()

	// 1. When an active, valid grafana_session is present, HandleLogin must directly issue authorization code
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mcp/auth/login?redirect_uri=http://127.0.0.1:54321/callback&state=state_active_session&code_challenge=%s&code_challenge_method=S256", challenge), nil)
	req.AddCookie(&http.Cookie{
		Name:  "grafana_session",
		Value: "valid_grafana_session_123",
	})
	rec := httptest.NewRecorder()
	h.HandleLogin(rec, req)

	assert.Equal(t, http.StatusFound, rec.Code)
	location := rec.Header().Get("Location")
	locURL, err := url.Parse(location)
	require.NoError(t, err)

	// Must redirect directly to agent loopback, NOT to Grafana!
	assert.Equal(t, "127.0.0.1:54321", locURL.Host)
	assert.Equal(t, "/callback", locURL.Path)
	assert.Equal(t, "state_active_session", locURL.Query().Get("state"))
	code := locURL.Query().Get("code")
	require.NotEmpty(t, code, "Authorization code must be provided in callback redirect")

	// 2. Token exchange with the issued code must succeed
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", "http://127.0.0.1:54321/callback")

	tokenReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenRec := httptest.NewRecorder()
	h.HandleToken(tokenRec, tokenReq)

	assert.Equal(t, http.StatusOK, tokenRec.Code)
	var resp oauth.TokenResponse
	err = json.NewDecoder(tokenRec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotEmpty(t, resp.AccessToken)

	// 3. When prompt=login is passed, it forces Grafana SSO login even if session is present
	reqPrompt := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mcp/auth/login?prompt=login&redirect_uri=http://127.0.0.1:54321/callback&state=state_prompt&code_challenge=%s&code_challenge_method=S256", challenge), nil)
	reqPrompt.AddCookie(&http.Cookie{
		Name:  "grafana_session",
		Value: "valid_grafana_session_123",
	})
	recPrompt := httptest.NewRecorder()
	h.HandleLogin(recPrompt, reqPrompt)

	assert.Equal(t, http.StatusFound, recPrompt.Code)
	promptLoc := recPrompt.Header().Get("Location")
	assert.Contains(t, promptLoc, "/login/generic_oauth")
}

func TestHandler_RefreshTokenGrant_WithGrafanaRotation(t *testing.T) {
	// Setup Grafana server with rotation support
	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user/auth-tokens/rotate" {
			cookie, err := r.Cookie("grafana_session")
			if err != nil || cookie.Value != "valid_grafana_session_123" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"Unauthorized"}`))
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     "grafana_session",
				Value:    "rotated_grafana_session_888",
				Path:     "/",
				HttpOnly: true,
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if r.URL.Path == "/api/user" {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(oauth.GrafanaUser{
				ID:    42,
				Email: "bob@company.com",
				Name:  "Bob Developer",
				Login: "bob",
				OrgID: 1,
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockGrafana.Close()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("test-master-secret-32-bytes-long!"))
	require.NoError(t, err)

	h := oauth.NewHandler(oauth.Config{
		DisableConsent:  true,
		BaseURL:         "http://localhost:8080",
		GrafanaURL:      mockGrafana.URL,
		CIMDEnforcement: "disabled",
	}, st)

	ctx := t.Context()
	oldAT := "at_pre_rot"
	oldRT := "rt_pre_rot"

	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		GrafanaSession: "valid_grafana_session_123",
		RefreshToken:   oldRT,
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, oldAT, sess, 1*time.Hour))
	require.NoError(t, st.SaveRefreshTokenSession(ctx, oldRT, sess, 24*time.Hour))

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", oldRT)

	tokenReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenRec := httptest.NewRecorder()

	h.HandleToken(tokenRec, tokenReq)
	assert.Equal(t, http.StatusOK, tokenRec.Code)

	var resp oauth.TokenResponse
	require.NoError(t, json.NewDecoder(tokenRec.Body).Decode(&resp))
	assert.NotEmpty(t, resp.AccessToken)
	assert.NotEmpty(t, resp.RefreshToken)

	// Verify that the new access token session has the rotated Grafana session cookie
	newSess, err := st.GetSession(ctx, resp.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, "rotated_grafana_session_888", newSess.GrafanaSession, "Access token session must store rotated Grafana cookie")
	assert.False(t, newSess.LastRotatedAt.IsZero(), "LastRotatedAt must be updated on rotation")

	// Verify that the new refresh token session also has the rotated Grafana session cookie
	refSess, err := st.GetAndDeleteRefreshSession(ctx, resp.RefreshToken)
	require.NoError(t, err)
	assert.Equal(t, "rotated_grafana_session_888", refSess.GrafanaSession, "Refresh token session must store rotated Grafana cookie")

	// A session that Grafana rejects on rotation is answered with 400 invalid_grant (RFC 6749 Section 5.2)
	revokedRT := "rt_revoked_upstream"
	revokedSess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		GrafanaSession: "revoked_grafana_session",
		RefreshToken:   revokedRT,
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveRefreshTokenSession(ctx, revokedRT, revokedSess, 24*time.Hour))

	revokedForm := url.Values{}
	revokedForm.Set("grant_type", "refresh_token")
	revokedForm.Set("refresh_token", revokedRT)
	revokedReq := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(revokedForm.Encode()))
	revokedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokedRec := httptest.NewRecorder()
	h.HandleToken(revokedRec, revokedReq)
	assert.Equal(t, http.StatusBadRequest, revokedRec.Code)
	assert.Contains(t, revokedRec.Body.String(), `"error":"invalid_grant"`)
	assert.Contains(t, revokedRec.Body.String(), "associated Grafana session has expired or was revoked")
}

func TestHandleLogin_PreservesOriginalBrowserSessionWithPromptLogin(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	_, challenge := generateTestPKCE()

	loginReq := httptest.NewRequest(
		http.MethodGet,
		"/mcp/auth/login?prompt=login&redirect_uri=http://127.0.0.1:54321/callback&code_challenge="+challenge+"&code_challenge_method=S256&client_id=test-client",
		nil,
	)
	loginReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "original_web_cookie_111"})
	loginReq.AddCookie(&http.Cookie{Name: "grafana_session_expiry", Value: "1795317550"})

	loginRec := httptest.NewRecorder()
	h.HandleLogin(loginRec, loginReq)

	assert.Equal(t, http.StatusFound, loginRec.Code)
	assert.Contains(t, loginRec.Header().Get("Location"), "/login/generic_oauth")

	// Verify state cookie was set
	var stateCookie string
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "mcp_auth_state" {
			stateCookie = c.Value
			break
		}
	}
	require.NotEmpty(t, stateCookie)

	// Verify that PendingAuthRequest preserved the original browser session
	pending, err := st.GetPendingAuth(ctx, stateCookie)
	require.NoError(t, err)
	assert.Equal(t, "original_web_cookie_111", pending.OriginalBrowserSession)
	assert.Equal(t, "1795317550", pending.OriginalBrowserSessionExpiry)
}

func TestHandleCallback_RestoresOriginalBrowserSession(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	state := "mcp_st_restore_test_999"

	futureExpiry := strconv.FormatInt(time.Now().Add(24*time.Hour).Unix(), 10)
	pendingReq := &store.PendingAuthRequest{
		ClientID:                     "test-client",
		RedirectURI:                  "http://127.0.0.1:54321/callback",
		ClientState:                  "custom-state",
		CodeChallenge:                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod:          "S256",
		OriginalBrowserSession:       "original_web_cookie_111",
		OriginalBrowserSessionExpiry: futureExpiry,
		CreatedAt:                    time.Now(),
	}
	require.NoError(t, st.SavePendingAuth(ctx, state, pendingReq, 15*time.Minute))

	// Simulate callback carrying new dedicated session cookie from Grafana
	callbackReq := httptest.NewRequest(
		http.MethodGet,
		"/mcp/auth/callback?mcp_state="+state,
		nil,
	)
	callbackReq.AddCookie(&http.Cookie{Name: "mcp_auth_state", Value: state})
	callbackReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"}) // Accepted by mockGrafana

	callbackRec := httptest.NewRecorder()
	h.HandleCallback(callbackRec, callbackReq)

	assert.Equal(t, http.StatusFound, callbackRec.Code)
	location := callbackRec.Header().Get("Location")
	assert.Contains(t, location, "http://127.0.0.1:54321/callback?code=")

	// Verify that response cookies restore the original browser session
	var restoredSession, restoredExpiry string
	for _, c := range callbackRec.Result().Cookies() {
		if c.Name == "grafana_session" && c.Value != "" {
			restoredSession = c.Value
		} else if c.Name == "grafana_session_expiry" && c.Value != "" {
			restoredExpiry = c.Value
		}
	}
	assert.Equal(t, "original_web_cookie_111", restoredSession, "Browser cookie must be restored to original web session")
	assert.Equal(t, futureExpiry, restoredExpiry, "Browser expiry cookie must be restored to original expiry")

	// Verify that MCP authorization code was issued with the NEW dedicated Grafana session
	u, err := url.Parse(location)
	require.NoError(t, err)
	code := u.Query().Get("code")
	require.NotEmpty(t, code)

	authCtx, err := st.GetAuthCode(ctx, code)
	require.NoError(t, err)
	assert.Equal(t, "valid_grafana_session_123", authCtx.GrafanaSession, "MCP client must receive the newly minted dedicated Grafana session")
}

func TestHandleLogin_ForceDedicatedSession_PreservesOriginalBrowserSessionWithoutPromptLogin(t *testing.T) {
	_, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	cfg := oauth.Config{
		DisableConsent:        true,
		BaseURL:               "http://localhost:8080",
		GrafanaURL:            mockGrafana.URL,
		GrafanaPublicURL:      mockGrafana.URL,
		CallbackBaseURL:       "http://localhost:8080/mcp/auth/callback",
		SessionTTL:            1 * time.Hour,
		RefreshTTL:            24 * time.Hour,
		HTTPClient:            mockGrafana.Client(),
		CIMDEnforcement:       "disabled",
		ForceDedicatedSession: true,
	}
	h := oauth.NewHandler(cfg, st)
	defer h.Close()

	ctx := context.Background()
	_, challenge := generateTestPKCE()

	// Request has an active grafana_session cookie and does NOT have prompt=login
	loginReq := httptest.NewRequest(
		http.MethodGet,
		"/mcp/auth/login?redirect_uri=http://127.0.0.1:54321/callback&code_challenge="+challenge+"&code_challenge_method=S256&client_id=test-client",
		nil,
	)
	loginReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "original_web_cookie_default"})
	loginReq.AddCookie(&http.Cookie{Name: "grafana_session_expiry", Value: "1795317999"})

	loginRec := httptest.NewRecorder()
	h.HandleLogin(loginRec, loginReq)

	// In ForceDedicatedSession mode, it must redirect to Grafana login even without prompt=login
	assert.Equal(t, http.StatusFound, loginRec.Code)
	assert.Contains(t, loginRec.Header().Get("Location"), "/login/generic_oauth")

	// Verify state cookie was set
	var stateCookie string
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "mcp_auth_state" {
			stateCookie = c.Value
			break
		}
	}
	require.NotEmpty(t, stateCookie)

	// Verify that PendingAuthRequest preserved the original browser session
	pending, err := st.GetPendingAuth(ctx, stateCookie)
	require.NoError(t, err)
	assert.Equal(t, "original_web_cookie_default", pending.OriginalBrowserSession)
	assert.Equal(t, "1795317999", pending.OriginalBrowserSessionExpiry)
}

func TestHandler_CookiePath_Custom(t *testing.T) {
	_, st, mockGrafana := setupOAuthTestEnv(t)
	defer mockGrafana.Close()

	customCookiePath := "/grafana/"
	cfg := oauth.Config{
		DisableConsent:        true,
		BaseURL:               "http://localhost:8080",
		GrafanaURL:            mockGrafana.URL,
		GrafanaPublicURL:      mockGrafana.URL,
		CallbackBaseURL:       "http://localhost:8080/mcp/auth/callback",
		SessionTTL:            1 * time.Hour,
		RefreshTTL:            24 * time.Hour,
		HTTPClient:            mockGrafana.Client(),
		CIMDEnforcement:       "disabled",
		ForceDedicatedSession: true,
		CookiePath:            customCookiePath,
	}
	h := oauth.NewHandler(cfg, st)
	defer h.Close()

	ctx := context.Background()
	_, challenge := generateTestPKCE()

	// 1. Verify HandleLogin sets redirect_to with custom cookie path
	loginReq := httptest.NewRequest(
		http.MethodGet,
		"/mcp/auth/login?redirect_uri=http://127.0.0.1:54321/callback&code_challenge="+challenge+"&code_challenge_method=S256&client_id=test-client",
		nil,
	)
	loginRec := httptest.NewRecorder()
	h.HandleLogin(loginRec, loginReq)
	assert.Equal(t, http.StatusFound, loginRec.Code)

	var foundRedirectTo, foundRedirect_to bool
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "redirectTo" {
			assert.Equal(t, customCookiePath, c.Path)
			foundRedirectTo = true
		}
		if c.Name == "redirect_to" {
			assert.Equal(t, customCookiePath, c.Path)
			foundRedirect_to = true
		}
	}
	assert.True(t, foundRedirectTo)
	assert.True(t, foundRedirect_to)

	// 2. Verify HandleCallback restores grafana_session with custom cookie path
	state := "mcp_st_custom_path_test_1"
	futureExpiry := strconv.FormatInt(time.Now().Add(24*time.Hour).Unix(), 10)
	pendingReq := &store.PendingAuthRequest{
		ClientID:                     "test-client",
		RedirectURI:                  "http://127.0.0.1:54321/callback",
		ClientState:                  "custom-state",
		CodeChallenge:                challenge,
		CodeChallengeMethod:          "S256",
		OriginalBrowserSession:       "original_web_session_999",
		OriginalBrowserSessionExpiry: futureExpiry,
		CreatedAt:                    time.Now(),
	}
	require.NoError(t, st.SavePendingAuth(ctx, state, pendingReq, 15*time.Minute))

	callbackReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+state, nil)
	callbackReq.AddCookie(&http.Cookie{Name: "mcp_auth_state", Value: state})
	callbackReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})

	callbackRec := httptest.NewRecorder()
	h.HandleCallback(callbackRec, callbackReq)
	assert.Equal(t, http.StatusFound, callbackRec.Code)

	var foundSession, foundExpiry bool
	for _, c := range callbackRec.Result().Cookies() {
		if c.Name == "grafana_session" && c.Value == "original_web_session_999" {
			assert.Equal(t, customCookiePath, c.Path)
			foundSession = true
		}
		if c.Name == "grafana_session_expiry" && c.Value == futureExpiry {
			assert.Equal(t, customCookiePath, c.Path)
			foundExpiry = true
		}
	}
	assert.True(t, foundSession, "Restored grafana_session must use custom CookiePath")
	assert.True(t, foundExpiry, "Restored grafana_session_expiry must use custom CookiePath")
}

func TestHandleLogin_RejectsMalformedSessionExpiry(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	_, challenge := generateTestPKCE()

	loginReq := httptest.NewRequest(
		http.MethodGet,
		"/mcp/auth/login?prompt=login&redirect_uri=http://127.0.0.1:54321/callback&code_challenge="+challenge+"&code_challenge_method=S256&client_id=test-client",
		nil,
	)
	loginReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "original_web_cookie_111"})
	loginReq.AddCookie(&http.Cookie{Name: "grafana_session_expiry", Value: "malicious_expiry_value; path=/"})

	loginRec := httptest.NewRecorder()
	h.HandleLogin(loginRec, loginReq)

	assert.Equal(t, http.StatusFound, loginRec.Code)

	var stateCookie string
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "mcp_auth_state" {
			stateCookie = c.Value
			break
		}
	}
	require.NotEmpty(t, stateCookie)

	pending, err := st.GetPendingAuth(ctx, stateCookie)
	require.NoError(t, err)
	assert.Equal(t, "original_web_cookie_111", pending.OriginalBrowserSession)
	assert.Empty(t, pending.OriginalBrowserSessionExpiry, "Malformed session expiry must be rejected and omitted")
}

func TestHandleCallback_RestoresTransientSessionCookieWithoutExpiry(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	state := "mcp_st_restore_transient_999"

	pendingReq := &store.PendingAuthRequest{
		ClientID:               "test-client",
		RedirectURI:            "http://127.0.0.1:54321/callback",
		ClientState:            "custom-state",
		CodeChallenge:          "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod:    "S256",
		OriginalBrowserSession: "original_transient_cookie_222",
		// OriginalBrowserSessionExpiry is empty (browser-session-only)
		CreatedAt: time.Now(),
	}
	require.NoError(t, st.SavePendingAuth(ctx, state, pendingReq, 15*time.Minute))

	callbackReq := httptest.NewRequest(
		http.MethodGet,
		"/mcp/auth/callback?mcp_state="+state,
		nil,
	)
	callbackReq.AddCookie(&http.Cookie{Name: "mcp_auth_state", Value: state})
	callbackReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})

	callbackRec := httptest.NewRecorder()
	h.HandleCallback(callbackRec, callbackReq)

	assert.Equal(t, http.StatusFound, callbackRec.Code)

	var restoredSessionCookie *http.Cookie
	var foundExpiry bool
	for _, c := range callbackRec.Result().Cookies() {
		if c.Name == "grafana_session" && c.Value == "original_transient_cookie_222" {
			restoredSessionCookie = c
		} else if c.Name == "grafana_session_expiry" {
			foundExpiry = true
		}
	}
	require.NotNil(t, restoredSessionCookie)
	assert.Equal(t, 0, restoredSessionCookie.MaxAge, "Transient browser session cookie must not have MaxAge set")
	assert.False(t, foundExpiry, "No expiry cookie should be set when OriginalBrowserSessionExpiry was absent")
}

func TestHandleCallback_DoesNotRestoreMismatchedUserSession(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	state := "mcp_st_mismatched_user_test"

	pendingReq := &store.PendingAuthRequest{
		ClientID:               "test-client",
		RedirectURI:            "http://127.0.0.1:54321/callback",
		ClientState:            "custom-state",
		CodeChallenge:          "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod:    "S256",
		OriginalBrowserSession: "mismatched_user_session", // User ID 99 (Alice)
		CreatedAt:              time.Now(),
	}
	require.NoError(t, st.SavePendingAuth(ctx, state, pendingReq, 15*time.Minute))

	// Authenticating user in callback is User ID 42 (Bob)
	callbackReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+state, nil)
	callbackReq.AddCookie(&http.Cookie{Name: "mcp_auth_state", Value: state})
	callbackReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})

	callbackRec := httptest.NewRecorder()
	h.HandleCallback(callbackRec, callbackReq)

	assert.Equal(t, http.StatusFound, callbackRec.Code)

	// Must NOT restore the mismatched user's session cookie
	for _, c := range callbackRec.Result().Cookies() {
		assert.NotEqual(t, "mismatched_user_session", c.Value, "Must not restore session belonging to a different user ID")
	}
}

func TestHandleCallback_DoesNotRestoreExpiredSession(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	state := "mcp_st_expired_session_test"

	pendingReq := &store.PendingAuthRequest{
		ClientID:                     "test-client",
		RedirectURI:                  "http://127.0.0.1:54321/callback",
		ClientState:                  "custom-state",
		CodeChallenge:                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod:          "S256",
		OriginalBrowserSession:       "original_web_cookie_111",
		OriginalBrowserSessionExpiry: "1000000000", // Timestamp in the distant past (2001)
		CreatedAt:                    time.Now(),
	}
	require.NoError(t, st.SavePendingAuth(ctx, state, pendingReq, 15*time.Minute))

	callbackReq := httptest.NewRequest(http.MethodGet, "/mcp/auth/callback?mcp_state="+state, nil)
	callbackReq.AddCookie(&http.Cookie{Name: "mcp_auth_state", Value: state})
	callbackReq.AddCookie(&http.Cookie{Name: "grafana_session", Value: "valid_grafana_session_123"})

	callbackRec := httptest.NewRecorder()
	h.HandleCallback(callbackRec, callbackReq)

	assert.Equal(t, http.StatusFound, callbackRec.Code)

	// Must NOT restore expired session cookie
	for _, c := range callbackRec.Result().Cookies() {
		assert.NotEqual(t, "original_web_cookie_111", c.Value, "Must not restore an expired session cookie")
	}
}

func TestHandleRevoke_AccessToken_Success(t *testing.T) {
	var logoutCalled atomic.Bool
	var receivedGrafanaCookie string

	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			logoutCalled.Store(true)
			if c, err := r.Cookie("grafana_session"); err == nil {
				receivedGrafanaCookie = c.Value
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockGrafana.Close()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("super-secret-master-salt-1234567890"))
	require.NoError(t, err)

	cfg := oauth.Config{
		DisableConsent:   true,
		BaseURL:          "http://localhost:8080",
		GrafanaURL:       mockGrafana.URL,
		GrafanaPublicURL: mockGrafana.URL,
		CallbackBaseURL:  "http://localhost:8080/mcp/auth/callback",
		SessionTTL:       1 * time.Hour,
		RefreshTTL:       24 * time.Hour,
		HTTPClient:       mockGrafana.Client(),
		CIMDEnforcement:  "disabled",
	}
	h := oauth.NewHandler(cfg, st)
	defer h.Close()

	ctx := context.Background()
	at := "at_revoke_test_123"
	rt := "rt_revoke_test_123"
	grafanaSess := "grafana_sess_dedicated_999"
	clientID := "test-client-rev"

	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		ClientID:       clientID,
		GrafanaSession: grafanaSess,
		RefreshToken:   rt,
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, at, sess, 1*time.Hour))
	require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

	form := url.Values{}
	form.Set("token", at)
	form.Set("token_type_hint", "access_token")
	form.Set("client_id", clientID)

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Equal(t, "{}", strings.TrimSpace(rec.Body.String()))

	// Verify session and refresh token are deleted from store
	_, err = st.GetSession(ctx, at)
	assert.ErrorIs(t, err, store.ErrSessionNotFound, "Access token must be deleted from Redis")

	_, err = st.GetRefreshSession(ctx, rt)
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken, "Refresh token must be deleted from Redis")

	// Verify upstream Grafana /logout was invoked with dedicated session
	assert.True(t, logoutCalled.Load(), "Upstream Grafana /logout must be called")
	assert.Equal(t, grafanaSess, receivedGrafanaCookie, "Upstream /logout must receive the correct grafana_session cookie")
}

func TestHandleRevoke_RefreshToken_Success(t *testing.T) {
	var logoutCalled atomic.Bool
	var receivedGrafanaCookie string

	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			logoutCalled.Store(true)
			if c, err := r.Cookie("grafana_session"); err == nil {
				receivedGrafanaCookie = c.Value
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockGrafana.Close()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("super-secret-master-salt-1234567890"))
	require.NoError(t, err)

	cfg := oauth.Config{
		DisableConsent:   true,
		BaseURL:          "http://localhost:8080",
		GrafanaURL:       mockGrafana.URL,
		GrafanaPublicURL: mockGrafana.URL,
		CallbackBaseURL:  "http://localhost:8080/mcp/auth/callback",
		SessionTTL:       1 * time.Hour,
		RefreshTTL:       24 * time.Hour,
		HTTPClient:       mockGrafana.Client(),
		CIMDEnforcement:  "disabled",
	}
	h := oauth.NewHandler(cfg, st)
	defer h.Close()

	ctx := context.Background()
	rt := "rt_direct_revoke_456"
	grafanaSess := "grafana_sess_dedicated_888"
	clientID := "test-client-ref"

	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		ClientID:       clientID,
		GrafanaSession: grafanaSess,
		RefreshToken:   rt,
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

	form := url.Values{}
	form.Set("token", rt)
	form.Set("token_type_hint", "refresh_token")
	form.Set("client_id", clientID)

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "{}", strings.TrimSpace(rec.Body.String()))

	_, err = st.GetRefreshSession(ctx, rt)
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken, "Refresh token must be deleted from Redis")

	assert.True(t, logoutCalled.Load(), "Upstream Grafana /logout must be called")
	assert.Equal(t, grafanaSess, receivedGrafanaCookie)
}

func TestHandleRevoke_AuthorizationHeader_Fallback(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	at := "at_bearer_fallback_789"
	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		ClientID:       "test-client",
		GrafanaSession: "valid_grafana_session_123",
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, at, sess, 1*time.Hour))

	form := url.Values{}
	form.Set("client_id", "test-client")

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+at)
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	_, err := st.GetSession(ctx, at)
	assert.ErrorIs(t, err, store.ErrSessionNotFound)
}

func TestHandleRevoke_NonexistentOrExpiredToken_Returns200OK(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	form := url.Values{}
	form.Set("token", "nonexistent_token_abc_xyz")
	form.Set("client_id", "test-client")

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	// RFC 7009 Section 2.2: returns 200 OK for invalid or nonexistent tokens
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "{}", strings.TrimSpace(rec.Body.String()))
}

func TestHandleRevoke_MissingToken_Returns400(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_request")
}

func TestHandleRevoke_ClientIDMismatch_Returns400(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	at := "at_client_mismatch"
	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		ClientID:       "expected-client-id",
		GrafanaSession: "valid_grafana_session_123",
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, at, sess, 1*time.Hour))

	form := url.Values{}
	form.Set("token", at)
	form.Set("client_id", "wrong-client-id")

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_grant")

	// Session must NOT be deleted if client_id verification fails
	remaining, err := st.GetSession(ctx, at)
	require.NoError(t, err)
	assert.NotNil(t, remaining)
}

func TestHandleRevoke_MethodNotAllowed(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	req := httptest.NewRequest(http.MethodGet, "/mcp/auth/revoke", nil)
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, "POST", rec.Header().Get("Allow"))
}

func TestHandleToken_MethodNotAllowed(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	req := httptest.NewRequest(http.MethodGet, "/mcp/auth/token", nil)
	rec := httptest.NewRecorder()

	h.HandleToken(rec, req)

	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, "POST", rec.Header().Get("Allow"))
}

func TestHandleRevoke_HintRefreshToken_FallbackAccessToken(t *testing.T) {
	h, st, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	ctx := context.Background()
	at := "at_fallback_test_hint_rt"
	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		ClientID:       "test-client",
		GrafanaSession: "grafana_sess_fallback_123",
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, at, sess, 1*time.Hour))

	// Pass token_type_hint="refresh_token" even though token is an access token
	form := url.Values{}
	form.Set("token", at)
	form.Set("token_type_hint", "refresh_token")
	form.Set("client_id", "test-client")

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	// Verify access token is deleted from store via fallback
	_, err := st.GetSession(ctx, at)
	assert.ErrorIs(t, err, store.ErrSessionNotFound, "Access token must be deleted via RFC 7009 fallback")
}

func TestHandleRevoke_CIMDRequired_MissingClientID_Rejected(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("super-secret-master-salt-1234567890"))
	require.NoError(t, err)

	cfg := oauth.Config{
		DisableConsent:  true,
		BaseURL:         "http://localhost:8080",
		CIMDEnforcement: "required",
	}
	h := oauth.NewHandler(cfg, st)
	defer h.Close()

	// Non-existent token without client_id must be rejected with 400 invalid_client upfront
	form := url.Values{}
	form.Set("token", "some_nonexistent_token")

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_client")
	assert.Contains(t, rec.Body.String(), "client_id parameter is required")
}

func TestHandleRevoke_BodyTooLarge_Rejected(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	// Send body exceeding 64KB
	hugeToken := strings.Repeat("A", 70*1024)
	form := url.Values{}
	form.Set("token", hugeToken)

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_request")
}

func TestHandleRevoke_QueryParamToken_Rejected(t *testing.T) {
	h, _, mockGrafana := setupOAuthTestEnv(t)
	defer h.Close()
	defer mockGrafana.Close()

	// Pass token via query string
	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke?token=leaked_query_token", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_request")
	assert.Contains(t, rec.Body.String(), "token parameter must be provided in request body, not in query string")
}

func TestHandleRevoke_RefreshToken_RevokesAssociatedAccessToken(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("super-secret-master-salt-1234567890"))
	require.NoError(t, err)

	cfg := oauth.Config{
		DisableConsent:  true,
		BaseURL:         "http://localhost:8080",
		CIMDEnforcement: "disabled",
	}
	h := oauth.NewHandler(cfg, st)
	defer h.Close()

	ctx := context.Background()
	at := "mcp_at_linked_test_123"
	rt := "mcp_rt_linked_test_456"

	sess := &store.SessionData{
		UserID:         "42",
		Username:       "bob",
		ClientID:       "test-client-linked",
		GrafanaSession: "grafana_sess_dedicated_999",
		AccessToken:    at,
		RefreshToken:   rt,
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, at, sess, 1*time.Hour))
	require.NoError(t, st.SaveRefreshTokenSession(ctx, rt, sess, 24*time.Hour))

	form := url.Values{}
	form.Set("token", rt)
	form.Set("token_type_hint", "refresh_token")
	form.Set("client_id", "test-client-linked")

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	// Both refresh token AND linked access token must be purged from Redis
	_, err = st.GetRefreshSession(ctx, rt)
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken)

	_, err = st.GetSession(ctx, at)
	assert.ErrorIs(t, err, store.ErrSessionNotFound, "Linked access token must be purged when refresh token is revoked")
}

func TestHandleRevoke_SharedBrowserSession_DoesNotCallUpstreamLogout(t *testing.T) {
	var logoutCalled atomic.Bool
	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			logoutCalled.Store(true)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockGrafana.Close()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("super-secret-master-salt-1234567890"))
	require.NoError(t, err)

	cfg := oauth.Config{
		DisableConsent:  true,
		BaseURL:         "http://localhost:8080",
		GrafanaURL:      mockGrafana.URL,
		HTTPClient:      mockGrafana.Client(),
		CIMDEnforcement: "disabled",
	}
	h := oauth.NewHandler(cfg, st)
	defer h.Close()

	ctx := context.Background()
	at := "at_shared_sess_test"
	sess := &store.SessionData{
		UserID:               "42",
		Username:             "bob",
		ClientID:             "test-client-shared",
		GrafanaSession:       "grafana_sess_shared_browser_123",
		SharedBrowserSession: true, // Non-dedicated shared session
		ExpiresAt:            time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, at, sess, 1*time.Hour))

	form := url.Values{}
	form.Set("token", at)
	form.Set("client_id", "test-client-shared")

	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.HandleRevoke(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	// Access token must be purged from Redis
	_, err = st.GetSession(ctx, at)
	assert.ErrorIs(t, err, store.ErrSessionNotFound)

	// Upstream Grafana /logout must NOT be called for shared browser sessions
	assert.False(t, logoutCalled.Load(), "Upstream /logout must not be invoked for shared browser sessions")
}
