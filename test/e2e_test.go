package test_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"grafana-mcp-oauth/pkg/config"
	"grafana-mcp-oauth/pkg/extauthz"
	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/server"
	"grafana-mcp-oauth/pkg/store"
)

// Complete E2E Test Suite simulating the full stack with Zero-Manual-Token MCP Discovery:
// Coding Agent (Cursor / Claude) <--> Envoy Gateway (ext_authz) <--> Upstream mcp-grafana <--> Grafana Server (OAuth Passthru Datasource)
func TestE2E_FullSystemIntegration(t *testing.T) {
	// 1. Mock Grafana Server
	var grafanaReceivedCookie string
	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("grafana_session")
		if cookie != nil {
			grafanaReceivedCookie = cookie.Value
		}

		switch r.URL.Path {
		case "/", "/dashboards", "/explore", "/login/generic_oauth":
			// Regular web user traffic & SSO login page
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Grafana Web UI Dashboard</body></html>"))

		case "/api/user":
			if cookie == nil || (cookie.Value != "valid_user_grafana_session_456" && cookie.Value != "valid_rotated_grafana_session_789") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(oauth.GrafanaUser{
				ID:    101,
				Email: "lead-dev@company.com",
				Name:  "Lead Developer",
				Login: "leaddev",
				OrgID: 1,
			})

		case "/api/user/auth-tokens/rotate":
			if cookie == nil || (cookie.Value != "valid_user_grafana_session_456" && cookie.Value != "valid_rotated_grafana_session_789") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     "grafana_session",
				Value:    "valid_rotated_grafana_session_789",
				Path:     "/",
				HttpOnly: true,
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))

		case "/api/ds/query":
			// Simulates Datasource Query with OAuth Passthru
			if cookie == nil || (cookie.Value != "valid_user_grafana_session_456" && cookie.Value != "valid_rotated_grafana_session_789") {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"Unauthorized: Datasource OAuth passthru missing user token"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":{"A":{"frames":[{"schema":{"name":"up"},"data":{"values":[[1700000000],[1]]}}]}}}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockGrafana.Close()

	// 2. In-Memory Redis
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	masterSecret := []byte("high-entropy-master-secret-salt-for-e2e-testing-32bytes")
	sessionStore, err := store.NewRedisSessionStore(rdb, masterSecret)
	require.NoError(t, err)

	// Forward declaration of envoyGateway so handlers know their public entrypoint
	var gatewayURL string

	// Mock Client ID Metadata Document (CIMD) server
	mockCIMD := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/client.json" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"client_id":     fmt.Sprintf("http://%s/oauth/client.json", r.Host),
				"client_name":   "Cursor MCP Agent",
				"redirect_uris": []string{"http://127.0.0.1", "http://127.0.0.1/callback", "http://localhost", "http://localhost/callback"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockCIMD.Close()
	cimdClientID := fmt.Sprintf("%s/oauth/client.json", mockCIMD.URL)

	// 3. mcp-auth-helper (OAuth handler + ext_authz server)
	oauthHandler := oauth.NewHandler(oauth.Config{
		BaseURL:               "http://gateway.local:8080",
		GrafanaURL:            mockGrafana.URL,
		CallbackBaseURL:       "http://gateway.local:8080/mcp/auth/callback",
		SessionTTL:            2 * time.Hour,
		RefreshTTL:            30 * 24 * time.Hour,
		HTTPClient:            mockGrafana.Client(),
		CIMDEnforcement:       "required",
		CIMDAllowInsecureHTTP: true,
	}, sessionStore)

	extAuthServer := extauthz.NewServer(sessionStore, extauthz.Options{BaseURL: "http://gateway.local:8080"})

	// 4. Upstream mcp-grafana simulation (with GRAFANA_FORWARD_HEADERS=Cookie and --base-path /mcp)
	mockStockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Forwarded headers (Cookie) are passed to Grafana API
		grafanaReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, mockGrafana.URL+"/api/ds/query", r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if c := r.Header.Get("Cookie"); c != "" {
			grafanaReq.Header.Set("Cookie", c)
		}

		resp, err := mockGrafana.Client().Do(grafanaReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer resp.Body.Close()

		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer mockStockMCP.Close()

	// 5. Mock Envoy Gateway Router implementing the exact envoy.yaml routing logic
	envoyGateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// Route 1: /.well-known/ and /mcp/auth -> mcp-auth-helper HTTP (Bypass ext_authz)
		if strings.HasPrefix(path, "/.well-known/") || strings.HasPrefix(path, "/mcp/auth") {
			mux := http.NewServeMux()
			oauthHandler.RegisterRoutes(mux)
			mux.ServeHTTP(w, r)
			return
		}

		// Route 2: /mcp -> Protected by ext_authz -> Upstream mcp-grafana
		if strings.HasPrefix(path, "/mcp") {
			headersMap := make(map[string]string)
			for k, v := range r.Header {
				if len(v) > 0 {
					headersMap[strings.ToLower(k)] = v[0]
				}
			}

			// Invoke Envoy gRPC ext_authz Check
			checkReq := &authv3.CheckRequest{
				Attributes: &authv3.AttributeContext{
					Request: &authv3.AttributeContext_Request{
						Http: &authv3.AttributeContext_HttpRequest{
							Method:  r.Method,
							Path:    r.URL.Path,
							Headers: headersMap,
						},
					},
				},
			}

			checkResp, err := extAuthServer.Check(r.Context(), checkReq)
			if err != nil || checkResp.GetStatus().GetCode() != int32(codes.OK) {
				denied := checkResp.GetDeniedResponse()
				if denied != nil {
					for _, h := range denied.GetHeaders() {
						w.Header().Set(h.GetHeader().GetKey(), h.GetHeader().GetValue())
					}
				}
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("Unauthorized by ext_authz\n"))
				return
			}

			// ext_authz passed: mutate headers as instructed by ext_authz
			okResp := checkResp.GetOkResponse()
			forwardReq, _ := http.NewRequestWithContext(r.Context(), r.Method, mockStockMCP.URL+r.URL.Path, r.Body)
			for k, v := range r.Header {
				forwardReq.Header[k] = v
			}

			// Remove denied headers (e.g. authorization)
			for _, rm := range okResp.GetHeadersToRemove() {
				forwardReq.Header.Del(rm)
			}

			// Apply injected headers (e.g. Cookie)
			for _, add := range okResp.GetHeaders() {
				forwardReq.Header.Set(add.GetHeader().GetKey(), add.GetHeader().GetValue())
			}

			// Forward to upstream mcp-grafana
			resp, err := http.DefaultClient.Do(forwardReq)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()

			w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
			return
		}

		// Route 3: Default / -> Direct pass-through to Grafana Web (NO ext_authz)
		grafanaForward, _ := http.NewRequestWithContext(r.Context(), r.Method, mockGrafana.URL+r.URL.RequestURI(), r.Body)
		for k, v := range r.Header {
			grafanaForward.Header[k] = v
		}
		resp, err := mockGrafana.Client().Do(grafanaForward)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer envoyGateway.Close()
	gatewayURL = envoyGateway.URL

	// ==========================================
	// RUN INTEGRATION TEST SCENARIOS
	// ==========================================

	t.Run("Scenario 1: Regular Web Users reach Grafana without auth interference", func(t *testing.T) {
		resp, err := http.Get(gatewayURL + "/dashboards")
		require.NoError(t, err)
		defer resp.Body.Close()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, _ := io.ReadAll(resp.Body)
		assert.Contains(t, string(body), "Grafana Web UI Dashboard")
	})

	t.Run("Scenario 2: Client discovers OAuth metadata when connecting with only MCP URL", func(t *testing.T) {
		// 1. Client connects to MCP URL without token
		mcpURL := gatewayURL + "/mcp/sse"
		unauthResp, err := http.Get(mcpURL)
		require.NoError(t, err)
		defer unauthResp.Body.Close()

		// Server challenges with 401 and points to protected resource metadata
		assert.Equal(t, http.StatusUnauthorized, unauthResp.StatusCode)
		authChallenge := unauthResp.Header.Get("WWW-Authenticate")
		assert.Contains(t, authChallenge, `resource_metadata="http://gateway.local:8080/.well-known/oauth-protected-resource"`)

		// 2. Client queries /.well-known/oauth-protected-resource
		metaResp, err := http.Get(gatewayURL + "/.well-known/oauth-protected-resource")
		require.NoError(t, err)
		defer metaResp.Body.Close()

		assert.Equal(t, http.StatusOK, metaResp.StatusCode)
		var protectedMeta map[string]interface{}
		err = json.NewDecoder(metaResp.Body).Decode(&protectedMeta)
		require.NoError(t, err)
		assert.Contains(t, protectedMeta["authorization_servers"], "http://gateway.local:8080")

		// 3. Client queries /.well-known/oauth-authorization-server
		authServerResp, err := http.Get(gatewayURL + "/.well-known/oauth-authorization-server")
		require.NoError(t, err)
		defer authServerResp.Body.Close()

		assert.Equal(t, http.StatusOK, authServerResp.StatusCode)
		var authMeta map[string]interface{}
		err = json.NewDecoder(authServerResp.Body).Decode(&authMeta)
		require.NoError(t, err)

		assert.Equal(t, "http://gateway.local:8080/mcp/auth/login", authMeta["authorization_endpoint"])
		assert.Equal(t, "http://gateway.local:8080/mcp/auth/token", authMeta["token_endpoint"])
		assert.Equal(t, true, authMeta["client_id_metadata_document_supported"])
	})

	t.Run("Scenario 3: Complete Zero-Manual-Input Client PKCE Authorization Flow", func(t *testing.T) {
		// 1. Coding Agent starts a local loopback server to receive the authorization code
		var receivedAuthCode string
		localAgentServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			receivedAuthCode = r.URL.Query().Get("code")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Authentication complete! You may return to Cursor/Claude."))
		}))
		defer localAgentServer.Close()

		// 2. Client generates PKCE code_verifier and code_challenge (S256)
		verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		hSha := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(hSha[:])

		noRedirectClient := &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		// 3a. Verify that an unauthenticated client attempting login without CIMD is rejected under CIMD enforcement
		invalidLoginURL := fmt.Sprintf("%s/mcp/auth/login?response_type=code&client_id=legacy-client&redirect_uri=%s&code_challenge=%s&code_challenge_method=S256&state=state_auto_flow",
			gatewayURL,
			url.QueryEscape(localAgentServer.URL),
			challenge,
		)
		invalidResp, err := noRedirectClient.Get(invalidLoginURL)
		require.NoError(t, err)
		defer invalidResp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, invalidResp.StatusCode)

		// 3b. Client opens the authorization_endpoint in user's browser with valid CIMD client_id
		loginURL := fmt.Sprintf("%s/mcp/auth/login?response_type=code&client_id=%s&redirect_uri=%s&code_challenge=%s&code_challenge_method=S256&state=state_auto_flow",
			gatewayURL,
			url.QueryEscape(cimdClientID),
			url.QueryEscape(localAgentServer.URL),
			challenge,
		)

		loginResp, err := noRedirectClient.Get(loginURL)
		require.NoError(t, err)
		defer loginResp.Body.Close()

		// The user is shown the client and redirect URI, and approves
		require.Equal(t, http.StatusOK, loginResp.StatusCode)
		grafanaLogin, approvedCookies := approveConsent(t, gatewayURL, loginResp, "Cursor MCP Agent", localAgentServer.URL)

		// Extract mcp_state from Grafana login redirect
		locParsed, err := url.Parse(grafanaLogin)
		require.NoError(t, err)
		redirectParam := locParsed.Query().Get("redirect")
		cbParsed, err := url.Parse(redirectParam)
		require.NoError(t, err)
		mcpState := cbParsed.Query().Get("mcp_state")
		require.NotEmpty(t, mcpState)

		// 4. Browser authenticates with Grafana SSO and redirects to callback with session cookie and CSRF state cookie
		callbackReq, err := http.NewRequest(http.MethodGet, gatewayURL+"/mcp/auth/callback?mcp_state="+mcpState, nil)
		require.NoError(t, err)
		for _, c := range approvedCookies {
			if c.Name == "mcp_auth_state" {
				callbackReq.AddCookie(c)
			}
		}
		callbackReq.AddCookie(&http.Cookie{
			Name:  "grafana_session",
			Value: "valid_user_grafana_session_456",
		})

		// Follow redirect to local agent server
		cbResp, err := http.DefaultClient.Do(callbackReq)
		require.NoError(t, err)
		defer cbResp.Body.Close()

		// Local agent server must have received the authorization code!
		require.NotEmpty(t, receivedAuthCode, "Local agent loopback server must receive the one-time authorization code")

		// 5. Coding Agent exchanges authorization code with code_verifier at /mcp/auth/token
		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("code", receivedAuthCode)
		form.Set("code_verifier", verifier)
		form.Set("redirect_uri", localAgentServer.URL)
		form.Set("client_id", cimdClientID)

		tokenReq, err := http.NewRequest(http.MethodPost, gatewayURL+"/mcp/auth/token", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		tokenResp, err := http.DefaultClient.Do(tokenReq)
		require.NoError(t, err)
		defer tokenResp.Body.Close()

		assert.Equal(t, http.StatusOK, tokenResp.StatusCode)
		var mcpTokens oauth.TokenResponse
		err = json.NewDecoder(tokenResp.Body).Decode(&mcpTokens)
		require.NoError(t, err)

		require.NotEmpty(t, mcpTokens.AccessToken)
		require.NotEmpty(t, mcpTokens.RefreshToken)

		// 6. Coding Agent uses access token automatically to query MCP Tools
		grafanaReceivedCookie = ""
		mcpToolReq, err := http.NewRequest(http.MethodPost, gatewayURL+"/mcp/query", strings.NewReader(`{"query":"up"}`))
		require.NoError(t, err)
		mcpToolReq.Header.Set("Authorization", "Bearer "+mcpTokens.AccessToken)
		mcpToolReq.Header.Set("Content-Type", "application/json")

		toolCallResp, err := http.DefaultClient.Do(mcpToolReq)
		require.NoError(t, err)
		defer toolCallResp.Body.Close()

		assert.Equal(t, http.StatusOK, toolCallResp.StatusCode)
		toolBody, _ := io.ReadAll(toolCallResp.Body)
		assert.Contains(t, string(toolBody), "frames")

		// Verify Grafana Server received the user's grafana_session cookie
		assert.Equal(t, "valid_user_grafana_session_456", grafanaReceivedCookie)
	})

	t.Run("Scenario 4: Verification that credential oracle /mcp/auth/check is blocked", func(t *testing.T) {
		checkReq, err := http.NewRequest(http.MethodGet, gatewayURL+"/mcp/auth/check", nil)
		require.NoError(t, err)
		checkReq.Header.Set("Authorization", "Bearer some_token")

		checkResp, err := http.DefaultClient.Do(checkReq)
		require.NoError(t, err)
		defer checkResp.Body.Close()

		assert.Equal(t, http.StatusNotFound, checkResp.StatusCode, "Public endpoint /mcp/auth/check must return 404 to prevent credential leakage")
	})
}

// TestE2E_UnifiedProxyServer verifies the unified server in ModeProxy and ModeAll end-to-end.
func TestE2E_UnifiedProxyServer(t *testing.T) {
	// 1. Mock Grafana Server
	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/generic_oauth":
			w.WriteHeader(http.StatusOK)
		case "/api/user":
			cookie, _ := r.Cookie("grafana_session")
			if cookie == nil || cookie.Value != "session_alice_999" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(oauth.GrafanaUser{
				ID:    202,
				Email: "alice@company.com",
				Name:  "Alice",
				Login: "alice",
				OrgID: 1,
			})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer mockGrafana.Close()

	// 2. Mock Upstream Stock MCP Server
	var receivedUpstreamCookie string
	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("grafana_session")
		if cookie != nil {
			receivedUpstreamCookie = cookie.Value
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"tools":[{"name":"list_dashboards"}]}}`))
	}))
	defer mockMCP.Close()

	// 3. Miniredis
	mr, err := miniredis.Run()
	require.NoError(t, err)
	defer mr.Close()

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	// 4. Start Unified Server in ModeProxy
	mockProxyCIMD := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/client.json" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"client_id":     fmt.Sprintf("http://%s/oauth/client.json", r.Host),
				"client_name":   "Proxy Test Agent",
				"redirect_uris": []string{"http://127.0.0.1", "http://127.0.0.1/callback", "http://localhost", "http://localhost/callback"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockProxyCIMD.Close()
	proxyCIMDClientID := fmt.Sprintf("%s/oauth/client.json", mockProxyCIMD.URL)

	cfg := &config.AppConfig{
		Mode:                  server.ModeProxy,
		HTTPPort:              "0",
		BaseURL:               "http://127.0.0.1",
		GrafanaURL:            mockGrafana.URL,
		GrafanaPublicURL:      mockGrafana.URL,
		TargetMCPURL:          mockMCP.URL,
		MasterSecret:          []byte("test-32-byte-master-secret-key!"),
		SessionTTL:            time.Hour,
		RefreshTTL:            time.Hour * 24,
		CIMDEnforcement:       "required",
		CIMDAllowInsecureHTTP: true,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	gatewayURL := "http://" + ln.Addr().String()
	cfg.BaseURL = gatewayURL
	cfg.CallbackBaseURL = gatewayURL + "/mcp/auth/callback"

	srv, err := server.New(server.Options{
		Config:       cfg,
		HTTPListener: ln,
		RedisClient:  rdb,
	})
	require.NoError(t, err)

	errChan, err := srv.Start()
	require.NoError(t, err)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}

	// 5. Test unauthenticated request to /mcp/tools
	unauthReq, _ := http.NewRequest(http.MethodGet, gatewayURL+"/mcp/tools", nil)
	unauthResp, err := client.Do(unauthReq)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, unauthResp.StatusCode)
	assert.Contains(t, unauthResp.Header.Get("WWW-Authenticate"), "resource_metadata")
	_ = unauthResp.Body.Close()

	// 6. Test PKCE authorization flow
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sha := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(sha[:])

	var localReceivedCode string
	localAgent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localReceivedCode = r.URL.Query().Get("code")
		w.WriteHeader(http.StatusOK)
	}))
	defer localAgent.Close()

	// Initiate login with CIMD client_id
	loginURL := fmt.Sprintf("%s/mcp/auth/login?client_id=%s&redirect_uri=%s&code_challenge=%s&code_challenge_method=S256&state=random123",
		gatewayURL, url.QueryEscape(proxyCIMDClientID), url.QueryEscape(localAgent.URL), codeChallenge)

	noFollowClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{DisableKeepAlives: true},
	}

	loginResp, err := noFollowClient.Get(loginURL)
	require.NoError(t, err)
	defer loginResp.Body.Close()
	require.Equal(t, http.StatusOK, loginResp.StatusCode)
	_, approvedCookies := approveConsent(t, gatewayURL, loginResp, "Proxy Test Agent", localAgent.URL)

	// Simulate user completing Grafana login and callback
	var stateCookie *http.Cookie
	for _, c := range approvedCookies {
		if c.Name == "mcp_auth_state" {
			stateCookie = c
			break
		}
	}
	require.NotNil(t, stateCookie)

	callbackURL := fmt.Sprintf("%s/mcp/auth/callback?mcp_state=%s", gatewayURL, stateCookie.Value)
	cbReq, err := http.NewRequest(http.MethodGet, callbackURL, nil)
	require.NoError(t, err)
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(&http.Cookie{
		Name:  "grafana_session",
		Value: "session_alice_999",
	})

	cbResp, err := client.Do(cbReq)
	require.NoError(t, err)
	defer cbResp.Body.Close()

	require.NotEmpty(t, localReceivedCode)

	// Exchange code for token
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", localReceivedCode)
	form.Set("code_verifier", codeVerifier)
	form.Set("redirect_uri", localAgent.URL)
	form.Set("client_id", proxyCIMDClientID)

	tokenReq, err := http.NewRequest(http.MethodPost, gatewayURL+"/mcp/auth/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	tokenResp, err := client.Do(tokenReq)
	require.NoError(t, err)
	defer tokenResp.Body.Close()

	var tokens oauth.TokenResponse
	err = json.NewDecoder(tokenResp.Body).Decode(&tokens)
	require.NoError(t, err)
	require.NotEmpty(t, tokens.AccessToken)

	// Call MCP tool through proxy
	toolReq, err := http.NewRequest(http.MethodGet, gatewayURL+"/mcp/tools", nil)
	require.NoError(t, err)
	toolReq.Header.Set("Authorization", "Bearer "+tokens.AccessToken)

	toolResp, err := client.Do(toolReq)
	require.NoError(t, err)
	defer toolResp.Body.Close()

	assert.Equal(t, http.StatusOK, toolResp.StatusCode)
	body, _ := io.ReadAll(toolResp.Body)
	assert.Contains(t, string(body), "list_dashboards")
	assert.Equal(t, "session_alice_999", receivedUpstreamCookie)

	// Refresh replaces both tokens; revocation ends the login
	token := func(form url.Values) (int, oauth.TokenResponse) {
		resp, err := client.PostForm(gatewayURL+"/mcp/auth/token", form)
		require.NoError(t, err)
		defer resp.Body.Close()
		var out oauth.TokenResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	callStatus := func(accessToken string) int {
		req, err := http.NewRequest(http.MethodGet, gatewayURL+"/mcp/tools", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+accessToken)
		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	status, refreshed := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {proxyCIMDClientID}})
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, http.StatusUnauthorized, callStatus(tokens.AccessToken))
	assert.Equal(t, http.StatusOK, callStatus(refreshed.AccessToken))

	revokeResp, err := client.PostForm(gatewayURL+"/mcp/auth/revoke", url.Values{"token": {refreshed.AccessToken}, "client_id": {proxyCIMDClientID}})
	require.NoError(t, err)
	_ = revokeResp.Body.Close()
	assert.Equal(t, http.StatusOK, revokeResp.StatusCode)
	assert.Equal(t, http.StatusUnauthorized, callStatus(refreshed.AccessToken))
	status, _ = token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshed.RefreshToken}, "client_id": {proxyCIMDClientID}})
	assert.Equal(t, http.StatusBadRequest, status)

	select {
	case srvErr := <-errChan:
		t.Fatalf("Unexpected server error: %v", srvErr)
	default:
	}
}

var (
	consentTokenField = regexp.MustCompile(`name="consent_token" value="([^"]+)"`)
	refreshTarget     = regexp.MustCompile(`http-equiv="refresh" content="0;url=([^"]+)"`)
)

// approveConsent submits the consent page the way a browser would. It returns the address the next
// page navigates to and the cookies set along with it.
func approveConsent(t *testing.T, gatewayURL string, page *http.Response, clientName, redirectURI string) (string, []*http.Cookie) {
	t.Helper()
	body, err := io.ReadAll(page.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), clientName)
	assert.Contains(t, string(body), redirectURI)
	match := consentTokenField.FindSubmatch(body)
	require.NotNil(t, match, "consent form expected")

	form := url.Values{"consent_token": {string(match[1])}, "decision": {"approve"}}
	req, err := http.NewRequest(http.MethodPost, gatewayURL+"/mcp/auth/consent", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", gatewayURL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range page.Cookies() {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	next, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(next))
	target := refreshTarget.FindSubmatch(next)
	require.NotNil(t, target, "redirect page expected")
	return html.UnescapeString(string(target[1])), resp.Cookies()
}
