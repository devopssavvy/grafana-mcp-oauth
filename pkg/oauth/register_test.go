package oauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/oauth"
)

const registerRegistryYAML = `
clients:
  - client_id: web-app
    client_name: Web App
    redirect_uris:
      - https://app.example.com/oauth/callback
  - client_id: web-app-secondary
    redirect_uris:
      - https://app.example.com/oauth/callback
      - https://other.example.com/cb
  - client_id: named-cli
`

func newRegisterEnv(t *testing.T, protocols clients.Protocols, mutate ...func(*oauth.Config)) *policyEnv {
	t.Helper()
	reg, err := clients.ParseRegistry([]byte(registerRegistryYAML))
	require.NoError(t, err)
	return newPolicyEnv(t, protocols, append([]func(*oauth.Config){func(c *oauth.Config) { c.ClientRegistry = reg }}, mutate...)...)
}

func doRegister(h *oauth.Handler, method, contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/mcp/auth/register", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.HandleRegister(rec, req)
	return rec
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	return out
}

var dcrEnabled = clients.Protocols{CIMD: true, DCR: true}

func TestRegister_LoopbackResolvesToCLIClient(t *testing.T) {
	var logs bytes.Buffer
	env := newRegisterEnv(t, dcrEnabled, func(c *oauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})

	rec := doRegister(env.h, http.MethodPost, "application/json; charset=utf-8",
		`{"redirect_uris":["http://127.0.0.1:33418/callback","http://localhost:33418/callback"],"client_name":"Some IDE","unknown_field":true}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", rec.Header().Get("Pragma"))

	resp := decodeJSON(t, rec)
	assert.Equal(t, clients.DefaultCLIClientID, resp["client_id"])
	assert.Equal(t, "Grafana MCP CLI", resp["client_name"])
	assert.Equal(t, []any{"http://127.0.0.1:33418/callback", "http://localhost:33418/callback"}, resp["redirect_uris"])
	assert.Equal(t, "none", resp["token_endpoint_auth_method"])
	assert.Equal(t, []any{"authorization_code", "refresh_token"}, resp["grant_types"])
	assert.Equal(t, []any{"code"}, resp["response_types"])
	issuedAt, isNum := resp["client_id_issued_at"].(float64)
	require.True(t, isNum)
	assert.InDelta(t, float64(time.Now().Unix()), issuedAt, 5)
	assert.NotContains(t, resp, "client_secret")
	assert.NotContains(t, resp, "client_secret_expires_at")

	assert.Contains(t, logs.String(), "Resolved dynamic client registration")
	assert.Contains(t, logs.String(), "client_id=grafana-mcp-cli")
	assert.Contains(t, logs.String(), "redirect_uri_count=2")
}

func TestRegister_HTTPSMatchesFirstEntryInFileOrder(t *testing.T) {
	env := newRegisterEnv(t, dcrEnabled)

	rec := doRegister(env.h, http.MethodPost, "application/json", `{"redirect_uris":["https://app.example.com/oauth/callback"],"client_name":"Ignored"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	resp := decodeJSON(t, rec)
	assert.Equal(t, "web-app", resp["client_id"])
	assert.Equal(t, "Web App", resp["client_name"])

	rec = doRegister(env.h, http.MethodPost, "application/json", `{"redirect_uris":["https://app.example.com/oauth/callback","https://other.example.com/cb"],"client_name":"Requested Name"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	resp = decodeJSON(t, rec)
	assert.Equal(t, "web-app-secondary", resp["client_id"])
	assert.Equal(t, "Requested Name", resp["client_name"], "requested name is used when the entry has none")
}

func TestRegister_RedirectRejections(t *testing.T) {
	env := newRegisterEnv(t, dcrEnabled)
	for name, body := range map[string]string{
		"no match":     `{"redirect_uris":["https://evil.example.com/cb"]}`,
		"mixed":        `{"redirect_uris":["http://127.0.0.1:5000/callback","https://app.example.com/oauth/callback"]}`,
		"fragment":     `{"redirect_uris":["https://app.example.com/oauth/callback#x"]}`,
		"custom":       `{"redirect_uris":["myapp://callback"]}`,
		"relative":     `{"redirect_uris":["/callback"]}`,
		"empty string": `{"redirect_uris":[""]}`,
	} {
		t.Run(name, func(t *testing.T) {
			rec := doRegister(env.h, http.MethodPost, "application/json", body)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Equal(t, "invalid_redirect_uri", decodeJSON(t, rec)["error"])
		})
	}
}

func TestRegister_SecretAuthMethodsDowngradedToNone(t *testing.T) {
	env := newRegisterEnv(t, dcrEnabled)
	for _, method := range []string{"client_secret_post", "client_secret_basic"} {
		t.Run(method, func(t *testing.T) {
			rec := doRegister(env.h, http.MethodPost, "application/json",
				`{"redirect_uris":["http://127.0.0.1:5000/cb"],"token_endpoint_auth_method":"`+method+`","grant_types":["authorization_code"]}`)
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			resp := decodeJSON(t, rec)
			assert.Equal(t, "none", resp["token_endpoint_auth_method"])
			assert.NotContains(t, resp, "client_secret")
		})
	}
}

func TestRegister_MalformedInput(t *testing.T) {
	env := newRegisterEnv(t, dcrEnabled)
	oversized := `{"redirect_uris":["http://127.0.0.1:5000/cb"],"client_name":"` + strings.Repeat("a", 17*1024) + `"}`
	tests := []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "bad JSON", contentType: "application/json", body: `{"redirect_uris":[`},
		{name: "wrong type", contentType: "application/json", body: `{"redirect_uris":"http://127.0.0.1/cb"}`},
		{name: "form content type", contentType: "application/x-www-form-urlencoded", body: `{"redirect_uris":["http://127.0.0.1:5000/cb"]}`},
		{name: "missing content type", contentType: "", body: `{"redirect_uris":["http://127.0.0.1:5000/cb"]}`},
		{name: "missing redirect_uris", contentType: "application/json", body: `{"client_name":"x"}`},
		{name: "empty redirect_uris", contentType: "application/json", body: `{"redirect_uris":[]}`},
		{name: "body over 16 KiB", contentType: "application/json", body: oversized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := doRegister(env.h, http.MethodPost, tc.contentType, tc.body)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Equal(t, "invalid_client_metadata", decodeJSON(t, rec)["error"])
		})
	}
}

func TestRegister_MethodAndGating(t *testing.T) {
	env := newRegisterEnv(t, dcrEnabled)
	rec := doRegister(env.h, http.MethodGet, "", "")
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, "POST", rec.Header().Get("Allow"))

	disabled := newRegisterEnv(t, clients.Protocols{CIMD: true, Unverified: true})
	rec = doRegister(disabled.h, http.MethodPost, "application/json", `{"redirect_uris":["http://127.0.0.1:5000/cb"]}`)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestRegister_SharesLoginRateLimiter(t *testing.T) {
	env := newRegisterEnv(t, dcrEnabled, func(c *oauth.Config) { c.RateLimitLoginRPM = 1 })
	body := `{"redirect_uris":["http://127.0.0.1:5000/cb"]}`

	assert.Equal(t, http.StatusCreated, doRegister(env.h, http.MethodPost, "application/json", body).Code)
	rec := doRegister(env.h, http.MethodPost, "application/json", body)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "60", rec.Header().Get("Retry-After"))
	assert.Equal(t, "rate_limit_exceeded", decodeJSON(t, rec)["error"])

	// The login endpoint draws from the same per-IP budget
	login := env.login(clients.DefaultCLIClientID, policyLoopbackURI, "")
	assert.Equal(t, http.StatusTooManyRequests, login.Code)
}

func TestRegister_PersistsNothingButRateLimitCounters(t *testing.T) {
	env := newRegisterEnv(t, dcrEnabled)
	ctx := context.Background()
	rdb := env.st.Client()
	require.NoError(t, rdb.FlushAll(ctx).Err())

	for _, body := range []string{
		`{"redirect_uris":["http://127.0.0.1:5000/cb"],"token_endpoint_auth_method":"client_secret_post"}`,
		`{"redirect_uris":["https://app.example.com/oauth/callback"]}`,
		`{"redirect_uris":["https://evil.example.com/cb"]}`,
	} {
		_ = doRegister(env.h, http.MethodPost, "application/json", body)
	}

	keys, err := rdb.Keys(ctx, "*").Result()
	require.NoError(t, err)
	require.NotEmpty(t, keys, "the rate limiter counter is expected")
	for _, k := range keys {
		assert.True(t, strings.HasPrefix(k, "mcp:ratelimit:"), "unexpected key %q", k)
	}
}
