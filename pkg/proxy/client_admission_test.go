package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/store"
)

const admissionRegistryYAML = `
clients:
  - client_id: web-app
    redirect_uris:
      - https://app.example.com/oauth/callback
`

const inadmissibleChallenge = `Bearer error="invalid_token", error_description="client is no longer authorized", resource_metadata="http://gateway:8080/.well-known/oauth-protected-resource"`

type admissionEnv struct {
	p            *Proxy
	st           *store.RedisSessionStore
	logouts      chan string // grafana_session values received by the mock Grafana /logout
	upstreamHits atomic.Int32
}

func newAdmissionEnv(t *testing.T, protocols clients.Protocols, registryYAML string) *admissionEnv {
	t.Helper()
	env := &admissionEnv{logouts: make(chan string, 16)}

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("proxy-admission-test-secret-32-bytes!"))
	require.NoError(t, err)
	env.st = st

	grafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			if c, err := r.Cookie("grafana_session"); err == nil {
				env.logouts <- c.Value
			}
		}
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(grafana.Close)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	var reg *clients.Registry
	if registryYAML != "" {
		reg, err = clients.ParseRegistry([]byte(registryYAML))
		require.NoError(t, err)
	}

	p, err := NewProxy(Config{
		TargetURL:        upstream.URL,
		BaseURL:          "http://gateway:8080",
		GrafanaURL:       grafana.URL,
		GrafanaClient:    grafana.Client(),
		RotationInterval: -1,
		ClientProtocols:  protocols,
		ClientRegistry:   reg,
	}, st)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	env.p = p
	return env
}

// saveSession stores an access-token session with a linked refresh token, as a token exchange does.
func (e *admissionEnv) saveSession(t *testing.T, token, clientID string, shared bool) *store.SessionData {
	t.Helper()
	ctx := context.Background()
	sess := &store.SessionData{
		UserID:               "7",
		Username:             "alice",
		ClientID:             clientID,
		GrafanaSession:       "gs-" + token,
		AccessToken:          token,
		RefreshToken:         "rt-" + token,
		CreatedAt:            time.Now(),
		ExpiresAt:            time.Now().Add(time.Hour),
		LastRotatedAt:        time.Now(),
		SharedBrowserSession: shared,
	}
	require.NoError(t, e.st.SaveSession(ctx, token, sess, time.Hour))
	require.NoError(t, e.st.SaveRefreshTokenSession(ctx, sess.RefreshToken, sess, time.Hour))
	require.NoError(t, e.st.SaveRefreshToken(ctx, sess.RefreshToken, token, time.Hour))
	return sess
}

func (e *admissionEnv) serve(token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://gateway:8080/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.p.ServeHTTP(rec, req)
	return rec
}

func (e *admissionEnv) assertSessionKept(t *testing.T, token string) {
	t.Helper()
	_, err := e.st.GetSession(context.Background(), token)
	require.NoError(t, err)
	_, err = e.st.GetRefreshSession(context.Background(), "rt-"+token)
	require.NoError(t, err)
}

func (e *admissionEnv) assertSessionEnded(t *testing.T, token string) {
	t.Helper()
	ctx := context.Background()
	_, err := e.st.GetSession(ctx, token)
	assert.True(t, errors.Is(err, store.ErrSessionNotFound), "access session must be deleted, got %v", err)
	_, err = e.st.GetRefreshSession(ctx, "rt-"+token)
	assert.True(t, errors.Is(err, store.ErrInvalidRefreshToken), "refresh session must be deleted, got %v", err)
	_, err = e.st.GetTokenByRefreshToken(ctx, "rt-"+token)
	assert.True(t, errors.Is(err, store.ErrInvalidRefreshToken), "refresh mapping must be deleted, got %v", err)
	_, active := e.p.activeSessions.Load(token)
	assert.False(t, active, "token must be dropped from keepalive tracking")
	_, cooling := e.p.rotationCooldown.Load(token)
	assert.False(t, cooling, "token must be dropped from rotation cooldown")
}

// waitForLogout returns the grafana_session of the next upstream /logout call.
func (e *admissionEnv) waitForLogout(t *testing.T) string {
	t.Helper()
	select {
	case v := <-e.logouts:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for upstream Grafana logout")
		return ""
	}
}

func TestProxy_AdmissibleRegistryClientIsForwardedAndSessionKept(t *testing.T) {
	env := newAdmissionEnv(t, clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML)
	env.saveSession(t, "tok-ok", "web-app", false)

	rec := env.serve("tok-ok")

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, int32(1), env.upstreamHits.Load())
	env.assertSessionKept(t, "tok-ok")
	_, active := env.p.activeSessions.Load("tok-ok")
	assert.True(t, active)
}

func TestProxy_InadmissibleClientGetsInvalidTokenAndSessionIsEnded(t *testing.T) {
	tests := []struct {
		name      string
		protocols clients.Protocols
		registry  string
		clientID  string
	}{
		{"client removed from registry", clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML, "removed-app"},
		{"dcr protocol disabled for registry client", clients.Protocols{CIMD: true}, "", "web-app"},
		{"empty client_id with unverified disabled", clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newAdmissionEnv(t, tc.protocols, tc.registry)
			env.saveSession(t, "tok-cut", tc.clientID, false)
			// Simulate an earlier request that registered the token for keepalive and rotation backoff.
			env.p.touchActiveSession("tok-cut", "alice")
			env.p.rotationCooldown.Store("tok-cut", time.Now().Add(time.Minute))

			rec := env.serve("tok-cut")

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.Equal(t, inadmissibleChallenge, rec.Header().Get("WWW-Authenticate"))
			assert.Equal(t, int32(0), env.upstreamHits.Load(), "request must not reach upstream")
			env.assertSessionEnded(t, "tok-cut")
			assert.Equal(t, "gs-tok-cut", env.waitForLogout(t), "dedicated Grafana session must be logged out upstream")

			// The token stays rejected afterwards as an unknown session.
			assert.Equal(t, http.StatusUnauthorized, env.serve("tok-cut").Code)
		})
	}
}

func TestProxy_EmptyClientIDIsAdmittedWithUnverified(t *testing.T) {
	env := newAdmissionEnv(t, clients.Protocols{CIMD: true, Unverified: true}, "")
	env.saveSession(t, "tok-anon", "", false)

	assert.Equal(t, http.StatusOK, env.serve("tok-anon").Code)
	env.assertSessionKept(t, "tok-anon")
}

func TestProxy_ZeroClientProtocolsSkipsAdmissionCheck(t *testing.T) {
	env := newAdmissionEnv(t, clients.Protocols{}, "")
	env.saveSession(t, "tok-any", "any-client", false)

	assert.Equal(t, http.StatusOK, env.serve("tok-any").Code)
	env.assertSessionKept(t, "tok-any")
}

func TestProxy_InadmissibleSharedBrowserSessionIsEndedWithoutGrafanaLogout(t *testing.T) {
	env := newAdmissionEnv(t, clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML)
	env.saveSession(t, "tok-shared", "removed-app", true)
	env.saveSession(t, "tok-dedicated", "removed-app", false)

	assert.Equal(t, http.StatusUnauthorized, env.serve("tok-shared").Code)
	env.assertSessionEnded(t, "tok-shared")

	// A later dedicated cut-off acts as a barrier: its logout is the only one Grafana may receive.
	assert.Equal(t, http.StatusUnauthorized, env.serve("tok-dedicated").Code)
	assert.Equal(t, "gs-tok-dedicated", env.waitForLogout(t), "shared browser session must never be logged out upstream")
	select {
	case v := <-env.logouts:
		t.Fatalf("unexpected upstream logout of %q", v)
	default:
	}
}
