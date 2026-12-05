package extauthz_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/extauthz"
	"grafana-mcp-oauth/pkg/store"
)

const admissionRegistryYAML = `
clients:
  - client_id: web-app
    redirect_uris:
      - https://app.example.com/oauth/callback
`

const inadmissibleChallenge = `Bearer error="invalid_token", error_description="client is no longer authorized", resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource"`

type admissionEnv struct {
	srv     *extauthz.Server
	st      *store.RedisSessionStore
	logouts chan string // grafana_session values received by the mock Grafana /logout
}

func newAdmissionEnv(t *testing.T, protocols clients.Protocols, registryYAML string) *admissionEnv {
	t.Helper()
	env := &admissionEnv{logouts: make(chan string, 16)}

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	st, err := store.NewRedisSessionStore(rdb, []byte("ext-authz-admission-secret-32-bytes!"))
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

	var reg *clients.Registry
	if registryYAML != "" {
		reg, err = clients.ParseRegistry([]byte(registryYAML))
		require.NoError(t, err)
	}

	env.srv = extauthz.NewServer(st, extauthz.Options{
		BaseURL:         "http://localhost:8080",
		ClientProtocols: protocols,
		ClientRegistry:  reg,
		GrafanaURL:      grafana.URL,
		GrafanaClient:   grafana.Client(),
	})
	return env
}

// saveSession stores an access-token session with a linked refresh token, as a token exchange does.
func (e *admissionEnv) saveSession(t *testing.T, token, clientID string, shared bool) {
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
		SharedBrowserSession: shared,
	}
	require.NoError(t, e.st.SaveSession(ctx, token, sess, time.Hour))
	require.NoError(t, e.st.SaveRefreshTokenSession(ctx, sess.RefreshToken, sess, time.Hour))
	require.NoError(t, e.st.SaveRefreshToken(ctx, sess.RefreshToken, token, time.Hour))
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

// checkResult is the transport-neutral outcome of an authorization check.
type checkResult struct {
	allowed   bool
	status    int
	challenge string
}

type transport struct {
	name  string
	check func(t *testing.T, srv *extauthz.Server, token string) checkResult
}

var transports = []transport{
	{"grpc", func(t *testing.T, srv *extauthz.Server, token string) checkResult {
		resp, err := srv.Check(context.Background(), &authv3.CheckRequest{
			Attributes: &authv3.AttributeContext{
				Request: &authv3.AttributeContext_Request{
					Http: &authv3.AttributeContext_HttpRequest{
						Method:  http.MethodPost,
						Path:    "/mcp",
						Headers: map[string]string{"authorization": "Bearer " + token},
					},
				},
			},
		})
		require.NoError(t, err)
		if resp.GetStatus().GetCode() == int32(codes.OK) {
			return checkResult{allowed: true, status: http.StatusOK}
		}
		denied := resp.GetDeniedResponse()
		require.NotNil(t, denied)
		res := checkResult{status: int(denied.GetStatus().GetCode())}
		for _, h := range denied.GetHeaders() {
			if h.GetHeader().GetKey() == "WWW-Authenticate" {
				res.challenge = h.GetHeader().GetValue()
			}
		}
		return res
	}},
	{"http", func(t *testing.T, srv *extauthz.Server, token string) checkResult {
		req := httptest.NewRequest(http.MethodGet, "/extauthz/check", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.HandleHTTPCheck(rec, req)
		return checkResult{
			allowed:   rec.Code == http.StatusOK,
			status:    rec.Code,
			challenge: rec.Header().Get("WWW-Authenticate"),
		}
	}},
}

func TestExtAuthz_AdmissibleRegistryClientIsAllowedAndSessionKept(t *testing.T) {
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			env := newAdmissionEnv(t, clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML)
			env.saveSession(t, "tok-ok", "web-app", false)

			res := tr.check(t, env.srv, "tok-ok")

			assert.True(t, res.allowed)
			env.assertSessionKept(t, "tok-ok")
		})
	}
}

func TestExtAuthz_InadmissibleClientIsDeniedAndSessionIsEnded(t *testing.T) {
	cases := []struct {
		name      string
		protocols clients.Protocols
		registry  string
		clientID  string
	}{
		{"client removed from registry", clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML, "removed-app"},
		{"dcr protocol disabled for registry client", clients.Protocols{CIMD: true}, "", "web-app"},
		{"empty client_id with unverified disabled", clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML, ""},
	}
	for _, tr := range transports {
		for _, tc := range cases {
			t.Run(tr.name+"/"+tc.name, func(t *testing.T) {
				env := newAdmissionEnv(t, tc.protocols, tc.registry)
				env.saveSession(t, "tok-cut", tc.clientID, false)

				res := tr.check(t, env.srv, "tok-cut")

				assert.False(t, res.allowed)
				assert.Equal(t, int(typev3.StatusCode_Unauthorized), res.status)
				assert.Equal(t, inadmissibleChallenge, res.challenge)
				env.assertSessionEnded(t, "tok-cut")
				assert.Equal(t, "gs-tok-cut", env.waitForLogout(t), "dedicated Grafana session must be logged out upstream")
			})
		}
	}
}

func TestExtAuthz_EmptyClientIDIsAllowedWithUnverified(t *testing.T) {
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			env := newAdmissionEnv(t, clients.Protocols{CIMD: true, Unverified: true}, "")
			env.saveSession(t, "tok-anon", "", false)

			assert.True(t, tr.check(t, env.srv, "tok-anon").allowed)
			env.assertSessionKept(t, "tok-anon")
		})
	}
}

func TestExtAuthz_InadmissibleSharedBrowserSessionIsEndedWithoutGrafanaLogout(t *testing.T) {
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			env := newAdmissionEnv(t, clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML)
			env.saveSession(t, "tok-shared", "removed-app", true)
			env.saveSession(t, "tok-dedicated", "removed-app", false)

			assert.False(t, tr.check(t, env.srv, "tok-shared").allowed)
			env.assertSessionEnded(t, "tok-shared")

			// A later dedicated cut-off acts as a barrier: its logout is the only one Grafana may receive.
			assert.False(t, tr.check(t, env.srv, "tok-dedicated").allowed)
			assert.Equal(t, "gs-tok-dedicated", env.waitForLogout(t), "shared browser session must never be logged out upstream")
			select {
			case v := <-env.logouts:
				t.Fatalf("unexpected upstream logout of %q", v)
			default:
			}
		})
	}
}

func TestExtAuthz_ExpiredSessionChallengeIsUnchanged(t *testing.T) {
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			env := newAdmissionEnv(t, clients.Protocols{CIMD: true, DCR: true}, admissionRegistryYAML)

			res := tr.check(t, env.srv, "tok-missing")

			assert.Equal(t, http.StatusUnauthorized, res.status)
			assert.Equal(t, `Bearer error="invalid_token", resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource"`, res.challenge)
		})
	}
}
