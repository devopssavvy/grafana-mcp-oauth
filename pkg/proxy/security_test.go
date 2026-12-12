package proxy

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/store"
)

const testAccessToken = "access-token-under-test"

func newRedisStore(t *testing.T) *store.RedisSessionStore {
	t.Helper()
	mr := miniredis.RunT(t)
	st, err := store.NewRedisSessionStore(redis.NewClient(&redis.Options{Addr: mr.Addr()}), nil)
	require.NoError(t, err)
	return st
}

func saveTestSession(t *testing.T, st *store.RedisSessionStore, ttl time.Duration, mutate ...func(*store.SessionData)) *store.SessionData {
	t.Helper()
	now := time.Now()
	session := &store.SessionData{
		Username:       "dana",
		GrafanaSession: "grafana-cookie-1",
		AccessToken:    testAccessToken,
		CreatedAt:      now,
		IssuedAt:       now,
		ExpiresAt:      now.Add(ttl),
	}
	for _, m := range mutate {
		m(session)
	}
	require.NoError(t, st.SaveSession(context.Background(), testAccessToken, session, ttl))
	return session
}

func startProxy(t *testing.T, cfg Config, st store.SessionStore) (*Proxy, *httptest.Server) {
	t.Helper()
	p, err := NewProxy(cfg, st)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, srv
}

func authorized(t *testing.T, method, url, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+testAccessToken)
	return req
}

func do(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestProxy_StripsClientGrafanaHeaders(t *testing.T) {
	var local, peer atomic.Value
	owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer.Store(r.Header.Clone())
	}))
	defer owner.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		local.Store(r.Header.Clone())
		http.Error(w, "session not found", http.StatusNotFound)
	}))
	defer upstream.Close()

	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	require.NoError(t, st.RegisterMCPSession(context.Background(), "mcp-session-1", owner.URL, time.Minute))
	_, srv := startProxy(t, Config{PeerForwarding: true, TargetURL: upstream.URL, InstanceURL: "http://127.0.0.1:1"}, st)

	req := authorized(t, http.MethodPost, srv.URL+"/mcp?sessionId=mcp-session-1", `{}`)
	restricted := []string{"X-Grafana-URL", "X-Grafana-API-Key", "X-Grafana-Service-Account-Token", "X-Grafana-Id", "X-Access-Token", "X-Grafana-Anything-New"}
	for _, h := range restricted {
		req.Header.Set(h, "client-value")
	}
	req.Header.Set("X-Grafana-Org-Id", "3")
	require.Equal(t, http.StatusOK, do(t, req).StatusCode)

	for name, seen := range map[string]any{"upstream": local.Load(), "peer": peer.Load()} {
		got, ok := seen.(http.Header)
		require.True(t, ok, name)
		for _, h := range restricted {
			assert.Empty(t, got.Get(h), "%s received %s", name, h)
		}
		assert.Equal(t, "3", got.Get("X-Grafana-Org-Id"), name)
	}
}

// streamingUpstream sends events until the request is cancelled and reports that cancellation.
func TestProxy_PeerForwardingOmitsTheGrafanaSession(t *testing.T) {
	var forwarded atomic.Value
	owner := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		forwarded.Store(r.Header.Clone())
	}))
	defer owner.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "session not found", http.StatusNotFound)
	}))
	defer upstream.Close()

	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	require.NoError(t, st.RegisterMCPSession(context.Background(), "mcp-session-2", owner.URL, time.Minute))
	_, srv := startProxy(t, Config{PeerForwarding: true, TargetURL: upstream.URL, InstanceURL: "http://127.0.0.1:1"}, st)

	req := authorized(t, http.MethodPost, srv.URL+"/mcp?sessionId=mcp-session-2", `{}`)
	req.Header.Set("Cookie", "other=kept")
	require.Equal(t, http.StatusOK, do(t, req).StatusCode)

	got, ok := forwarded.Load().(http.Header)
	require.True(t, ok)
	// The owning replica resolves the bearer token and attaches the session itself
	assert.Equal(t, "other=kept", got.Get("Cookie"))
	assert.Equal(t, "Bearer "+testAccessToken, got.Get("Authorization"))
}

func TestProxy_ForwardsToThePeerWhenOnlyTheOtherTransportPathKnowsTheSession(t *testing.T) {
	var forwardedPath atomic.Value
	owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwardedPath.Store(r.URL.Path)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer owner.Close()
	// An upstream serving only the SSE transport: /mcp does not exist, and /mcp/sse does not know a
	// session held by another replica
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		message := "404 page not found"
		if r.URL.Path == "/mcp/sse" {
			message = "session not found"
		}
		http.Error(w, message, http.StatusNotFound)
	}))
	defer upstream.Close()

	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	require.NoError(t, st.RegisterMCPSession(context.Background(), "mcp-session-3", owner.URL, time.Minute))
	_, srv := startProxy(t, Config{PeerForwarding: true, TargetURL: upstream.URL, InstanceURL: "http://127.0.0.1:1"}, st)

	resp := do(t, authorized(t, http.MethodPost, srv.URL+"/mcp/?sessionid=mcp-session-3", `{}`))
	assert.Equal(t, http.StatusAccepted, resp.StatusCode)
	assert.Equal(t, "/mcp/sse", forwardedPath.Load())
}

func streamingUpstream(t *testing.T, firstEvent string) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	cancelled := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, firstEvent)
		for {
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				cancelled <- struct{}{}
				return
			case <-time.After(20 * time.Millisecond):
				_, _ = io.WriteString(w, "data: tick\n\n")
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, cancelled
}

func TestProxy_EndsEventStreamsOfEndedSessions(t *testing.T) {
	for _, tc := range []struct {
		name, method, first string
		ttl                 time.Duration
		revoke              bool
	}{
		{"revoked stream announcing a session", http.MethodGet, "event: endpoint\ndata: /mcp/messages?sessionId=abc123\n\n", time.Minute, true},
		{"revoked stream without a session", http.MethodGet, "data: hello\n\n", time.Minute, true},
		{"revoked POST response stream", http.MethodPost, "data: hello\n\n", time.Minute, true},
		{"expired stream", http.MethodGet, "data: hello\n\n", 600 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, cancelled := streamingUpstream(t, tc.first)
			st := newRedisStore(t)
			saveTestSession(t, st, tc.ttl)
			interval := 100 * time.Millisecond
			if !tc.revoke {
				interval = time.Hour // the expiry alone must schedule the check
			}
			_, srv := startProxy(t, Config{TargetURL: upstream.URL, StreamCheckInterval: interval}, st)

			// A GET carries no body: an unread one lets the HTTP server break the upstream connection
			body := ""
			if tc.method == http.MethodPost {
				body = `{}`
			}
			resp := do(t, authorized(t, tc.method, srv.URL+"/mcp/sse", body))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			reader := bufio.NewReader(resp.Body)
			_, err := reader.ReadString('\n')
			require.NoError(t, err)

			if tc.revoke {
				require.NoError(t, st.DeleteSession(context.Background(), testAccessToken))
			}

			start := time.Now()
			_, err = io.Copy(io.Discard, reader)
			assert.NoError(t, err, "the stream should close cleanly")
			assert.Less(t, time.Since(start), 5*time.Second)
			select {
			case <-cancelled:
			case <-time.After(2 * time.Second):
				t.Fatal("the upstream request was not cancelled")
			}
		})
	}
}

func TestProxy_DoesNotReplayResultsQuotingTheInitializationError(t *testing.T) {
	const phrase = "is invalid during session initialization"
	for name, body := range map[string]string{
		"result quoting the phrase":       `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"log: method ` + phrase + `"}]}}`,
		"result next to an error":         `{"jsonrpc":"2.0","id":1,"result":{},"error":{"message":"` + phrase + `"}}`,
		"error quoting it in its data":    `{"jsonrpc":"2.0","id":1,"error":{"message":"failed","data":"` + phrase + `"}}`,
		"plain text quoting the phrase":   "the method " + phrase,
		"oversized error with the phrase": `{"jsonrpc":"2.0","id":1,"error":{"message":"` + phrase + strings.Repeat("x", maxInspectedResponseBytes) + `"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, body)
			}))
			defer upstream.Close()
			st := newRedisStore(t)
			saveTestSession(t, st, time.Minute)
			_, srv := startProxy(t, Config{TargetURL: upstream.URL}, st)

			resp := do(t, authorized(t, http.MethodPost, srv.URL+"/mcp", `{"method":"tools/call"}`))
			got, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, body, string(got))
			assert.Equal(t, int32(1), calls.Load())
		})
	}
}

func TestProxy_StreamsLargeResponsesInsteadOfBufferingThem(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(make([]byte, 4*maxInspectedResponseBytes))
		w.(http.Flusher).Flush()
		<-release
	}))
	defer upstream.Close()
	defer close(release)

	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	_, srv := startProxy(t, Config{TargetURL: upstream.URL}, st)

	resp := do(t, authorized(t, http.MethodPost, srv.URL+"/mcp", `{}`))
	// The upstream has not finished: receiving this much proves nothing waits for the whole body.
	_, err := io.ReadFull(resp.Body, make([]byte, 2*maxInspectedResponseBytes))
	require.NoError(t, err)
}

func TestPeerAddressRestrictions(t *testing.T) {
	for ip, allowed := range map[string]bool{
		"10.1.2.3": true, "172.16.0.9": true, "192.168.1.1": true, "100.64.0.1": true, "127.0.0.1": true, "fd00::1": true,
		"203.0.113.10": false, "8.8.8.8": false, "2001:db8::1": false, "169.254.169.254": false, "fe80::1": false,
	} {
		assert.Equal(t, allowed, checkPeerIP(net.ParseIP(ip), defaultPeerCIDRs) == nil, ip)
	}
	_, public, err := net.ParseCIDR("203.0.113.0/24")
	require.NoError(t, err)
	assert.NoError(t, checkPeerIP(net.ParseIP("203.0.113.10"), []*net.IPNet{public}))
	assert.Error(t, checkPeerIP(net.ParseIP("10.1.2.3"), []*net.IPNet{public}), "configured networks replace the defaults")

	client := newPeerClient([]*net.IPNet{public})
	_, err = client.Get("http://127.0.0.1:1/")
	assert.ErrorContains(t, err, "outside the allowed peer networks")
}

func TestProxy_RotationCannotExtendPastMaxLifetime(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	st := newRedisStore(t)
	st.SetMaxAccessTokenLifetime(time.Second)
	saveTestSession(t, st, time.Second)
	_, srv := startProxy(t, Config{
		TargetURL:        upstream.URL,
		GrafanaURL:       "http://grafana.invalid",
		RotationInterval: 20 * time.Millisecond,
		SessionTTL:       time.Hour,
		RotateFunc:       func(_ context.Context, _, current string) (string, error) { return current, nil },
	}, st)

	deadline := time.Now().Add(1300 * time.Millisecond)
	status := http.StatusOK
	for time.Now().Before(deadline) {
		status = do(t, authorized(t, http.MethodGet, srv.URL+"/mcp/sse", "")).StatusCode
		time.Sleep(100 * time.Millisecond)
	}
	assert.Equal(t, http.StatusUnauthorized, status, "a token in constant use must still expire")
}

// An access token can reach its maximum lifetime while its Grafana session is rotating. The new cookie
// must then be kept for the refresh token.
func TestProxy_RotationCrossingTheDeadlineKeepsTheRefreshTokenUsable(t *testing.T) {
	st := newRedisStore(t)
	st.SetMaxAccessTokenLifetime(500 * time.Millisecond)
	session := saveTestSession(t, st, 500*time.Millisecond, func(s *store.SessionData) {
		s.RefreshToken = "refresh-1"
		s.FamilyID = "family-1"
		s.LastRotatedAt = time.Now().Add(-time.Hour)
	})
	require.NoError(t, st.SaveRefreshTokenSession(context.Background(), "refresh-1", session, time.Hour))
	require.NoError(t, st.SaveTokenFamily(context.Background(), "family-1",
		store.TokenFamily{AccessToken: testAccessToken, RefreshToken: "refresh-1"}, time.Hour))

	rotated := make(chan struct{})
	p, _ := startProxy(t, Config{
		GrafanaURL:       "http://grafana.invalid",
		RotationInterval: time.Minute,
		RotateFunc: func(context.Context, string, string) (string, error) {
			defer close(rotated)
			time.Sleep(700 * time.Millisecond)
			return "grafana-cookie-2", nil
		},
	}, st)
	p.triggerAsyncGrafanaRotation(testAccessToken, session.GrafanaSession, session.Username, time.Hour)
	<-rotated

	assert.Eventually(t, func() bool {
		refresh, err := st.GetRefreshSession(context.Background(), "refresh-1")
		return err == nil && refresh.GrafanaSession == "grafana-cookie-2"
	}, 2*time.Second, 20*time.Millisecond)
}

func redisStoreWithServer(t *testing.T) (*store.RedisSessionStore, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	st, err := store.NewRedisSessionStore(redis.NewClient(&redis.Options{Addr: mr.Addr()}), nil)
	require.NoError(t, err)
	return st, mr
}

func sessionPointerKeys(mr *miniredis.Miniredis) []string {
	var found []string
	for _, k := range mr.Keys() {
		if strings.HasPrefix(k, "mcp:mcp_session:") {
			found = append(found, k)
		}
	}
	return found
}

func TestProxy_DoesNotForwardToAPeerUnlessEnabled(t *testing.T) {
	var ownerHits atomic.Int32
	owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ownerHits.Add(1)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer owner.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "session not found", http.StatusNotFound)
	}))
	defer upstream.Close()

	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	// A pointer left by a replica that does forward must not make this one forward
	require.NoError(t, st.RegisterMCPSession(context.Background(), "mcp-session-off", owner.URL, time.Minute))
	_, srv := startProxy(t, Config{TargetURL: upstream.URL, InstanceURL: "http://127.0.0.1:1"}, st)

	resp := do(t, authorized(t, http.MethodPost, srv.URL+"/mcp?sessionId=mcp-session-off", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Contains(t, string(body), "session not found")
	assert.Zero(t, ownerHits.Load(), "the request must not reach another replica")
}

func TestProxy_WritesSessionPointersOnlyWhenPeerForwardingIsEnabled(t *testing.T) {
	const streamableID = "streamable-session-id"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: endpoint\ndata: /mcp/sse?sessionid=sse-session-id\n\n"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		w.Header().Set("Mcp-Session-Id", streamableID)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	for _, tc := range []struct {
		name    string
		enabled bool
		want    int
	}{{"disabled", false, 0}, {"enabled", true, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			st, mr := redisStoreWithServer(t)
			saveTestSession(t, st, time.Minute)
			_, srv := startProxy(t, Config{PeerForwarding: tc.enabled, TargetURL: upstream.URL, InstanceURL: "http://127.0.0.1:1"}, st)

			require.Equal(t, http.StatusOK, do(t, authorized(t, http.MethodPost, srv.URL+"/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)).StatusCode)

			stream := authorized(t, http.MethodGet, srv.URL+"/mcp/sse", "")
			stream.Header.Set("Accept", "text/event-stream")
			resp := do(t, stream)
			buf := make([]byte, 128)
			_, err := resp.Body.Read(buf)
			require.NoError(t, err)

			// The stream pointer is written while the first event is read
			assert.Eventually(t, func() bool { return len(sessionPointerKeys(mr)) == tc.want }, 2*time.Second, 20*time.Millisecond)
			time.Sleep(100 * time.Millisecond)
			assert.Len(t, sessionPointerKeys(mr), tc.want)
		})
	}
}

func TestNewProxy_WarnsWhenPeerForwardingUsesPlainHTTP(t *testing.T) {
	for _, tc := range []struct {
		name         string
		enabled      bool
		instanceURL  string
		wantWarning  bool
		wantInDetail string
	}{
		{"enabled over http", true, "http://10.0.0.5:8080", true, "unencrypted"},
		{"enabled over https", true, "https://replica-1.internal:8443", false, ""},
		{"disabled over http", false, "http://10.0.0.5:8080", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs strings.Builder
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			p, err := NewProxy(Config{PeerForwarding: tc.enabled, InstanceURL: tc.instanceURL, Logger: logger}, newRedisStore(t))
			require.NoError(t, err)
			t.Cleanup(p.Close)

			if tc.wantWarning {
				assert.Equal(t, 1, strings.Count(logs.String(), "level=WARN"))
				assert.Contains(t, logs.String(), tc.wantInDetail)
				assert.Contains(t, logs.String(), "sticky routing")
			} else {
				assert.NotContains(t, logs.String(), "Peer forwarding")
			}
		})
	}
}

func TestProxy_ClientConnectionHeaderCannotDropInjectedHeaders(t *testing.T) {
	var seen atomic.Value
	var attempts atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Clone())
		if r.URL.Query().Get("retry") == "1" && attempts.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"method \"tools/list\" is invalid during session initialization"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	withConnection := func(req *http.Request) *http.Request {
		req.Header.Set("Connection", "Cookie, X-Forwarded-User, close")
		req.Header.Set("Cookie", "grafana_session=client-chosen; other=kept")
		req.Header.Set("X-Forwarded-User", "someone-else")
		return req
	}
	assertInjected := func(t *testing.T, name string) {
		t.Helper()
		got, ok := seen.Load().(http.Header)
		require.True(t, ok, name)
		assert.Contains(t, got.Get("Cookie"), "grafana_session=grafana-cookie-1", name)
		assert.NotContains(t, got.Get("Cookie"), "client-chosen", name)
		assert.Contains(t, got.Get("Cookie"), "other=kept", name)
		assert.Equal(t, "dana", got.Get("X-Forwarded-User"), name)
	}

	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	_, srv := startProxy(t, Config{TargetURL: upstream.URL, InstanceURL: "http://127.0.0.1:1"}, st)

	require.Equal(t, http.StatusOK, do(t, withConnection(authorized(t, http.MethodPost, srv.URL+"/mcp", `{}`))).StatusCode)
	assertInjected(t, "direct request")

	// The request is repeated after an initialization error, from a copy of the headers
	seen.Store(http.Header{})
	require.Equal(t, http.StatusOK, do(t, withConnection(authorized(t, http.MethodPost, srv.URL+"/mcp?retry=1", `{}`))).StatusCode)
	assert.Equal(t, int32(2), attempts.Load(), "the request was retried")
	assertInjected(t, "retried request")
}

func TestProxy_ClientConnectionHeaderCannotDropHeadersOnThePeerHop(t *testing.T) {
	var forwarded atomic.Value
	owner := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		forwarded.Store(r.Header.Clone())
	}))
	defer owner.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "session not found", http.StatusNotFound)
	}))
	defer upstream.Close()

	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	require.NoError(t, st.RegisterMCPSession(context.Background(), "mcp-session-hop", owner.URL, time.Minute))
	_, srv := startProxy(t, Config{PeerForwarding: true, TargetURL: upstream.URL, InstanceURL: "http://127.0.0.1:1"}, st)

	req := authorized(t, http.MethodPost, srv.URL+"/mcp?sessionId=mcp-session-hop", `{}`)
	req.Header.Set("Connection", "Cookie, X-Forwarded-User")
	req.Header.Set("Cookie", "other=kept")
	require.Equal(t, http.StatusOK, do(t, req).StatusCode)

	got, ok := forwarded.Load().(http.Header)
	require.True(t, ok)
	assert.Equal(t, "other=kept", got.Get("Cookie"), "the cookie is not dropped on the way to the owner")
	assert.Equal(t, "dana", got.Get("X-Forwarded-User"))
}
