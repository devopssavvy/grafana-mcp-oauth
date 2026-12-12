package proxy

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// upstreamLog records the requests an upstream saw, in order.
type upstreamLog struct {
	mu      sync.Mutex
	paths   []string
	headers []http.Header
}

func (l *upstreamLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.paths = append(l.paths, r.URL.Path)
	l.headers = append(l.headers, r.Header.Clone())
}

func (l *upstreamLog) seen() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.paths...)
}

func (l *upstreamLog) last() http.Header {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.headers[len(l.headers)-1]
}

// streamableUpstream behaves like mcp-grafana over Streamable HTTP: a GET on /mcp is answered with 405
// (the server offers no standalone stream) and the SSE paths do not exist.
func streamableUpstream(t *testing.T, log *upstreamLog) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		if r.URL.Path == "/mcp" && r.Method == http.MethodGet {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// sseOnlyUpstream behaves like an SSE-only mcp-grafana: /mcp does not exist, /mcp/sse is the stream.
func sseOnlyUpstream(t *testing.T, log *upstreamLog) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	cancelled := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		if r.URL.Path != "/mcp/sse" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: endpoint\ndata: /mcp/message?sessionid=sse-session-id\n\n")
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

func TestProxy_GetMcpReachesAStreamableHTTPUpstreamUnchanged(t *testing.T) {
	for _, path := range []string{"/mcp", "/mcp/"} {
		t.Run(path, func(t *testing.T) {
			var log upstreamLog
			upstream := streamableUpstream(t, &log)
			st := newRedisStore(t)
			saveTestSession(t, st, time.Minute)
			_, srv := startProxy(t, Config{TargetURL: upstream.URL}, st)

			req := authorized(t, http.MethodGet, srv.URL+path, "")
			req.Header.Set("Accept", "text/event-stream")
			resp := do(t, req)

			// The spec lets a server answer 405 instead of offering a standalone stream, and a client
			// must see that answer, not a 404
			assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
			assert.Equal(t, http.MethodPost, resp.Header.Get("Allow"))
			assert.Equal(t, []string{"/mcp"}, log.seen(), "no request is made to the SSE path")
		})
	}
}

func TestProxy_GetMcpStreamsFromAStreamableHTTPUpstreamThatOffersOne(t *testing.T) {
	var log upstreamLog
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: hello\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()
	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	_, srv := startProxy(t, Config{TargetURL: upstream.URL}, st)

	req := authorized(t, http.MethodGet, srv.URL+"/mcp", "")
	req.Header.Set("Mcp-Session-Id", "streamable-session")
	resp := do(t, req)

	require.Equal(t, http.StatusOK, resp.StatusCode)
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "data: hello\n", line)
	assert.Equal(t, []string{"/mcp"}, log.seen())
	assert.Equal(t, "streamable-session", log.last().Get("Mcp-Session-Id"), "the session ID header is kept")
}

func TestProxy_GetMcpFallsBackToTheSSEPathOfAnSSEOnlyUpstream(t *testing.T) {
	var log upstreamLog
	upstream, _ := sseOnlyUpstream(t, &log)
	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	_, srv := startProxy(t, Config{TargetURL: upstream.URL}, st)

	req := authorized(t, http.MethodGet, srv.URL+"/mcp", "")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("X-Grafana-Url", "http://attacker.invalid")
	req.Header.Set("Connection", "Cookie")
	resp := do(t, req)

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "event: endpoint\n", line)
	assert.Equal(t, []string{"/mcp", "/mcp/sse"}, log.seen())

	// The retried request carries the same credentials and loses the same client headers
	forwarded := log.last()
	assert.Equal(t, "grafana_session=grafana-cookie-1", forwarded.Get("Cookie"))
	assert.Equal(t, "dana", forwarded.Get("X-Forwarded-User"))
	assert.Empty(t, forwarded.Get("X-Grafana-Url"))
	assert.Empty(t, forwarded.Get("Authorization"))
}

func TestProxy_GetMcpFallbackStreamEndsWithItsSession(t *testing.T) {
	var log upstreamLog
	upstream, cancelled := sseOnlyUpstream(t, &log)
	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	_, srv := startProxy(t, Config{TargetURL: upstream.URL, StreamCheckInterval: 100 * time.Millisecond}, st)

	resp := do(t, authorized(t, http.MethodGet, srv.URL+"/mcp", ""))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	reader := bufio.NewReader(resp.Body)
	_, err := reader.ReadString('\n')
	require.NoError(t, err)

	require.NoError(t, st.DeleteSession(context.Background(), testAccessToken))

	start := time.Now()
	_, err = io.Copy(io.Discard, reader)
	assert.NoError(t, err, "the stream should close cleanly")
	assert.Less(t, time.Since(start), 5*time.Second)
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("the upstream request was not cancelled")
	}
}

func TestProxy_GetMcpFallbackStreamRegistersItsSessionOnlyWithPeerForwarding(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		want    int
	}{{"disabled", false, 0}, {"enabled", true, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			var log upstreamLog
			upstream, _ := sseOnlyUpstream(t, &log)
			st, mr := redisStoreWithServer(t)
			saveTestSession(t, st, time.Minute)
			_, srv := startProxy(t, Config{PeerForwarding: tc.enabled, TargetURL: upstream.URL, InstanceURL: "http://127.0.0.1:1"}, st)

			resp := do(t, authorized(t, http.MethodGet, srv.URL+"/mcp", ""))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_, err := resp.Body.Read(make([]byte, 128))
			require.NoError(t, err)

			assert.Eventually(t, func() bool { return len(sessionPointerKeys(mr)) == tc.want }, 2*time.Second, 20*time.Millisecond)
			time.Sleep(100 * time.Millisecond)
			assert.Len(t, sessionPointerKeys(mr), tc.want)
		})
	}
}

func TestProxy_GetMcpKeepsTheNotFoundWhenNeitherPathExists(t *testing.T) {
	var log upstreamLog
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		http.Error(w, "unknown session", http.StatusNotFound)
	}))
	defer upstream.Close()
	st := newRedisStore(t)
	saveTestSession(t, st, time.Minute)
	_, srv := startProxy(t, Config{TargetURL: upstream.URL}, st)

	req := authorized(t, http.MethodGet, srv.URL+"/mcp", "")
	req.Header.Set("Mcp-Session-Id", "ended-session")
	resp := do(t, req)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Contains(t, string(body), "unknown session", "the answer of /mcp is kept")
	assert.Equal(t, []string{"/mcp", "/mcp/sse"}, log.seen())
}
