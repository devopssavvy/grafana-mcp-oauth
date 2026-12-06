package proxy

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

// logoutRecorder is a fake Grafana that records the session cookie of every /logout call.
type logoutRecorder struct {
	mu      sync.Mutex
	cookies []string
	seen    chan string
}

func newLogoutRecorder(t *testing.T) (*logoutRecorder, *httptest.Server) {
	t.Helper()
	rec := &logoutRecorder{seen: make(chan string, 10)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			if c, err := r.Cookie("grafana_session"); err == nil {
				rec.mu.Lock()
				rec.cookies = append(rec.cookies, c.Value)
				rec.mu.Unlock()
				rec.seen <- c.Value
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return rec, srv
}

func (r *logoutRecorder) loggedOut(cookie string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.cookies {
		if c == cookie {
			return true
		}
	}
	return false
}

// startBlockedRotation sends one request that triggers a rotation and returns once the rotation
// has called Grafana and is blocked before persisting its result; closing release unblocks it.
// A non-empty refreshToken binds the session to a stored refresh session.
func startBlockedRotation(t *testing.T, sharedBrowserSession bool, refreshToken string) (*Proxy, *mockStore, *logoutRecorder, chan struct{}) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	rec, grafana := newLogoutRecorder(t)

	st := &mockStore{sessions: map[string]*store.SessionData{
		"ending-token": {
			Username:             "alice",
			GrafanaSession:       "cookie-before-rotation",
			SharedBrowserSession: sharedBrowserSession,
			CreatedAt:            time.Now().Add(-15 * time.Minute),
			LastRotatedAt:        time.Now().Add(-10 * time.Minute),
			ExpiresAt:            time.Now().Add(time.Hour),
			RefreshToken:         refreshToken,
		},
	}}
	if refreshToken != "" {
		refreshSession := *st.sessions["ending-token"]
		st.refreshSessions = map[string]*store.SessionData{refreshToken: &refreshSession}
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	p, err := NewProxy(Config{
		TargetURL:        upstream.URL,
		BaseURL:          "http://localhost:8080",
		GrafanaURL:       grafana.URL,
		RotationInterval: 5 * time.Minute,
		RotateFunc: func(ctx context.Context, grafanaURL, currentSession string) (string, error) {
			close(entered)
			<-release
			return "cookie-after-rotation", nil
		},
	}, st)
	if err != nil {
		t.Fatalf("failed to create proxy: %v", err)
	}
	t.Cleanup(p.Close)

	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","method":"tools/list","id":1}`)))
	req.Header.Set("Authorization", "Bearer ending-token")
	req.Header.Set("Content-Type", "application/json")
	p.ServeHTTP(httptest.NewRecorder(), req)

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("rotation was not triggered")
	}
	return p, st, rec, release
}

func waitRotationDone(t *testing.T, p *Proxy, token string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, inFlight := p.inFlightRotation.Load(token); !inFlight {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("rotation did not finish")
}

func waitLoggedOut(t *testing.T, rec *logoutRecorder, cookie string) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for !rec.loggedOut(cookie) {
		select {
		case <-rec.seen:
		case <-deadline:
			t.Fatalf("Grafana session %q was not logged out upstream", cookie)
		}
	}
}

func endSession(t *testing.T, st *mockStore, p *Proxy, token string) {
	t.Helper()
	session, err := st.GetSession(context.Background(), token)
	if err != nil {
		t.Fatalf("session missing before it was ended: %v", err)
	}
	if err := oauth.EndSession(context.Background(), st, token, session, p.grafanaURL, p.grafanaClient, p.logger); err != nil {
		t.Fatalf("EndSession failed: %v", err)
	}
}

func TestProxy_Rotation_SessionEndedInFlight_LogsOutRotatedDedicatedSession(t *testing.T) {
	p, st, rec, release := startBlockedRotation(t, false, "")

	endSession(t, st, p, "ending-token")
	close(release)

	waitLoggedOut(t, rec, "cookie-after-rotation")
	waitRotationDone(t, p, "ending-token")

	if _, err := st.GetSession(context.Background(), "ending-token"); !errors.Is(err, store.ErrSessionNotFound) {
		t.Fatalf("ended session must stay deleted, got err=%v", err)
	}
	if _, active := p.activeSessions.Load("ending-token"); active {
		t.Error("ended session must be pruned from the keepalive set")
	}
}

func TestProxy_Rotation_SessionEndedInFlight_KeepsSharedBrowserSession(t *testing.T) {
	p, st, rec, release := startBlockedRotation(t, true, "")

	endSession(t, st, p, "ending-token")
	close(release)
	waitRotationDone(t, p, "ending-token")

	if _, err := st.GetSession(context.Background(), "ending-token"); !errors.Is(err, store.ErrSessionNotFound) {
		t.Fatalf("ended session must stay deleted, got err=%v", err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.cookies) != 0 {
		t.Errorf("a shared browser session must never be logged out upstream, got logouts %v", rec.cookies)
	}
}

func TestProxy_Rotation_DoesNotRotateEndedSession(t *testing.T) {
	rotated := make(chan struct{}, 1)
	p, err := NewProxy(Config{
		TargetURL:        "http://127.0.0.1:1",
		BaseURL:          "http://localhost:8080",
		GrafanaURL:       "http://grafana:3000",
		RotationInterval: 5 * time.Minute,
		RotateFunc: func(ctx context.Context, grafanaURL, currentSession string) (string, error) {
			rotated <- struct{}{}
			return "cookie-after-rotation", nil
		},
	}, &mockStore{})
	if err != nil {
		t.Fatalf("failed to create proxy: %v", err)
	}
	defer p.Close()

	p.triggerAsyncGrafanaRotation("ended-token", "cookie-before-rotation", "alice", time.Hour)
	waitRotationDone(t, p, "ended-token")

	select {
	case <-rotated:
		t.Fatal("a session already ended must not be rotated in Grafana")
	default:
	}
}

func TestProxy_Rotation_SessionEndedInFlight_LogsOutWhenRefreshSessionEndedToo(t *testing.T) {
	p, st, rec, release := startBlockedRotation(t, false, "ending-refresh-token")

	endSession(t, st, p, "ending-token")
	close(release)

	waitLoggedOut(t, rec, "cookie-after-rotation")
	waitRotationDone(t, p, "ending-token")
	if _, err := st.GetRefreshSession(context.Background(), "ending-refresh-token"); !errors.Is(err, store.ErrInvalidRefreshToken) {
		t.Fatalf("ended refresh session must stay deleted, got err=%v", err)
	}
}

func TestProxy_Rotation_AccessSessionExpiredInFlight_KeepsRefreshTokenGrafanaSession(t *testing.T) {
	p, st, rec, release := startBlockedRotation(t, false, "live-refresh-token")

	// Only the access session disappears, as when its TTL runs out: the refresh token stays valid.
	if err := st.DeleteSession(context.Background(), "ending-token"); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	close(release)
	waitRotationDone(t, p, "ending-token")

	if _, err := st.GetRefreshSession(context.Background(), "live-refresh-token"); err != nil {
		t.Fatalf("refresh session must survive the expiry of its access session, got err=%v", err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.cookies) != 0 {
		t.Errorf("the Grafana session a live refresh token depends on must not be logged out, got logouts %v", rec.cookies)
	}
}
