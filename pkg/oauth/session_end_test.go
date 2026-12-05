package oauth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

// TestEndSession_UpstreamLogoutSurvivesRequestCancellation verifies that the asynchronous
// Grafana logout started by EndSession still completes after the caller's request context is
// cancelled, and that it does not inherit a deadline that has already passed.
func TestEndSession_UpstreamLogoutSurvivesRequestCancellation(t *testing.T) {
	tests := []struct {
		name   string
		newCtx func() (context.Context, context.CancelFunc)
	}{
		{
			name:   "cancelled right after EndSession returns",
			newCtx: func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) },
		},
		{
			name: "deadline already passed",
			newCtx: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loggedOut := make(chan string, 1)
			grafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Arrive after the caller has cancelled its context.
				time.Sleep(50 * time.Millisecond)
				if r.URL.Path == "/logout" {
					if c, err := r.Cookie("grafana_session"); err == nil {
						loggedOut <- c.Value
					}
				}
				w.WriteHeader(http.StatusFound)
			}))
			defer grafana.Close()

			mr := miniredis.RunT(t)
			st, err := store.NewRedisSessionStore(redis.NewClient(&redis.Options{Addr: mr.Addr()}), []byte("super-secret-master-salt-1234567890"))
			require.NoError(t, err)

			session := &store.SessionData{
				UserID:         "1",
				Username:       "admin",
				ClientID:       "removed-app",
				GrafanaSession: "dedicated-grafana-session",
				CreatedAt:      time.Now(),
				ExpiresAt:      time.Now().Add(time.Hour),
			}
			require.NoError(t, st.SaveSession(context.Background(), "access-token", session, time.Hour))

			ctx, cancel := tt.newCtx()
			err = oauth.EndSession(ctx, st, "access-token", session, grafana.URL, nil, nil)
			cancel()
			require.NoError(t, err)

			_, err = st.GetSession(context.Background(), "access-token")
			assert.ErrorIs(t, err, store.ErrSessionNotFound)

			select {
			case got := <-loggedOut:
				assert.Equal(t, "dedicated-grafana-session", got)
			case <-time.After(3 * time.Second):
				t.Fatal("upstream Grafana logout did not arrive after the request context ended")
			}
		})
	}
}
