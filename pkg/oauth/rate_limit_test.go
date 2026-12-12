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

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/config"
	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

func TestExtractClientIP_UntrustedDefault(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login", nil)
	req.RemoteAddr = "203.0.113.195:45678"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.1")
	req.Header.Set("X-Real-IP", "198.51.100.2")

	// When trustedProxies is omitted or nil, XFF/X-Real-IP MUST be ignored to prevent IP spoofing
	ip := oauth.ExtractClientIP(req)
	assert.Equal(t, "203.0.113.195", ip)

	ipNil := oauth.ExtractClientIP(req, nil)
	assert.Equal(t, "203.0.113.195", ipNil)
}

func TestExtractClientIP_WithTrustedProxies(t *testing.T) {
	trusted := config.ParseTrustedProxies("10.0.0.0/8, 127.0.0.1, ::1")
	require.NotEmpty(t, trusted)

	t.Run("untrusted remote peer ignores XFF and X-Real-IP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login", nil)
		req.RemoteAddr = "192.168.1.50:54321"
		req.Header.Set("X-Forwarded-For", "203.0.113.5")
		req.Header.Set("X-Real-IP", "203.0.113.6")

		ip := oauth.ExtractClientIP(req, trusted)
		assert.Equal(t, "192.168.1.50", ip)
	})

	t.Run("trusted IPv4 proxy skips trusted hops from the right", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login", nil)
		req.RemoteAddr = "10.0.1.1:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.77, 10.0.0.2")

		ip := oauth.ExtractClientIP(req, trusted)
		assert.Equal(t, "203.0.113.77", ip)
	})

	t.Run("trusted proxy falls back to X-Real-IP if XFF empty", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login", nil)
		req.RemoteAddr = "127.0.0.1:44321"
		req.Header.Set("X-Real-IP", "198.51.100.88")

		ip := oauth.ExtractClientIP(req, trusted)
		assert.Equal(t, "198.51.100.88", ip)
	})

	t.Run("trusted proxy with malformed XFF falls back to remote IP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login", nil)
		req.RemoteAddr = "10.0.1.1:12345"
		req.Header.Set("X-Forwarded-For", "not-a-valid-ip")

		ip := oauth.ExtractClientIP(req, trusted)
		assert.Equal(t, "10.0.1.1", ip)
	})

	t.Run("client-supplied hops left of the real client are ignored", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login", nil)
		req.RemoteAddr = "10.0.1.1:12345"
		req.Header.Add("X-Forwarded-For", "198.51.100.99")
		req.Header.Add("X-Forwarded-For", "203.0.113.7, 10.0.0.2")

		assert.Equal(t, "203.0.113.7", oauth.ExtractClientIP(req, trusted))
	})

	t.Run("hop with a port", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login", nil)
		req.RemoteAddr = "10.0.1.1:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.7:55000")

		assert.Equal(t, "203.0.113.7", oauth.ExtractClientIP(req, trusted))
	})

	t.Run("trusted IPv6 proxy loopback", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mcp/auth/login", nil)
		req.RemoteAddr = "[::1]:56789"
		req.Header.Set("X-Forwarded-For", "2001:db8::1")

		ip := oauth.ExtractClientIP(req, trusted)
		assert.Equal(t, "2001:db8::1", ip)
	})
}

func TestRedisRateLimiter_DistributedSynchronization(t *testing.T) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	defer mr.Close()

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	ctx := context.Background()

	// Simulate Replica 1 and Replica 2 sharing the same Redis instance
	replica1 := oauth.NewRedisRateLimiter(rdb, "mcp:ratelimit:test", 3, 2*time.Second, nil)
	replica2 := oauth.NewRedisRateLimiter(rdb, "mcp:ratelimit:test", 3, 2*time.Second, nil)
	defer replica1.Close()
	defer replica2.Close()

	clientIP := "192.0.2.1"

	// Request 1 on Replica 1
	assert.True(t, replica1.Allow(ctx, clientIP), "replica1 request 1 should be allowed")
	// Request 2 on Replica 2
	assert.True(t, replica2.Allow(ctx, clientIP), "replica2 request 2 should be allowed")
	// Request 3 on Replica 1
	assert.True(t, replica1.Allow(ctx, clientIP), "replica1 request 3 should be allowed")
	// Request 4 on Replica 2 - limit reached (3 requests), should be rejected across replicas
	assert.False(t, replica2.Allow(ctx, clientIP), "replica2 request 4 should be rejected across replicas")
	assert.False(t, replica1.Allow(ctx, clientIP), "replica1 request 5 should also be rejected")

	// Fast-forward miniredis time by 3 seconds
	mr.FastForward(3 * time.Second)

	// After window expires, counter resets
	assert.True(t, replica1.Allow(ctx, clientIP), "request after window expiration should be allowed")
}

func TestRedisRateLimiter_FailsClosedWithoutRedis(t *testing.T) {
	limiter := oauth.NewRedisRateLimiter(nil, "mcp:ratelimit:nil", 10, time.Minute, nil)
	assert.False(t, limiter.Allow(context.Background(), "192.0.2.5"), "no redis client must fail closed")

	mr := miniredis.RunT(t)
	down := oauth.NewRedisRateLimiter(redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1}), "p", 10, time.Minute, nil)
	mr.Close()
	allowed, err := down.Check(context.Background(), "192.0.2.5")
	assert.Error(t, err)
	assert.False(t, allowed)
}

func TestHandler_RateLimitUnavailableRejectsRequests(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	st, err := store.NewRedisSessionStore(rdb, nil)
	require.NoError(t, err)
	h := oauth.NewHandler(oauth.Config{ClientProtocols: clients.Protocols{DCR: true}}, st)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	mr.Close()

	for _, target := range []struct{ method, path string }{
		{http.MethodGet, "/mcp/auth/login"},
		{http.MethodPost, "/mcp/auth/token"},
		{http.MethodPost, "/mcp/auth/revoke"},
		{http.MethodPost, "/mcp/auth/register"},
		{http.MethodPost, "/mcp/auth/consent"},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(target.method, target.path, nil))
		assert.Equal(t, http.StatusServiceUnavailable, w.Code, target.path)
		assert.Contains(t, w.Body.String(), "temporarily_unavailable", target.path)
	}
}
