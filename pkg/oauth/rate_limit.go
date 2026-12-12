package oauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// RateLimiter defines the interface for distributed rate limiting.
type RateLimiter interface {
	Allow(ctx context.Context, ip string) bool
	Check(ctx context.Context, ip string) (bool, error)
	Close()
}

// RedisRateLimiter provides atomic distributed sliding/fixed-window rate limiting in Redis per client IP.
// All gateway replicas share the exact same synchronized counter in Redis. No in-memory bucket table
// is maintained to prevent inter-replica desynchronization and eliminate memory exhaustion risks.
type RedisRateLimiter struct {
	client  redis.UniversalClient
	prefix  string
	maxReqs int
	window  time.Duration
	logger  *slog.Logger
	script  *redis.Script
}

// luaRateLimitScript provides atomic rate limit counting with automatic key expiration.
var luaRateLimitScript = redis.NewScript(`
	local current = redis.call('INCR', KEYS[1])
	if current == 1 then
		redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
	elseif redis.call('TTL', KEYS[1]) < 0 then
		redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
	end
	if current > tonumber(ARGV[1]) then
		return 0
	end
	return 1
`)

// NewRedisRateLimiter creates a new RedisRateLimiter.
func NewRedisRateLimiter(client redis.UniversalClient, prefix string, maxReqs int, window time.Duration, logger *slog.Logger) *RedisRateLimiter {
	if prefix == "" {
		prefix = "mcp:ratelimit"
	}
	if window <= 0 {
		window = time.Minute
	}
	if maxReqs <= 0 {
		maxReqs = 60
	}
	return &RedisRateLimiter{
		client:  client,
		prefix:  prefix,
		maxReqs: maxReqs,
		window:  window,
		logger:  logger,
		script:  luaRateLimitScript,
	}
}

// Check atomically counts a request from ip and reports whether it is within the limit. It returns an
// error when Redis cannot be consulted; callers must then reject the request.
func (r *RedisRateLimiter) Check(ctx context.Context, ip string) (bool, error) {
	if r == nil || r.client == nil {
		return false, errors.New("rate limiter has no Redis client")
	}
	if ip == "" {
		return true, nil
	}
	key := fmt.Sprintf("%s:%s", r.prefix, ip)
	windowSecs := int(r.window.Seconds())
	if windowSecs <= 0 {
		windowSecs = 60
	}

	res, err := r.script.Run(ctx, r.client, []string{key}, r.maxReqs, windowSecs).Int()
	if err != nil {
		return false, fmt.Errorf("rate limit check failed: %w", err)
	}
	return res == 1, nil
}

// Allow is Check for callers that only need the decision: it fails closed.
func (r *RedisRateLimiter) Allow(ctx context.Context, ip string) bool {
	allowed, err := r.Check(ctx, ip)
	if err != nil && r != nil && r.logger != nil {
		r.logger.Warn("Rate limit check failed; rejecting the request", "error", err)
	}
	return allowed
}

// Close is a no-op for RedisRateLimiter as Redis TTL handles expiration without local background goroutines.
func (r *RedisRateLimiter) Close() {}

// ExtractClientIP returns the address rate limits are keyed on. It is the peer address, unless the peer
// is a trusted proxy: then it is the first address from the right of X-Forwarded-For that is not itself
// a trusted proxy (entries further left are supplied by the client), or X-Real-IP when there is no
// X-Forwarded-For.
func ExtractClientIP(r *http.Request, trustedProxies ...[]*net.IPNet) string {
	remoteIPStr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || remoteIPStr == "" {
		remoteIPStr = strings.Trim(strings.TrimSpace(r.RemoteAddr), "[]")
	}
	remoteIP := net.ParseIP(remoteIPStr)

	var proxies []*net.IPNet
	if len(trustedProxies) > 0 {
		proxies = trustedProxies[0]
	}

	// Only inspect forwarded headers if remote peer is explicitly in trustedProxies
	if remoteIP == nil || !isTrustedPeer(remoteIP, proxies) {
		return remoteIPStr
	}

	if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
		hops := strings.Split(strings.Join(values, ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			ip := parseForwardedIP(hops[i])
			if ip == nil {
				return remoteIPStr
			}
			if i == 0 || !isTrustedPeer(ip, proxies) {
				return ip.String()
			}
		}
	}
	if ip := parseForwardedIP(r.Header.Get("X-Real-IP")); ip != nil {
		return ip.String()
	}
	return remoteIPStr
}

// parseForwardedIP parses one forwarded address, with or without a port.
func parseForwardedIP(value string) net.IP {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return net.ParseIP(value)
}

func isTrustedPeer(ip net.IP, trustedProxies []*net.IPNet) bool {
	if len(trustedProxies) == 0 || ip == nil {
		return false
	}
	for _, cidr := range trustedProxies {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
