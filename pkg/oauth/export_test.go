package oauth

import "time"

// DisableRefreshReuseGraceForTest makes any second use of a refresh token count as reuse.
func DisableRefreshReuseGraceForTest(h *Handler) { h.reuseGrace = 0 }

// RefreshTokenTTLForTest exposes how long the records of a refresh token issued at now are kept.
func RefreshTokenTTLForTest(h *Handler, familyStart, now time.Time) time.Duration {
	return h.refreshTokenTTL(familyStart, now)
}
