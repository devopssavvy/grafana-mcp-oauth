package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"time"

	"grafana-mcp-oauth/pkg/crypto"
	"grafana-mcp-oauth/pkg/store"
)

const (
	// refreshReuseGrace is how long after its exchange a refresh token may be presented again without
	// ending its family: the request is still rejected, but a client that raced itself keeps working.
	refreshReuseGrace = 10 * time.Second
	// refreshTimeout bounds one refresh exchange, which must run to completion once started.
	refreshTimeout = 20 * time.Second
	// refreshLockTTL outlives refreshTimeout so the lock cannot lapse under its holder.
	refreshLockTTL = 30 * time.Second
	// refreshLockWait is how long a refresh waits for a rotation of the same login to finish.
	refreshLockWait = 5 * time.Second
	// minRefreshRecordTTL keeps the TTL of refresh records positive, whatever the arithmetic gives.
	minRefreshRecordTTL = time.Second
)

// handleRefreshTokenGrant issues new tokens for a refresh token (OAuth 2.1 single-use rotation).
//
// The token is consumed only once everything that can fail has succeeded: a rejected client or a
// Grafana outage leaves it usable. Presenting an already exchanged token ends its whole family.
func (h *Handler) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	refreshToken := r.FormValue("refresh_token")
	if refreshToken == "" {
		sendTokenError(w, http.StatusBadRequest, "invalid_request", "missing refresh_token parameter")
		return
	}

	reqClientID := r.FormValue("client_id")
	if h.clientVerificationRequired() && reqClientID == "" {
		sendTokenError(w, http.StatusBadRequest, "invalid_client", "client_id parameter is required")
		return
	}
	// Reject unresolvable clients before the refresh token is looked at
	if h.rejectInadmissibleClient(w, reqClientID) {
		return
	}

	// A client that disconnects must not interrupt the exchange between the Grafana rotation and the
	// writes that record its result.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), refreshTimeout)
	defer cancel()

	session, ok := h.loadRefreshSession(ctx, w, refreshToken, reqClientID)
	if !ok {
		return
	}

	// Serialize with the proxy's background rotation of the same login and with concurrent refreshes.
	lockKey := session.AccessToken
	if lockKey == "" {
		lockKey = refreshToken
	}
	release, ok := h.acquireRefreshLock(ctx, lockKey)
	if !ok {
		sendTemporarilyUnavailable(w, "another request is rotating this session, please retry")
		return
	}
	defer release()

	// Read again under the lock: the token may have been used or the cookie rotated meanwhile.
	if session, ok = h.loadRefreshSession(ctx, w, refreshToken, reqClientID); !ok {
		return
	}

	if h.endLoginAtRefreshCap(ctx, w, refreshToken, session) {
		return
	}

	if !h.renewGrafanaSession(ctx, w, refreshToken, session) {
		return
	}
	h.issueRefreshedTokens(ctx, w, refreshToken, session)
}

// loadRefreshSession reads the refresh session without consuming it and checks the client binding
// (OAuth 2.1 Section 4.3.2). On failure it has written the response.
func (h *Handler) loadRefreshSession(ctx context.Context, w http.ResponseWriter, refreshToken, reqClientID string) (*store.SessionData, bool) {
	session, err := h.store.GetRefreshSession(ctx, refreshToken)
	if errors.Is(err, store.ErrInvalidRefreshToken) {
		h.endFamilyOfReusedToken(ctx, refreshToken)
		sendTokenError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid, expired, or already used")
		return nil, false
	} else if err != nil {
		h.cfg.Logger.Error("Failed to read refresh session", "error", err)
		sendTemporarilyUnavailable(w, "session store is unavailable, please retry")
		return nil, false
	}

	if (h.clientVerificationRequired() || session.ClientID != "") && reqClientID == "" {
		sendTokenError(w, http.StatusBadRequest, "invalid_client", "client_id parameter is required")
		return nil, false
	}
	if reqClientID != "" && subtle.ConstantTimeCompare([]byte(reqClientID), []byte(session.ClientID)) != 1 {
		sendTokenError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return nil, false
	}
	return session, true
}

// refreshTokenTTL is how long the records of a refresh token issued at now are kept: the window of one
// token, or the time left until MAX_REFRESH_TOKEN_LIFETIME after the start of the login, whichever is
// shorter. The records outlive the cap by the longest lifetime of an access token, which is the latest
// a client holding the last access token comes back: a refresh in that time finds the login, sees the
// cap and ends it (logging out its dedicated Grafana session). If the records ended at the cap, that
// refresh would find nothing to end.
func (h *Handler) refreshTokenTTL(familyStart, now time.Time) time.Duration {
	untilCap := familyStart.Add(h.cfg.MaxRefreshTokenLifetime).Sub(now)
	// Saturate instead of wrapping: a negative TTL would store the records without any expiry
	grace := h.cfg.MaxAccessTokenLifetime
	if untilCap > math.MaxInt64-grace {
		untilCap = math.MaxInt64 - grace
	}
	return max(min(h.cfg.RefreshTTL, untilCap+grace), minRefreshRecordTTL)
}

// refreshCapReached reports whether a login that started at familyStart may no longer refresh.
func (h *Handler) refreshCapReached(familyStart, now time.Time) bool {
	return !now.Before(familyStart.Add(h.cfg.MaxRefreshTokenLifetime))
}

// endLoginAtRefreshCap ends the login of a refresh token that is past MAX_REFRESH_TOKEN_LIFETIME, the
// way revocation does, so the client starts a new authorization. It reports whether it did, having
// written the response. A login with no start time dates from before the setting existed; its clock
// starts at its first refresh (see issueRefreshedTokens).
func (h *Handler) endLoginAtRefreshCap(ctx context.Context, w http.ResponseWriter, refreshToken string, session *store.SessionData) bool {
	if session.FamilyStartedAt.IsZero() || !h.refreshCapReached(session.FamilyStartedAt, time.Now()) {
		return false
	}
	h.cfg.Logger.Info("Refresh token past its maximum lifetime; ending the login", "username", session.Username)
	// A store failure leaves the records as they were, so the client is asked to retry and the cap is
	// checked again; a final invalid_grant would make it give up on a login that is still alive.
	unavailable := func(err error) bool {
		h.cfg.Logger.Error("Failed to end a login past its maximum lifetime", "error", err)
		sendTemporarilyUnavailable(w, "session store is unavailable, please retry")
		return true
	}
	if session.FamilyID != "" {
		if err := revokeTokenFamily(ctx, h.store, session.FamilyID, h.cfg.GrafanaURL, h.cfg.HTTPClient, h.cfg.Logger); err != nil {
			return unavailable(err)
		}
	}
	// The family may already be gone; make sure the token and its access session end either way.
	left, err := h.store.GetAndDeleteRefreshSession(ctx, refreshToken)
	switch {
	case err == nil:
		if delErr := deleteAccessSession(ctx, h.store, session.AccessToken, left); delErr != nil {
			h.cfg.Logger.Error("Failed to delete the session of an expired login", "error", delErr)
		}
		if _, logoutErr := LogoutDedicatedGrafanaSession(ctx, h.cfg.GrafanaURL, left, h.cfg.HTTPClient); logoutErr != nil {
			h.cfg.Logger.Warn("Failed to log out Grafana session of an expired login", "error", logoutErr, "username", session.Username)
		}
	case !errors.Is(err, store.ErrInvalidRefreshToken):
		return unavailable(err)
	}
	sendTokenError(w, http.StatusBadRequest, "invalid_grant", "the login reached its maximum lifetime; authorize again")
	return true
}

// endFamilyOfReusedToken revokes every token of the login an already exchanged refresh token came
// from (RFC 9700 Section 4.14.2): one of the two parties holding it should not have it.
func (h *Handler) endFamilyOfReusedToken(ctx context.Context, refreshToken string) {
	used, err := h.store.GetUsedRefreshToken(ctx, refreshToken)
	if err != nil || time.Since(used.UsedAt) < h.reuseGrace {
		return
	}
	h.cfg.Logger.Warn("Refresh token reuse detected; revoking its token family")
	if err := revokeTokenFamily(ctx, h.store, used.FamilyID, h.cfg.GrafanaURL, h.cfg.HTTPClient, h.cfg.Logger); err != nil {
		h.cfg.Logger.Error("Failed to revoke token family after refresh token reuse", "error", err)
	}
}

func (h *Handler) acquireRefreshLock(ctx context.Context, key string) (release func(), ok bool) {
	lockID, err := crypto.GenerateRandomToken("lock_", 16)
	if err != nil {
		return nil, false
	}
	deadline := time.Now().Add(refreshLockWait)
	for {
		acquired, err := h.store.AcquireRotationLock(ctx, key, lockID, refreshLockTTL)
		if err != nil {
			h.cfg.Logger.Warn("Failed to acquire rotation lock for refresh", "error", err)
			return nil, false
		}
		if acquired {
			return func() {
				releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endSessionStoreTimeout)
				defer cancel()
				_ = h.store.ReleaseRotationLock(releaseCtx, key, lockID)
			}, true
		}
		if time.Now().After(deadline) {
			return nil, false
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// renewGrafanaSession rotates the Grafana session behind a refresh token, which also proves it is
// still alive, and records a new cookie immediately. On failure it has written the response; only a
// session Grafana itself rejects ends the token.
func (h *Handler) renewGrafanaSession(ctx context.Context, w http.ResponseWriter, refreshToken string, session *store.SessionData) bool {
	rotated, err := RotateGrafanaSession(ctx, h.cfg.GrafanaURL, session.GrafanaSession, h.cfg.HTTPClient)
	if err != nil && !errors.Is(err, ErrGrafanaSessionInvalid) {
		// Rotation can be unavailable (e.g. older Grafana), so verify the session directly.
		if _, userErr := h.fetchGrafanaUser(ctx, session.GrafanaSession); userErr != nil {
			err = userErr
		} else {
			rotated, err = session.GrafanaSession, nil
		}
	}
	switch {
	case errors.Is(err, ErrGrafanaSessionInvalid):
		h.cfg.Logger.Warn("Refresh token rejected: upstream Grafana session expired or revoked", "error", err)
		if delErr := deleteAccessSession(ctx, h.store, session.AccessToken, session); delErr != nil {
			h.cfg.Logger.Error("Failed to delete the session of a dead Grafana session", "error", delErr)
		}
		sendTokenError(w, http.StatusBadRequest, "invalid_grant", "associated Grafana session has expired or was revoked")
		return false
	case err != nil:
		h.cfg.Logger.Warn("Grafana is unavailable during refresh; the refresh token stays valid", "error", err)
		sendTemporarilyUnavailable(w, "Grafana is unavailable, please retry")
		return false
	}

	if rotated == "" || rotated == session.GrafanaSession {
		return true
	}
	session.GrafanaSession = rotated
	session.LastRotatedAt = time.Now()
	// Both records still name the superseded cookie. The access session may already have expired.
	if session.AccessToken != "" {
		err := h.store.UpdateGrafanaSession(ctx, session.AccessToken, rotated, 0)
		if err != nil && !errors.Is(err, store.ErrSessionNotFound) && !errors.Is(err, store.ErrSessionExpired) {
			h.cfg.Logger.Warn("Failed to store the rotated Grafana session in the access session", "error", err)
		}
	}
	if err := h.store.UpdateRefreshGrafanaSession(ctx, refreshToken, rotated); err != nil {
		h.cfg.Logger.Warn("Failed to store the rotated Grafana session in the refresh session", "error", err)
	}
	return true
}

// issueRefreshedTokens writes the new tokens, then consumes the old refresh token atomically. The new
// tokens are returned only when that succeeds.
func (h *Handler) issueRefreshedTokens(ctx context.Context, w http.ResponseWriter, oldRefreshToken string, session *store.SessionData) {
	oldAccessToken := session.AccessToken
	accessToken, err := crypto.GenerateRandomToken("mcp_at_", 32)
	if err != nil {
		sendTokenError(w, http.StatusInternalServerError, "server_error", "failed to generate access token")
		return
	}
	newRefreshToken, err := crypto.GenerateRandomToken("mcp_rt_", 32)
	if err != nil {
		sendTokenError(w, http.StatusInternalServerError, "server_error", "failed to generate refresh token")
		return
	}
	familyID, newFamily := session.FamilyID, false
	if familyID == "" { // issued before token families existed
		if familyID, err = crypto.GenerateRandomToken("mcp_fam_", 32); err != nil {
			sendTokenError(w, http.StatusInternalServerError, "server_error", "failed to generate token family")
			return
		}
		newFamily = true
	}

	accessTTL := h.accessTokenTTL()
	next := *session
	next.AccessToken = accessToken
	next.RefreshToken = newRefreshToken
	next.FamilyID = familyID
	next.IssuedAt = time.Now()
	if next.FamilyStartedAt.IsZero() { // issued before the maximum refresh token lifetime existed
		next.FamilyStartedAt = next.IssuedAt
	}
	refreshTTL := h.refreshTokenTTL(next.FamilyStartedAt, next.IssuedAt)
	next.ExpiresAt = next.IssuedAt.Add(accessTTL)

	discard := func() {
		_ = h.store.DeleteSession(ctx, accessToken)
		_ = h.store.DeleteRefreshToken(ctx, newRefreshToken)
	}
	if err := h.store.SaveSession(ctx, accessToken, &next, accessTTL); err != nil {
		h.cfg.Logger.Error("Failed to save refreshed session", "error", err)
		sendTemporarilyUnavailable(w, "session store is unavailable, please retry")
		return
	}
	if err := h.store.SaveRefreshTokenSession(ctx, newRefreshToken, &next, refreshTTL); err != nil {
		h.cfg.Logger.Error("Failed to save rotated refresh token session", "error", err)
		discard()
		sendTemporarilyUnavailable(w, "session store is unavailable, please retry")
		return
	}

	family := store.TokenFamily{AccessToken: accessToken, RefreshToken: newRefreshToken}
	err = h.store.RotateRefreshToken(ctx, oldRefreshToken, familyID, family, newFamily, refreshTTL)
	switch {
	case errors.Is(err, store.ErrInvalidRefreshToken) || errors.Is(err, store.ErrTokenFamilyNotFound):
		// Revoked while the exchange ran. The revocation logged out the cookie it saw, which the
		// rotation above may have replaced.
		discard()
		_ = h.store.DeleteRefreshToken(ctx, oldRefreshToken)
		if _, logoutErr := LogoutDedicatedGrafanaSession(ctx, h.cfg.GrafanaURL, &next, h.cfg.HTTPClient); logoutErr != nil {
			h.cfg.Logger.Warn("Failed to log out Grafana session of a revoked refresh", "error", logoutErr, "username", next.Username)
		}
		sendTokenError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid, expired, or already used")
		return
	case err != nil:
		h.cfg.Logger.Error("Failed to rotate refresh token", "error", err)
		discard()
		sendTemporarilyUnavailable(w, "session store is unavailable, please retry")
		return
	}

	if oldAccessToken != "" {
		if err := h.store.DeleteSession(ctx, oldAccessToken); err != nil {
			h.cfg.Logger.Warn("Failed to delete the access session replaced by a refresh", "error", err)
		}
	}
	writeTokenResponse(w, accessToken, newRefreshToken, accessTTL)
}

// accessTokenTTL is the lifetime of a newly issued access token: the session TTL, bounded by the
// maximum access token lifetime.
func (h *Handler) accessTokenTTL() time.Duration {
	return min(h.cfg.SessionTTL, h.cfg.MaxAccessTokenLifetime)
}

// writeTokenResponse writes a successful token response with the RFC 6749 Section 5.1 anti-caching headers.
func writeTokenResponse(w http.ResponseWriter, accessToken, refreshToken string, accessTTL time.Duration) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int64(accessTTL.Seconds()),
		"scope":         "mcp",
		"refresh_token": refreshToken,
	})
}

func sendTemporarilyUnavailable(w http.ResponseWriter, description string) {
	w.Header().Set("Retry-After", "5")
	sendTokenError(w, http.StatusServiceUnavailable, "temporarily_unavailable", description)
}
