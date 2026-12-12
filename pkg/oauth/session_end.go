package oauth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"grafana-mcp-oauth/pkg/store"
)

const (
	// endSessionStoreTimeout bounds the store deletions of EndSession.
	endSessionStoreTimeout = 5 * time.Second
	// upstreamLogoutTimeout bounds the asynchronous upstream Grafana logout started by EndSession.
	upstreamLogoutTimeout = 5 * time.Second
)

// LogoutDedicatedGrafanaSession logs out the session's Grafana session upstream when the session
// owns a dedicated one. Shared browser sessions (FORCE_DEDICATED_SESSION=false) are never logged
// out, so ending an MCP session cannot sign the user out of the Grafana web UI. It reports whether
// an upstream logout was attempted.
func LogoutDedicatedGrafanaSession(ctx context.Context, grafanaURL string, session *store.SessionData, client *http.Client) (bool, error) {
	if !ownsDedicatedGrafanaSession(grafanaURL, session) {
		return false, nil
	}
	return true, RevokeGrafanaSession(ctx, grafanaURL, session.GrafanaSession, client)
}

// ownsDedicatedGrafanaSession reports whether ending session must log its Grafana session out upstream.
func ownsDedicatedGrafanaSession(grafanaURL string, session *store.SessionData) bool {
	return session != nil && session.GrafanaSession != "" && grafanaURL != "" && !session.SharedBrowserSession
}

// deleteAccessSession deletes the session stored under accessToken, its linked refresh token and its
// token family.
func deleteAccessSession(ctx context.Context, st store.SessionStore, accessToken string, session *store.SessionData) error {
	var errs []error
	if err := st.DeleteSession(ctx, accessToken); err != nil {
		errs = append(errs, err)
	}
	if session != nil && session.RefreshToken != "" {
		if err := st.DeleteRefreshToken(ctx, session.RefreshToken); err != nil {
			errs = append(errs, err)
		}
	}
	if session != nil && session.FamilyID != "" {
		if _, err := st.TakeTokenFamily(ctx, session.FamilyID); err != nil && !errors.Is(err, store.ErrTokenFamilyNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// revokeTokenFamily ends every token of a login. The family is removed first, so a refresh running at
// the same time cannot extend it. Its dedicated Grafana session is logged out; a shared browser session
// is left alone.
func revokeTokenFamily(ctx context.Context, st store.SessionStore, familyID, grafanaURL string, client *http.Client, logger *slog.Logger) error {
	family, err := st.TakeTokenFamily(ctx, familyID)
	if errors.Is(err, store.ErrTokenFamilyNotFound) {
		return nil
	} else if err != nil {
		return err
	}

	session, err := st.GetAndDeleteRefreshSession(ctx, family.RefreshToken)
	if err != nil {
		session, _ = st.GetSession(ctx, family.AccessToken)
	}
	if err := st.DeleteSession(ctx, family.AccessToken); err != nil {
		return err
	}
	if _, err := LogoutDedicatedGrafanaSession(ctx, grafanaURL, session, client); err != nil {
		logger.Warn("Failed to log out upstream Grafana session of a revoked token family", "error", err, "username", session.Username)
	}
	return nil
}

// EndSession ends the MCP session stored under accessToken the way RFC 7009 revocation does. It
// deletes the session and its linked refresh token synchronously, so the token is unusable when
// EndSession returns, then logs out the dedicated Grafana session upstream in the background
// (bounded by a 5s timeout, failures only logged), so the caller's response is not delayed by
// Grafana. The deletions ignore cancellation of ctx, so a client that disconnects mid-request
// cannot leave the session behind. The returned error reports store deletion failures only.
func EndSession(ctx context.Context, st store.SessionStore, accessToken string, session *store.SessionData, grafanaURL string, client *http.Client, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endSessionStoreTimeout)
	err := deleteAccessSession(storeCtx, st, accessToken, session)
	cancel()

	if ownsDedicatedGrafanaSession(grafanaURL, session) {
		grafanaSession, username := session.GrafanaSession, session.Username
		// Detach from the request's cancellation so the logout outlives the 401 response.
		logoutBase := context.WithoutCancel(ctx)
		go func() {
			logoutCtx, cancel := context.WithTimeout(logoutBase, upstreamLogoutTimeout)
			defer cancel()
			if logoutErr := RevokeGrafanaSession(logoutCtx, grafanaURL, grafanaSession, client); logoutErr != nil {
				logger.Warn("Failed to log out upstream Grafana session of ended MCP session", "error", logoutErr, "username", username)
			}
		}()
	}
	return err
}

// InadmissibleClientErrorDescription is the error_description of the invalid_token challenge sent
// when a session's client_id is no longer admitted by the configured client protocols and registry.
const InadmissibleClientErrorDescription = "client is no longer authorized"

// EndInadmissibleClientSession ends, through EndSession, the session of a client the configured
// client protocols and registry no longer admit, and logs the cut-off with a bounded client_id.
func EndInadmissibleClientSession(ctx context.Context, st store.SessionStore, accessToken string, session *store.SessionData, grafanaURL string, client *http.Client, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := EndSession(ctx, st, accessToken, session, grafanaURL, client, logger); err != nil {
		logger.Error("Failed to delete session of client no longer admissible", "error", err, "username", session.Username)
	}
	logger.Warn("Ended session of client no longer admissible",
		"client_id", BoundedLogValue(session.ClientID),
		"username", session.Username,
	)
}
