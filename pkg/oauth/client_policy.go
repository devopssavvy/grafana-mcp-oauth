package oauth

import (
	"errors"
	"net/http"

	"grafana-mcp-oauth/pkg/clients"
)

// classifyClient resolves clientID under the configured protocols and static registry through the
// shared clients.Classify policy, so the authorization endpoints and the request-path admission
// checks in proxy and ext_authz never diverge.
func (h *Handler) classifyClient(clientID string) (clients.Kind, *clients.Client, error) {
	return clients.Classify(h.cfg.ClientProtocols, h.cfg.ClientRegistry, clientID)
}

// redirectAllowed is the static redirect policy re-checked before an authorization code is stored
// and returned: registry clients may only use their own redirect_uris, every other client is
// limited to loopback redirect URIs. It must be called with the original redirect_uri, before code
// and state are appended.
func (h *Handler) redirectAllowed(clientID, redirectURI string) bool {
	kind, c, err := h.classifyClient(clientID)
	if err != nil {
		return false
	}
	if kind == clients.KindRegistry {
		return c.AllowsRedirectURI(redirectURI)
	}
	return clients.IsLoopbackRedirectURI(redirectURI)
}

// clientVerificationRequired reports whether every client must be verified (unverified disabled).
func (h *Handler) clientVerificationRequired() bool {
	return h.cfg.ClientProtocols.VerificationRequired()
}

// rejectInadmissibleClient writes an invalid_client token error and returns true when clientID
// cannot be resolved under the enabled protocols.
func (h *Handler) rejectInadmissibleClient(w http.ResponseWriter, clientID string) bool {
	_, _, err := h.classifyClient(clientID)
	switch {
	case err == nil:
		return false
	case errors.Is(err, clients.ErrMissingClientID):
		sendTokenError(w, http.StatusBadRequest, "invalid_client", "client_id parameter is required")
	default:
		h.cfg.Logger.Warn("Rejected request from unrecognized client_id", "client_id", BoundedLogValue(clientID))
		sendTokenError(w, http.StatusBadRequest, "invalid_client", clients.ErrUnknownClient.Error())
	}
	return true
}
