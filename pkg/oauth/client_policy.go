package oauth

import (
	"errors"
	"net/http"

	"grafana-mcp-oauth/pkg/clients"
)

// clientKind identifies how a client_id is resolved under the enabled client protocols.
type clientKind int

const (
	clientKindUnverified clientKind = iota
	clientKindCIMD
	clientKindRegistry
)

var (
	errMissingClientID = errors.New("client_id is required")
	errUnknownClient   = errors.New("client_id is not recognized by this authorization server")
)

// classifyClient resolves clientID against the enabled protocols without any network access:
// an empty id is accepted only with unverified, a URL-shaped id goes to CIMD when enabled, an id
// in the static registry goes to the registry when DCR is enabled, and any other id is accepted
// only with unverified.
func (h *Handler) classifyClient(clientID string) (clientKind, *clients.Client, error) {
	p := h.cfg.ClientProtocols
	if clientID == "" {
		if p.Unverified {
			return clientKindUnverified, nil, nil
		}
		return 0, nil, errMissingClientID
	}
	if p.CIMD && isPossibleURL(clientID) {
		return clientKindCIMD, nil, nil
	}
	if p.DCR {
		if c, ok := h.cfg.ClientRegistry.Lookup(clientID); ok {
			return clientKindRegistry, c, nil
		}
	}
	if p.Unverified {
		return clientKindUnverified, nil, nil
	}
	return 0, nil, errUnknownClient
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
	if kind == clientKindRegistry {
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
	case errors.Is(err, errMissingClientID):
		sendTokenError(w, http.StatusBadRequest, "invalid_client", "client_id parameter is required")
	default:
		h.cfg.Logger.Warn("Rejected request from unrecognized client_id", "client_id", boundedLogValue(clientID))
		sendTokenError(w, http.StatusBadRequest, "invalid_client", errUnknownClient.Error())
	}
	return true
}
