package oauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"time"

	"grafana-mcp-oauth/pkg/clients"
)

// maxRegistrationBodyBytes bounds the RFC 7591 registration request body.
const maxRegistrationBodyBytes = 16 * 1024

// registrationRequest holds the RFC 7591 client metadata fields the gateway reads.
// Unknown fields are ignored.
type registrationRequest struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
}

// registrationResponse is the RFC 7591 Section 3.2.1 client information response.
// It never carries a client secret: every registered client is public.
type registrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
}

// HandleRegister implements a stateless RFC 7591 Dynamic Client Registration endpoint. It resolves
// the requested redirect_uris to a client of the static registry and returns that client's public
// client_id. Nothing is persisted; the only Redis write is the shared login rate limiter.
func (h *Handler) HandleRegister(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.ClientProtocols.DCR {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP := ExtractClientIP(r, h.cfg.TrustedProxies)
	if h.loginLimiter != nil && !h.loginLimiter.Allow(r.Context(), clientIP) {
		h.cfg.Logger.Warn("Rate limit exceeded on /mcp/auth/register", "client_ip", clientIP)
		w.Header().Set("Retry-After", "60")
		sendTokenError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "too many registration requests, please try again later")
		return
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		sendTokenError(w, http.StatusBadRequest, "invalid_client_metadata", "Content-Type must be application/json")
		return
	}

	var req registrationRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRegistrationBodyBytes)).Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			sendTokenError(w, http.StatusBadRequest, "invalid_client_metadata", fmt.Sprintf("request body exceeds %d bytes", maxRegistrationBodyBytes))
			return
		}
		sendTokenError(w, http.StatusBadRequest, "invalid_client_metadata", "request body is not valid JSON client metadata")
		return
	}
	if len(req.RedirectURIs) == 0 {
		sendTokenError(w, http.StatusBadRequest, "invalid_client_metadata", "redirect_uris is required")
		return
	}
	for _, uri := range req.RedirectURIs {
		if err := clients.ValidateRedirectURISyntax(uri); err != nil {
			sendTokenError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}

	client, ok := h.cfg.ClientRegistry.MatchRegistration(req.RedirectURIs)
	if !ok {
		h.cfg.Logger.Warn("Rejected dynamic client registration: redirect_uris not registered", "redirect_uri_count", len(req.RedirectURIs), "client_ip", clientIP)
		sendTokenError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris are not registered for any client on this authorization server")
		return
	}

	if req.TokenEndpointAuthMethod != "" && req.TokenEndpointAuthMethod != "none" {
		h.cfg.Logger.Debug("Downgraded requested token_endpoint_auth_method to none for public client",
			"requested", BoundedLogValue(req.TokenEndpointAuthMethod), "client_id", client.ClientID)
	}

	clientName := client.ClientName
	if clientName == "" {
		clientName = req.ClientName
	}

	h.cfg.Logger.Info("Resolved dynamic client registration",
		"client_id", client.ClientID,
		"redirect_uri_count", len(req.RedirectURIs),
	)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(registrationResponse{
		ClientID:                client.ClientID,
		ClientName:              clientName,
		RedirectURIs:            req.RedirectURIs,
		TokenEndpointAuthMethod: "none",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		ClientIDIssuedAt:        time.Now().Unix(),
	})
}
