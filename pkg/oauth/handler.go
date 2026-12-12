package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"grafana-mcp-oauth/pkg/cimd"
	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/crypto"
	"grafana-mcp-oauth/pkg/store"

	"github.com/redis/go-redis/v9"
)

// Config holds configuration parameters for the OAuth handler.
type Config struct {
	BaseURL               string // e.g. "http://localhost:8080" (Gateway Public Base URL)
	GrafanaURL            string // e.g. "http://grafana:3000" (Internal backend API URL)
	GrafanaPublicURL      string // e.g. "http://localhost:8080" (Public URL for browser redirects, defaults to BaseURL)
	CallbackBaseURL       string // e.g. "http://localhost:8080/mcp/auth/callback" or relative "/mcp/auth/callback"
	CookieSecure          bool   // Force Secure attribute on cookies
	IdPTokenURL           string
	ClientID              string
	ClientSecret          string
	SessionTTL            time.Duration
	RefreshTTL            time.Duration
	PendingAuthTTL        time.Duration
	AuthCodeTTL           time.Duration
	RateLimitLoginRPM     int                   // Max requests per minute per IP for /mcp/auth/login (default: 60)
	RateLimitTokenRPM     int                   // Max requests per minute per IP for /mcp/auth/token (default: 120)
	TrustedProxies        []*net.IPNet          // Parsed CIDRs/IPs allowed to supply X-Forwarded-For headers
	RedisClient           redis.UniversalClient // Redis client for distributed rate limiting
	CIMDEnforcement       string                // Deprecated legacy input, mapped to ClientProtocols only when ClientProtocols is zero
	ClientProtocols       clients.Protocols     // Enabled client protocols (cimd, dcr, unverified)
	ClientRegistry        *clients.Registry     // Static client registry backing DCR (defaults to the implicit CLI client)
	CIMDAllowInsecureHTTP bool                  // Allow http:// and loopback IPs for testing/dev
	CIMDCacheTTL          time.Duration         // Cache TTL for CIMD metadata
	CIMDCache             cimd.Cache            // Custom or distributed CIMD cache (optional)
	CIMDFetcher           *cimd.Fetcher         // Custom or mock CIMD fetcher (optional)
	ForceDedicatedSession bool                  // Enforce dedicated Grafana session creation and browser cookie restoration
	// MaxAccessTokenLifetime bounds how long an access token stays usable after issue (default 24h). It
	// must match the session store's, which enforces it.
	MaxAccessTokenLifetime time.Duration
	// MaxRefreshTokenLifetime is the longest a login can keep refreshing, measured from the login
	// (default 30 days). RefreshTTL is the window of one refresh token; the smaller of the two applies.
	MaxRefreshTokenLifetime time.Duration
	DisableConsent          bool   // Skip the consent page shown before a client is authorized
	CookiePath              string // Cookie Path for Grafana session and redirect cookies (default: "/")
	HTTPClient              *http.Client
	Logger                  *slog.Logger
}

func (h *Handler) cookiePath() string {
	if h.cfg.CookiePath != "" {
		return h.cfg.CookiePath
	}
	return "/"
}

// Handler manages browser SSO login, MCP client discovery (RFC 9728, RFC 8414), PKCE, and token lifecycle.
type Handler struct {
	cfg            Config
	store          store.SessionStore
	loginLimiter   RateLimiter
	tokenLimiter   RateLimiter
	consentLimiter RateLimiter
	cimdFetcher    *cimd.Fetcher
	reuseGrace     time.Duration
}

// GrafanaUser is an alias to store.GrafanaUser for API compatibility.
type GrafanaUser = store.GrafanaUser

// TokenResponse represents the OAuth 2.1 token endpoint response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// NewHandler creates a new OAuth handler.
func NewHandler(cfg Config, s store.SessionStore) *Handler {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://localhost:8080"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.GrafanaPublicURL == "" {
		if cfg.GrafanaURL != "" {
			cfg.GrafanaPublicURL = cfg.GrafanaURL
		} else {
			cfg.GrafanaPublicURL = cfg.BaseURL
		}
	}
	cfg.GrafanaPublicURL = strings.TrimRight(cfg.GrafanaPublicURL, "/")

	if cfg.CallbackBaseURL == "" {
		cfg.CallbackBaseURL = cfg.BaseURL + "/mcp/auth/callback"
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 2 * time.Hour
	}
	if cfg.MaxAccessTokenLifetime <= 0 {
		cfg.MaxAccessTokenLifetime = store.DefaultMaxAccessTokenLifetime
	}
	if cfg.MaxRefreshTokenLifetime <= 0 {
		cfg.MaxRefreshTokenLifetime = store.DefaultMaxRefreshTokenLifetime
	}
	if cfg.RefreshTTL <= 0 {
		cfg.RefreshTTL = 30 * 24 * time.Hour
	}
	if cfg.PendingAuthTTL <= 0 {
		cfg.PendingAuthTTL = 5 * time.Minute
	}
	if cfg.AuthCodeTTL <= 0 {
		cfg.AuthCodeTTL = 1 * time.Minute
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	loginRPM := cfg.RateLimitLoginRPM
	if loginRPM <= 0 {
		loginRPM = 60
	}
	tokenRPM := cfg.RateLimitTokenRPM
	if tokenRPM <= 0 {
		tokenRPM = 120
	}

	if cfg.ClientProtocols.IsZero() {
		cfg.ClientProtocols = clients.ProtocolsFromCIMDEnforcement(cfg.CIMDEnforcement)
	}
	if cfg.ClientProtocols.DCR && cfg.ClientRegistry == nil {
		cfg.ClientRegistry = clients.DefaultRegistry()
	}

	cimdFetcher := cfg.CIMDFetcher
	if cimdFetcher == nil && cfg.ClientProtocols.CIMD {
		cimdFetcher = cimd.NewFetcher(cimd.FetcherConfig{
			AllowInsecureHTTP: cfg.CIMDAllowInsecureHTTP,
			DefaultTTL:        cfg.CIMDCacheTTL,
			Cache:             cfg.CIMDCache,
			Logger:            cfg.Logger,
		})
	}

	redisClient := cfg.RedisClient
	if redisClient == nil {
		if rs, ok := s.(interface{ Client() redis.UniversalClient }); ok {
			redisClient = rs.Client()
		}
	}

	var loginLimiter, tokenLimiter, consentLimiter RateLimiter
	if redisClient != nil {
		consentLimiter = NewRedisRateLimiter(redisClient, "mcp:ratelimit:consent", loginRPM, time.Minute, cfg.Logger)
		loginLimiter = NewRedisRateLimiter(redisClient, "mcp:ratelimit:login", loginRPM, time.Minute, cfg.Logger)
		tokenLimiter = NewRedisRateLimiter(redisClient, "mcp:ratelimit:token", tokenRPM, time.Minute, cfg.Logger)
	}

	return &Handler{
		cfg:            cfg,
		store:          s,
		loginLimiter:   loginLimiter,
		tokenLimiter:   tokenLimiter,
		consentLimiter: consentLimiter,
		cimdFetcher:    cimdFetcher,
		reuseGrace:     refreshReuseGrace,
	}
}

// admitRequest applies limiter to the request and reports whether it may proceed. When Redis cannot be
// consulted the request is rejected; tooMany writes the endpoint's rate limit response.
func (h *Handler) admitRequest(w http.ResponseWriter, r *http.Request, limiter RateLimiter, endpoint string, tooMany func()) bool {
	if limiter == nil {
		return true
	}
	clientIP := ExtractClientIP(r, h.cfg.TrustedProxies)
	allowed, err := limiter.Check(r.Context(), clientIP)
	if err != nil {
		h.cfg.Logger.Error("Rate limiting unavailable; rejecting request", "endpoint", endpoint, "error", err)
		sendTemporarilyUnavailable(w, "rate limiting is unavailable, please retry")
		return false
	}
	if !allowed {
		h.cfg.Logger.Warn("Rate limit exceeded", "endpoint", endpoint, "client_ip", clientIP)
		w.Header().Set("Retry-After", "60")
		tooMany()
		return false
	}
	return true
}

// RegisterRoutes registers OAuth and discovery endpoints on the provided ServeMux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	wrap := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
			fn(w, r)
		}
	}

	// RFC 9728 Protected Resource Metadata (MCP Discovery)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", wrap(h.HandleProtectedResourceMetadata))
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", wrap(h.HandleProtectedResourceMetadata))

	// RFC 8414 Authorization Server Metadata
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", wrap(h.HandleAuthorizationServerMetadata))

	// OAuth Endpoints
	mux.HandleFunc("GET /mcp/auth/login", wrap(h.HandleLogin))
	mux.HandleFunc("POST /mcp/auth/consent", wrap(h.HandleConsent))
	mux.HandleFunc("GET /mcp/auth/callback", wrap(h.HandleCallback))
	mux.HandleFunc("/mcp/auth/token", wrap(h.HandleToken))
	mux.HandleFunc("/mcp/auth/revoke", wrap(h.HandleRevoke))
	mux.HandleFunc("GET /mcp/auth/health", wrap(h.HandleHealth))
	if h.cfg.ClientProtocols.DCR {
		// RFC 7591 Dynamic Client Registration (stateless facade over the static client registry)
		mux.HandleFunc("/mcp/auth/register", wrap(h.HandleRegister))
	}
}

// HandleProtectedResourceMetadata serves RFC 9728 OAuth 2.0 Protected Resource Metadata for MCP clients.
func (h *Handler) HandleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"resource": fmt.Sprintf("%s/mcp", h.cfg.BaseURL),
		"authorization_servers": []string{
			h.cfg.BaseURL,
		},
		"scopes_supported":         []string{"mcp"},
		"bearer_methods_supported": []string{"header"},
	})
}

// HandleAuthorizationServerMetadata serves RFC 8414 OAuth 2.0 Authorization Server Metadata.
func (h *Handler) HandleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	meta := map[string]interface{}{
		"issuer":                                     h.cfg.BaseURL,
		"authorization_endpoint":                     fmt.Sprintf("%s/mcp/auth/login", h.cfg.BaseURL),
		"token_endpoint":                             fmt.Sprintf("%s/mcp/auth/token", h.cfg.BaseURL),
		"revocation_endpoint":                        fmt.Sprintf("%s/mcp/auth/revoke", h.cfg.BaseURL),
		"response_types_supported":                   []string{"code"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":           []string{"S256"},
		"token_endpoint_auth_methods_supported":      []string{"none"},
		"revocation_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                           []string{"mcp"},
	}
	if h.cfg.ClientProtocols.CIMD {
		meta["client_id_metadata_document_supported"] = true
	}
	if h.cfg.ClientProtocols.DCR {
		meta["registration_endpoint"] = fmt.Sprintf("%s/mcp/auth/register", h.cfg.BaseURL)
	}
	_ = json.NewEncoder(w).Encode(meta)
}

// HandleLogin initiates browser SSO by redirecting to Grafana generic OAuth.
func (h *Handler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	// Rate limiting: 60 requests per minute per IP via distributed Redis
	if !h.admitRequest(w, r, h.loginLimiter, "/mcp/auth/login", func() {
		http.Error(w, "rate_limit_exceeded: too many login requests, please try again later", http.StatusTooManyRequests)
	}) {
		return
	}
	clientIP := ExtractClientIP(r, h.cfg.TrustedProxies)

	q := r.URL.Query()
	redirectURI := q.Get("redirect_uri")
	clientState := q.Get("state")
	clientID := q.Get("client_id")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	// OAuth 2.1 BCP (RFC 9700): PKCE S256 is mandatory for all public clients
	if codeChallenge == "" {
		http.Error(w, "invalid_request: code_challenge is required for OAuth 2.1 PKCE", http.StatusBadRequest)
		return
	}
	if codeChallengeMethod != "S256" {
		http.Error(w, "invalid_request: code_challenge_method must be S256", http.StatusBadRequest)
		return
	}

	// redirect_uri is required for the authorization code flow
	if redirectURI == "" {
		http.Error(w, "invalid_request: redirect_uri is required for authorization code flow", http.StatusBadRequest)
		return
	}

	// Resolve the client under the enabled protocols (CIMD, static registry, unverified)
	kind, regClient, err := h.classifyClient(clientID)
	switch {
	case errors.Is(err, clients.ErrMissingClientID):
		h.cfg.Logger.Warn("Login rejected: missing client_id (client verification is required)", "remote_addr", clientIP)
		http.Error(w, "invalid_client: client_id is required", http.StatusBadRequest)
		return
	case err != nil:
		h.cfg.Logger.Warn("Login rejected: unrecognized client_id", "client_id", BoundedLogValue(clientID), "remote_addr", clientIP)
		http.Error(w, "invalid_client: client_id is not recognized by this authorization server", http.StatusBadRequest)
		return
	}

	var clientName string
	if kind == clients.KindRegistry {
		clientName = regClient.ClientName
		// Registry clients may only use their own registered redirect_uris
		if !regClient.AllowsRedirectURI(redirectURI) {
			h.cfg.Logger.Warn("Rejected login request with redirect_uri not registered for client", "client_id", BoundedLogValue(clientID), "redirect_uri", BoundedLogValue(redirectURI))
			http.Error(w, "Invalid redirect_uri: not registered for this client_id", http.StatusBadRequest)
			return
		}
	} else {
		// CIMD and unverified clients are limited to loopback redirects (RFC 8252 Section 7.3)
		if !clients.IsLoopbackRedirectURI(redirectURI) {
			h.cfg.Logger.Warn("Rejected login request with untrusted redirect_uri", "redirect_uri", BoundedLogValue(redirectURI))
			http.Error(w, "Invalid redirect_uri: only local loopback URLs (http://localhost or http://127.0.0.1) without fragments are permitted", http.StatusBadRequest)
			return
		}
		// CIMD per draft-ietf-oauth-client-id-metadata-document: the document must authorize the redirect_uri
		if kind == clients.KindCIMD {
			doc, err := h.validateCIMD(r.Context(), clientID, redirectURI)
			if err != nil {
				h.cfg.Logger.Warn("Login rejected: CIMD validation failed", "client_id", BoundedLogValue(clientID), "error", BoundedLogValue(err.Error()))
				http.Error(w, "invalid_client: client metadata document could not be fetched or verified", http.StatusBadRequest)
				return
			}
			clientName = doc.ClientName
		}
	}

	req := &store.PendingAuthRequest{
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		ClientState:         clientState,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		Prompt:              q.Get("prompt"),
	}
	if !h.cfg.DisableConsent {
		if clientName == "" {
			clientName = clientID
		}
		h.requestConsent(w, r, req, clientName, consentOrigin(kind))
		return
	}
	h.authorize(w, r, req, redirectFound)
}

// browserSession returns the grafana_session and grafana_session_expiry cookies of the browser. The
// first of each is used, as the callback does: browsers send the most specific path first.
func browserSession(r *http.Request) (session, expiry string) {
	for _, c := range r.Cookies() {
		if c.Name == "grafana_session" && session == "" && isValidGrafanaSession(c.Value) {
			session = c.Value
		} else if c.Name == "grafana_session_expiry" && expiry == "" && isValidGrafanaExpiry(c.Value) {
			expiry = c.Value
		}
	}
	return session, expiry
}

// authorize carries out a validated and, when required, approved authorization request: it issues a
// code from the browser's Grafana session in shared-session mode, and otherwise starts Grafana SSO.
func (h *Handler) authorize(w http.ResponseWriter, r *http.Request, req *store.PendingAuthRequest, redirect redirectFunc) {
	origBrowserSession, origBrowserSessionExpiry := browserSession(r)

	// With an active Grafana session, prompt != "login" and ForceDedicatedSession off, issue the code
	// directly, preventing redundant SSO redirects and the "stuck on Grafana page" loop.
	if req.Prompt != "login" && !h.cfg.ForceDedicatedSession && origBrowserSession != "" {
		userInfo, err := h.fetchGrafanaUser(r.Context(), origBrowserSession)
		if err == nil && userInfo != nil {
			// Check the redirect target before any authorization code is stored
			redirectTarget, err := url.Parse(req.RedirectURI)
			if err != nil || !h.redirectAllowed(req.ClientID, req.RedirectURI) {
				http.Error(w, "invalid redirect target: not allowed for this client", http.StatusBadRequest)
				return
			}
			if !h.issueAuthCode(w, r, req, redirectTarget, origBrowserSession, userInfo, true) {
				return
			}
			h.cfg.Logger.Info("Authenticated Grafana session detected: redirecting browser back to MCP client with authorization code",
				"redirect_uri", BoundedLogValue(req.RedirectURI),
				"username", userInfo.Login,
			)
			redirect(w, r, redirectTarget.String())
			return
		}
		h.cfg.Logger.Debug("Existing grafana_session cookie could not be verified against Grafana; proceeding with SSO login flow", "error", err)
	}

	// Generate internal state to track this flow
	internalState, err := crypto.GenerateRandomToken("mcp_st_", 16)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	// Save pending request to distributed Redis store with 15-minute TTL
	req.OriginalBrowserSession = origBrowserSession
	req.OriginalBrowserSessionExpiry = origBrowserSessionExpiry
	req.CreatedAt = time.Now()
	if err := h.store.SavePendingAuth(r.Context(), internalState, req, h.cfg.PendingAuthTTL); err != nil {
		h.cfg.Logger.Error("Failed to save pending auth request to store", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	// Set browser state cookie to protect against OAuth Login CSRF / Session Fixation
	// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration (true in HTTPS production, configurable for local dev)
	http.SetCookie(w, &http.Cookie{
		Name:     "mcp_auth_state",
		Value:    internalState,
		Path:     "/mcp/auth",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.CookieSecure,
		MaxAge:   int(h.cfg.PendingAuthTTL.Seconds()),
	})

	// Derive the relative callback path required by Grafana's ValidateRedirectTo
	callbackPath := "/mcp/auth/callback?mcp_state=" + internalState
	if cbURL, err := url.Parse(h.cfg.CallbackBaseURL); err == nil && cbURL.Path != "" {
		callbackPath = cbURL.Path + "?mcp_state=" + internalState
	}

	// Set Grafana post-login redirect cookies so Grafana redirects to callback upon completing login
	// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration
	http.SetCookie(w, &http.Cookie{
		Name:     "redirect_to",
		Value:    callbackPath,
		Path:     h.cookiePath(),
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.CookieSecure,
		MaxAge:   int(h.cfg.PendingAuthTTL.Seconds()),
	})
	// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration
	http.SetCookie(w, &http.Cookie{
		Name:     "redirectTo",
		Value:    callbackPath,
		Path:     h.cookiePath(),
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.CookieSecure,
		MaxAge:   int(h.cfg.PendingAuthTTL.Seconds()),
	})

	// Redirect browser to Grafana generic OAuth via public URL
	// Provide redirect, redirectTo, and redirect_to parameters for maximum compatibility with Grafana
	grafanaLoginURL := fmt.Sprintf("%s/login/generic_oauth?redirect=%s&redirectTo=%s&redirect_to=%s",
		strings.TrimRight(h.cfg.GrafanaPublicURL, "/"),
		url.QueryEscape(callbackPath),
		url.QueryEscape(callbackPath),
		url.QueryEscape(callbackPath),
	)

	h.cfg.Logger.Info("Redirecting user to Grafana SSO login",
		"client_redirect_uri", BoundedLogValue(req.RedirectURI),
	)

	redirect(w, r, grafanaLoginURL)
}

// issueAuthCode stores a one-time authorization code for req and adds it, with the client state, to
// redirectTarget. On failure it has written the response.
func (h *Handler) issueAuthCode(w http.ResponseWriter, r *http.Request, req *store.PendingAuthRequest, redirectTarget *url.URL, grafanaSession string, userInfo *store.GrafanaUser, shared bool) bool {
	authCode, err := crypto.GenerateRandomToken("mcp_code_", 32)
	if err != nil {
		http.Error(w, "failed to generate authorization code", http.StatusInternalServerError)
		return false
	}
	authCtx := &store.AuthCodeContext{
		GrafanaSession:       grafanaSession,
		UserInfo:             userInfo,
		ClientID:             req.ClientID,
		RedirectURI:          req.RedirectURI,
		CodeChallenge:        req.CodeChallenge,
		CodeChallengeMethod:  req.CodeChallengeMethod,
		ExpiresAt:            time.Now().Add(h.cfg.AuthCodeTTL),
		SharedBrowserSession: shared,
	}
	if err := h.store.SaveAuthCode(r.Context(), authCode, authCtx, h.cfg.AuthCodeTTL); err != nil {
		h.cfg.Logger.Error("Failed to store authorization code in Redis", "error", err)
		http.Error(w, "failed to save authorization code", http.StatusInternalServerError)
		return false
	}
	q := redirectTarget.Query()
	q.Set("code", authCode)
	if req.ClientState != "" {
		q.Set("state", req.ClientState)
	}
	redirectTarget.RawQuery = q.Encode()
	return true
}

// separateMCPSession decides who holds the Grafana session found at the callback and reports whether
// the browser still shares it with the MCP client.
//
// A cookie equal to the one the browser had before the login means no session was minted, so it is
// shared. A new one belongs to the MCP client alone once the browser's previous cookie is restored or,
// in dedicated mode, once the browser's cookie is cleared. In shared mode the browser keeps it.
func (h *Handler) separateMCPSession(w http.ResponseWriter, r *http.Request, req *store.PendingAuthRequest, grafanaSession string, userInfo *store.GrafanaUser) (shared bool) {
	if req.OriginalBrowserSession == grafanaSession {
		return true
	}
	if h.restoreOriginalBrowserSession(w, r, req, grafanaSession, userInfo) {
		return false
	}
	if !h.cfg.ForceDedicatedSession {
		return true
	}
	for _, name := range []string{"grafana_session", "grafana_session_expiry"} {
		// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     h.cookiePath(),
			HttpOnly: name == "grafana_session",
			SameSite: http.SameSiteLaxMode,
			Secure:   h.cfg.CookieSecure,
			MaxAge:   -1,
		})
	}
	return false
}

// HandleCallback receives the browser redirect from Grafana, extracts grafana_session, and issues an authorization code.
func (h *Handler) HandleCallback(w http.ResponseWriter, r *http.Request) {
	internalState := r.URL.Query().Get("mcp_state")
	if internalState == "" {
		http.Error(w, "Bad Request: missing mcp_state", http.StatusBadRequest)
		return
	}

	// Verify browser state cookie using constant-time comparison to prevent OAuth Login CSRF (A07)
	stateCookie, err := r.Cookie("mcp_auth_state")
	if err != nil || stateCookie.Value == "" || subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(internalState)) != 1 {
		h.cfg.Logger.Warn("Callback state cookie missing or mismatched (possible OAuth Login CSRF)",
			"state_ref", LogRef(internalState),
		)
		http.Error(w, "Authentication failed: state cookie verification failed or CSRF detected.", http.StatusBadRequest)
		return
	}

	// Clear the state and redirect cookies
	// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration (true in HTTPS production, configurable for local dev)
	http.SetCookie(w, &http.Cookie{
		Name:     "mcp_auth_state",
		Value:    "",
		Path:     "/mcp/auth",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.CookieSecure,
		MaxAge:   -1,
	})
	// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration
	http.SetCookie(w, &http.Cookie{
		Name:     "redirect_to",
		Value:    "",
		Path:     h.cookiePath(),
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.CookieSecure,
		MaxAge:   -1,
	})
	// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration
	http.SetCookie(w, &http.Cookie{
		Name:     "redirectTo",
		Value:    "",
		Path:     h.cookiePath(),
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.CookieSecure,
		MaxAge:   -1,
	})

	// Retrieve and delete pending auth from distributed store atomically (single-use)
	req, err := h.store.GetAndDeletePendingAuth(r.Context(), internalState)
	if err != nil || req.AwaitingConsent {
		h.cfg.Logger.Warn("Callback with unknown, expired, or already used mcp_state", "state_ref", LogRef(internalState))
		http.Error(w, "Authentication request expired or invalid. Please try again.", http.StatusBadRequest)
		return
	}

	// Extract grafana_session cookie
	var grafanaSession string
	for _, c := range r.Cookies() {
		if c.Name == "grafana_session" {
			grafanaSession = c.Value
			break
		}
	}

	if grafanaSession == "" {
		h.cfg.Logger.Warn("Callback missing grafana_session cookie", "remote_addr", r.RemoteAddr)
		http.Error(w, "Authentication failed: missing grafana_session cookie from Grafana SSO.", http.StatusUnauthorized)
		return
	}

	// Validate character set and length of grafana_session cookie (defense-in-depth against header injection / smuggling)
	if !isValidGrafanaSession(grafanaSession) {
		h.cfg.Logger.Warn("Callback with malformed or invalid grafana_session cookie", "remote_addr", r.RemoteAddr)
		http.Error(w, "Authentication failed: invalid session token format.", http.StatusBadRequest)
		return
	}

	// Strictly verify user details from Grafana using the harvested session cookie
	userInfo, err := h.fetchGrafanaUser(r.Context(), grafanaSession)
	if err != nil {
		h.cfg.Logger.Error("Session verification failed against Grafana API; rejecting unauthenticated session", "error", err)
		http.Error(w, "Authentication failed: invalid or expired Grafana session", http.StatusUnauthorized)
		return
	}

	// If this was an OAuth 2.1 Authorization Code Flow from an MCP Client
	if req.RedirectURI != "" {
		// Re-check the original redirect_uri against the client's current redirect policy before any
		// authorization code is stored. Replicas can briefly disagree during a registry rollout, so a
		// rejection must leave no unused code behind and must still restore the user's browser session.
		redirectTarget, err := url.Parse(req.RedirectURI)
		if err != nil || !h.redirectAllowed(req.ClientID, req.RedirectURI) {
			h.cfg.Logger.Warn("Callback rejected: redirect_uri is no longer allowed for this client",
				"client_id", BoundedLogValue(req.ClientID),
				"redirect_uri", BoundedLogValue(req.RedirectURI),
			)
			// The dedicated Grafana session minted for this login is now held by nobody once the
			// original browser cookie is back in place, so log it out upstream (best effort). When the
			// original session was not restored, the browser keeps the new session as its only Grafana
			// login and it must stay alive.
			if h.restoreOriginalBrowserSession(w, r, req, grafanaSession, userInfo) && h.cfg.GrafanaURL != "" {
				if err := RevokeGrafanaSession(r.Context(), h.cfg.GrafanaURL, grafanaSession, h.cfg.HTTPClient); err != nil {
					h.cfg.Logger.Warn("Failed to log out dedicated Grafana session after rejected callback", "error", err, "username", userInfo.Login)
				}
			}
			http.Error(w, "invalid redirect target: not allowed for this client", http.StatusBadRequest)
			return
		}

		// The browser's cookie is settled first: whether the MCP client is the only holder of the
		// Grafana session decides if ending the MCP session may log it out.
		shared := h.separateMCPSession(w, r, req, grafanaSession, userInfo)

		if !h.issueAuthCode(w, r, req, redirectTarget, grafanaSession, userInfo, shared) {
			return
		}

		h.cfg.Logger.Info("Redirecting browser back to MCP client with authorization code",
			"redirect_uri", BoundedLogValue(req.RedirectURI),
			"username", userInfo.Login,
		)

		w.Header().Set("Location", redirectTarget.String())
		w.WriteHeader(http.StatusFound)
		return
	}

	// Restore original web session cookie for direct browser confirmation if applicable
	h.separateMCPSession(w, r, req, grafanaSession, userInfo)

	// Direct browser confirmation fallback (XSS sanitized & anti-cache)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(http.StatusOK)
	escapedUser := html.EscapeString(userInfo.Login)
	escapedURL := html.EscapeString(h.cfg.BaseURL)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>Grafana MCP Login</title></head>
<body style="font-family:sans-serif;background:#111;color:#eee;padding:40px;">
    <h2>✓ Authentication Succeeded</h2>
    <p>User <strong>%s</strong> is authenticated. Your coding agent is now authorized at <code>%s/mcp</code>.</p>
</body>
</html>`, escapedUser, escapedURL)
}

// HandleToken handles OAuth 2.1 token exchange (authorization_code with PKCE) and refresh.
func (h *Handler) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Rate limiting: 120 requests per minute per IP via distributed Redis
	if !h.admitRequest(w, r, h.tokenLimiter, "/mcp/auth/token", func() {
		sendTokenError(w, http.StatusTooManyRequests, "slow_down", "rate limit exceeded, please try again later")
	}) {
		return
	}

	// Limit POST request body size to 64KB to prevent memory exhaustion DoS
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)

	if err := r.ParseForm(); err != nil {
		sendTokenError(w, http.StatusBadRequest, "invalid_request", "invalid form data or body exceeds size limit")
		return
	}

	grantType := r.FormValue("grant_type")
	switch grantType {
	case "authorization_code":
		h.handleAuthorizationCodeGrant(w, r)
	case "refresh_token":
		h.handleRefreshTokenGrant(w, r)
	default:
		sendTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grant types: authorization_code, refresh_token")
	}
}

// handleAuthorizationCodeGrant exchanges an authorization code and PKCE verifier for MCP tokens.
func (h *Handler) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request) {
	code := r.FormValue("code")
	codeVerifier := r.FormValue("code_verifier")
	redirectURI := r.FormValue("redirect_uri")

	if code == "" {
		sendTokenError(w, http.StatusBadRequest, "invalid_request", "missing code parameter")
		return
	}

	// Reject clients that cannot be resolved before consuming the single-use code
	reqClientID := r.FormValue("client_id")
	if h.rejectInadmissibleClient(w, reqClientID) {
		return
	}

	// Atomically retrieve and delete authorization code from distributed store (enforces RFC 6749 single-use and eliminates race conditions)
	authCtx, err := h.store.GetAndDeleteAuthCode(r.Context(), code)
	if err != nil {
		sendTokenError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid, expired, or already used")
		return
	}

	if time.Now().After(authCtx.ExpiresAt) {
		sendTokenError(w, http.StatusBadRequest, "invalid_grant", "authorization code has expired")
		return
	}

	// Strictly verify redirect_uri match per RFC 6749 Section 4.1.3:
	// If redirect_uri was present in authorization request, it MUST be present and match exactly here.
	if authCtx.RedirectURI != "" {
		if redirectURI == "" || authCtx.RedirectURI != redirectURI {
			h.cfg.Logger.Warn("Token exchange rejected due to redirect_uri mismatch",
				"expected", BoundedLogValue(authCtx.RedirectURI),
				"received", BoundedLogValue(redirectURI),
			)
			sendTokenError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch or missing")
			return
		}
	}

	// Verify client_id in token request per OAuth 2.1 Section 4.1.3 and CIMD specification (AGENTS.md §2.2)
	if h.clientVerificationRequired() || authCtx.ClientID != "" {
		if reqClientID == "" {
			h.cfg.Logger.Warn("Token exchange rejected: missing client_id parameter", "expected", BoundedLogValue(authCtx.ClientID))
			sendTokenError(w, http.StatusBadRequest, "invalid_client", "client_id parameter is required")
			return
		}
		if subtle.ConstantTimeCompare([]byte(reqClientID), []byte(authCtx.ClientID)) != 1 {
			h.cfg.Logger.Warn("Token exchange rejected due to client_id mismatch",
				"expected", BoundedLogValue(authCtx.ClientID),
				"received", BoundedLogValue(reqClientID),
			)
			sendTokenError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
			return
		}
	} else if reqClientID != "" {
		if subtle.ConstantTimeCompare([]byte(reqClientID), []byte(authCtx.ClientID)) != 1 {
			h.cfg.Logger.Warn("Token exchange rejected due to client_id mismatch",
				"expected", BoundedLogValue(authCtx.ClientID),
				"received", BoundedLogValue(reqClientID),
			)
			sendTokenError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
			return
		}
	}

	// Verify PKCE with constant-time comparison
	if codeVerifier == "" || !verifyPKCE(codeVerifier, authCtx.CodeChallenge, authCtx.CodeChallengeMethod) {
		h.cfg.Logger.Warn("PKCE verification failed", "username", authCtx.UserInfo.Login)
		sendTokenError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier verification failed")
		return
	}

	// Generate access token & refresh token
	accessToken, err := crypto.GenerateRandomToken("mcp_at_", 32)
	if err != nil {
		sendTokenError(w, http.StatusInternalServerError, "server_error", "failed to generate access token")
		return
	}
	refreshToken, err := crypto.GenerateRandomToken("mcp_rt_", 32)
	if err != nil {
		sendTokenError(w, http.StatusInternalServerError, "server_error", "failed to generate refresh token")
		return
	}

	familyID, err := crypto.GenerateRandomToken("mcp_fam_", 32)
	if err != nil {
		sendTokenError(w, http.StatusInternalServerError, "server_error", "failed to generate token family")
		return
	}

	accessTTL := h.accessTokenTTL()
	issuedAt := time.Now()
	sessionData := &store.SessionData{
		UserID:               fmt.Sprintf("%d", authCtx.UserInfo.ID),
		Username:             authCtx.UserInfo.Login,
		Email:                authCtx.UserInfo.Email,
		ClientID:             authCtx.ClientID,
		GrafanaSession:       authCtx.GrafanaSession,
		AccessToken:          accessToken,
		RefreshToken:         refreshToken,
		SharedBrowserSession: authCtx.SharedBrowserSession,
		FamilyID:             familyID,
		UserClaims: map[string]interface{}{
			"org_id": authCtx.UserInfo.OrgID,
			"name":   authCtx.UserInfo.Name,
		},
		CreatedAt:       issuedAt,
		IssuedAt:        issuedAt,
		FamilyStartedAt: issuedAt,
		ExpiresAt:       issuedAt.Add(accessTTL),
	}
	refreshTTL := h.refreshTokenTTL(issuedAt, issuedAt)

	// Tokens are handed out only when every record exists: refresh and reuse detection need the family,
	// the sessions are what the tokens name. A failure removes what was written before it.
	family := store.TokenFamily{AccessToken: accessToken, RefreshToken: refreshToken}
	fail := func(what string, err error, undo ...func(context.Context)) {
		h.cfg.Logger.Error("failed to save "+what+" to store", "error", err)
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), endSessionStoreTimeout)
		defer cancel()
		for _, u := range undo {
			u(cleanup)
		}
		sendTokenError(w, http.StatusInternalServerError, "server_error", "store error")
	}
	dropFamily := func(ctx context.Context) { _, _ = h.store.TakeTokenFamily(ctx, familyID) }
	dropAccessSession := func(ctx context.Context) { _ = h.store.DeleteSession(ctx, accessToken) }

	if err := h.store.SaveTokenFamily(r.Context(), familyID, family, refreshTTL); err != nil {
		fail("token family", err)
		return
	}
	// Encrypt and persist session under access token (SessionTTL e.g. 2 hours)
	if err := h.store.SaveSession(r.Context(), accessToken, sessionData, accessTTL); err != nil {
		fail("session", err, dropFamily)
		return
	}
	// Encrypt and persist session under refresh token (RefreshTTL e.g. 30 days) to decouple refresh from access token expiry
	if err := h.store.SaveRefreshTokenSession(r.Context(), refreshToken, sessionData, refreshTTL); err != nil {
		fail("refresh token session", err, dropAccessSession, dropFamily)
		return
	}

	h.cfg.Logger.Info("Issued MCP access token via Authorization Code Grant with PKCE",
		"username", authCtx.UserInfo.Login,
	)

	writeTokenResponse(w, accessToken, refreshToken, accessTTL)
}

// HandleHealth returns 200 OK.
func (h *Handler) HandleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
}

// HandleRevoke implements RFC 7009 OAuth 2.0 Token Revocation.
// It accepts access tokens or refresh tokens, revokes the dedicated upstream Grafana session,
// and purges the token and associated session materials from Redis.
func (h *Handler) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	// Rate limiting: 60 requests per minute per IP via distributed Redis
	if !h.admitRequest(w, r, h.tokenLimiter, "/mcp/auth/revoke", func() {
		sendTokenError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "too many revocation requests, please try again later")
	}) {
		return
	}

	// Limit POST request body size to 64KB to prevent memory exhaustion DoS
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)

	if err := r.ParseForm(); err != nil {
		sendTokenError(w, http.StatusBadRequest, "invalid_request", "invalid form data or body exceeds size limit")
		return
	}

	// Reject token passed via URL query string to prevent credential exposure in access logs
	if r.URL.Query().Get("token") != "" {
		sendTokenError(w, http.StatusBadRequest, "invalid_request", "token parameter must be provided in request body, not in query string")
		return
	}

	token := strings.TrimSpace(r.PostFormValue("token"))
	tokenTypeHint := strings.TrimSpace(r.FormValue("token_type_hint"))
	reqClientID := strings.TrimSpace(r.FormValue("client_id"))

	// Fallback to Bearer authorization header if token param is omitted
	if token == "" {
		if authHdr := r.Header.Get("Authorization"); authHdr != "" {
			token = extractBearerToken(authHdr)
		}
	}

	// RFC 7009 Section 2.1: token parameter is required
	if token == "" {
		sendTokenError(w, http.StatusBadRequest, "invalid_request", "missing required 'token' parameter")
		return
	}

	// When client verification is required, client_id is mandatory for revoking any token that is
	// bound to a client. The check is deferred until after the session lookup so that tokens bound to
	// an empty client_id (issued while unverified clients were enabled) stay revocable; unknown tokens
	// and bound tokens still receive the same invalid_client response as before when client_id is
	// omitted. Only a caller presenting a live unbound token observes success, and doing so revokes it.
	missingRequiredClientID := h.clientVerificationRequired() && reqClientID == ""
	// Revocation is purely subtractive and the token itself proves possession, so a client_id that is
	// no longer admissible (removed from the registry or its protocol disabled) may still revoke the
	// tokens bound to it. The constant-time binding check against the session's client_id below
	// remains the authority.

	var session *store.SessionData
	var isAccessToken bool
	var isRefreshToken bool

	// 1. If hint is access_token or unspecified, check access token first
	if tokenTypeHint != "refresh_token" {
		sess, err := h.store.GetSession(r.Context(), token)
		if err == nil && sess != nil {
			session = sess
			isAccessToken = true
		}
	}

	// 2. If not found and hint allows, check refresh token
	if session == nil && tokenTypeHint != "access_token" {
		refSess, err := h.store.GetRefreshSession(r.Context(), token)
		if err == nil && refSess != nil {
			session = refSess
			isRefreshToken = true
		}
	}

	// 3. Fallback: if hint was access_token but token was actually a refresh token
	if session == nil && tokenTypeHint == "access_token" {
		refSess, err := h.store.GetRefreshSession(r.Context(), token)
		if err == nil && refSess != nil {
			session = refSess
			isRefreshToken = true
		}
	}

	// 4. Fallback: if hint was refresh_token but token was actually an access token (RFC 7009 Section 2.1)
	if session == nil && tokenTypeHint == "refresh_token" {
		sess, err := h.store.GetSession(r.Context(), token)
		if err == nil && sess != nil {
			session = sess
			isAccessToken = true
		}
	}

	// A refresh token that was already exchanged still names its login: revoking it revokes the tokens
	// that replaced it (RFC 7009 Section 2.1), subject to the same client binding check below.
	if session == nil {
		if used, err := h.store.GetUsedRefreshToken(r.Context(), token); err == nil {
			if family, err := h.store.GetTokenFamily(r.Context(), used.FamilyID); err == nil {
				if current, err := h.store.GetRefreshSession(r.Context(), family.RefreshToken); err == nil {
					session, token, isRefreshToken = current, family.RefreshToken, true
				}
			}
		}
	}

	// RFC 7009 Section 2.2: If the token is invalid or already revoked, respond with 200 OK
	if session == nil {
		if missingRequiredClientID {
			sendTokenError(w, http.StatusBadRequest, "invalid_client", "client_id parameter is required")
			return
		}
		h.cfg.Logger.Debug("Revocation requested for already expired or nonexistent token")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
		return
	}

	// Verify the client_id binding when the session is bound to a client. A session bound to an empty
	// client_id has nothing to compare against, so holding the token is sufficient to revoke it
	// (RFC 7009 Section 2.1 for public clients), whatever client_id the request carries.
	if session.ClientID != "" {
		if reqClientID == "" {
			sendTokenError(w, http.StatusBadRequest, "invalid_client", "client_id parameter is required")
			return
		}
		if subtle.ConstantTimeCompare([]byte(reqClientID), []byte(session.ClientID)) != 1 {
			sendTokenError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
			return
		}
	}

	// Upstream Grafana Revocation: Call GET /logout with the dedicated session cookie.
	// Only execute upstream Grafana logout if this was NOT a shared browser session,
	// preventing accidental web UI logout when running with FORCE_DEDICATED_SESSION=false.
	if attempted, err := LogoutDedicatedGrafanaSession(r.Context(), h.cfg.GrafanaURL, session, h.cfg.HTTPClient); err != nil {
		h.cfg.Logger.Warn("Failed to execute upstream Grafana session logout during revocation", "error", err, "username", session.Username)
	} else if attempted {
		h.cfg.Logger.Info("Successfully revoked upstream Grafana session during client-side revocation", "username", session.Username)
	}

	// Local & Distributed Redis Purging
	if isAccessToken {
		_ = deleteAccessSession(r.Context(), h.store, token, session)
	} else if isRefreshToken {
		_ = h.store.DeleteRefreshToken(r.Context(), token)
		if session.AccessToken != "" {
			_ = h.store.DeleteSession(r.Context(), session.AccessToken)
		}
		if session.FamilyID != "" {
			_, _ = h.store.TakeTokenFamily(r.Context(), session.FamilyID)
		}
	}

	h.cfg.Logger.Info("Successfully revoked MCP token and session materials",
		"username", session.Username,
		"token_type_hint", tokenTypeHint,
	)

	// RFC 7009 Section 2.2: HTTP 200 OK
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

// fetchGrafanaUser calls Grafana /api/user with the harvested session cookie, bounded to 1MB body.
func (h *Handler) fetchGrafanaUser(ctx context.Context, grafanaSession string) (*store.GrafanaUser, error) {
	reqURL := fmt.Sprintf("%s/api/user", strings.TrimRight(h.cfg.GrafanaURL, "/"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cookie", fmt.Sprintf("grafana_session=%s", grafanaSession))

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if h.cfg.HTTPClient != nil {
		if h.cfg.HTTPClient.Timeout > 0 {
			client.Timeout = h.cfg.HTTPClient.Timeout
		}
		if h.cfg.HTTPClient.Transport != nil {
			client.Transport = h.cfg.HTTPClient.Transport
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http request to grafana failed: %w", err)
	}
	defer resp.Body.Close()

	// Bound response reader to 1MB to prevent memory exhaustion
	boundedBody := io.LimitReader(resp.Body, 1<<20)

	// The body is not included in the error: it is upstream content that would end up in logs.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		return nil, fmt.Errorf("%w: grafana returned status %d", ErrGrafanaSessionInvalid, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("grafana returned status %d", resp.StatusCode)
	}

	var user store.GrafanaUser
	if err := json.NewDecoder(boundedBody).Decode(&user); err != nil {
		return nil, fmt.Errorf("failed to decode grafana user response: %w", err)
	}

	return &user, nil
}

// verifyPKCE verifies code_verifier against code_challenge using SHA256 and constant-time comparison per RFC 7636.
func verifyPKCE(verifier, challenge, method string) bool {
	if challenge == "" || verifier == "" {
		return false
	}
	// RFC 7636 Section 4.1: verifier must be between 43 and 128 characters
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	if method != "S256" {
		return false
	}
	h := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(h[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func sendTokenError(w http.ResponseWriter, status int, errCode, errDesc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": errDesc,
	})
}

// isValidGrafanaSession verifies that the Grafana session token conforms to safe alphanumeric/base64url characters.
func isValidGrafanaSession(s string) bool {
	if len(s) < 16 || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '=') {
			return false
		}
	}
	return true
}

// isValidGrafanaExpiry verifies that the Grafana session expiry token conforms to a numeric timestamp.
func isValidGrafanaExpiry(s string) bool {
	if len(s) == 0 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// restoreOriginalBrowserSession restores the original web session cookie to the browser if a distinct,
// valid session existed prior to MCP login and belongs to the exact same authenticated user. It reports
// whether the original cookie was written, which implies currentSession differs from the original.
func (h *Handler) restoreOriginalBrowserSession(w http.ResponseWriter, r *http.Request, req *store.PendingAuthRequest, currentSession string, userInfo *store.GrafanaUser) bool {
	if req.OriginalBrowserSession == "" || req.OriginalBrowserSession == currentSession || userInfo == nil {
		return false
	}

	// Verify that the original browser session is still valid in Grafana and belongs to the exact same user identity
	origUser, err := h.fetchGrafanaUser(r.Context(), req.OriginalBrowserSession)
	if err != nil || origUser == nil {
		h.cfg.Logger.Debug("Original browser session is expired or invalid; skipping restoration", "error", err)
		return false
	}
	if origUser.ID != userInfo.ID {
		h.cfg.Logger.Warn("Original browser session user mismatch; skipping restoration to prevent identity confusion",
			"original_user_id", origUser.ID,
			"authenticated_user_id", userInfo.ID,
		)
		return false
	}

	var maxAge int
	if req.OriginalBrowserSessionExpiry != "" {
		exp, err := strconv.ParseInt(req.OriginalBrowserSessionExpiry, 10, 64)
		if err != nil {
			h.cfg.Logger.Debug("Failed to parse original session expiry timestamp; omitting max-age", "error", err)
		} else {
			remaining := int(exp - time.Now().Unix())
			if remaining <= 0 {
				h.cfg.Logger.Debug("Original browser session has expired; skipping restoration", "expiry", exp)
				return false
			}
			maxAge = remaining
		}
	}

	// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration
	sessCookie := &http.Cookie{
		Name:     "grafana_session",
		Value:    req.OriginalBrowserSession,
		Path:     h.cookiePath(),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.cfg.CookieSecure,
		MaxAge:   maxAge,
	}
	if maxAge > 0 {
		// #nosec G124 -- Secure flag dynamically matches CookieSecure configuration
		http.SetCookie(w, &http.Cookie{
			Name:     "grafana_session_expiry",
			Value:    req.OriginalBrowserSessionExpiry,
			Path:     h.cookiePath(),
			SameSite: http.SameSiteLaxMode,
			Secure:   h.cfg.CookieSecure,
			MaxAge:   maxAge,
		})
	}
	http.SetCookie(w, sessCookie)
	h.cfg.Logger.Info("Restored original web session cookie to browser", "username", userInfo.Login)
	return true
}

// Close gracefully releases handler resources including background rate limiter tickers.
func (h *Handler) Close() {
	if h.loginLimiter != nil {
		h.loginLimiter.Close()
	}
	if h.tokenLimiter != nil {
		h.tokenLimiter.Close()
	}
	if h.consentLimiter != nil {
		h.consentLimiter.Close()
	}
}

func (h *Handler) validateCIMD(ctx context.Context, clientID, redirectURI string) (*cimd.Document, error) {
	if h.cimdFetcher == nil {
		return nil, fmt.Errorf("CIMD fetcher not initialized")
	}
	doc, err := h.cimdFetcher.Fetch(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch client metadata: %w", err)
	}
	if !cimd.ValidateRedirectURI(doc, redirectURI) {
		return nil, fmt.Errorf("redirect_uri %q is not authorized in client metadata document", redirectURI)
	}
	return doc, nil
}

func extractBearerToken(header string) string {
	if header == "" {
		return ""
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}
