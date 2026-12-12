package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/crypto"
	"grafana-mcp-oauth/pkg/headers"
	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

type contextKey string

const (
	requestBodyContextKey contextKey = "mcp_request_body"
	// #nosec G101 -- context key for internal request context, not a hardcoded credential
	requestAuthContextKey contextKey = "mcp_internal_auth"
)

// orphanedSessionLogoutTimeout bounds the refresh session check and the upstream logout of a
// Grafana session minted by a rotation whose MCP session ended while the rotation was in flight.
const orphanedSessionLogoutTimeout = 5 * time.Second

var sessionIDRegex = regexp.MustCompile(`(?i)[?&]session_?id=([a-zA-Z0-9_\-\.]+)`)

// RotateFunc defines the function signature for rotating a Grafana session token.
type RotateFunc func(ctx context.Context, grafanaURL string, currentSession string) (string, error)

// Config configures the MCP authenticated reverse proxy.
type Config struct {
	TargetURL        string
	BaseURL          string
	InstanceURL      string
	GrafanaURL       string        // Backend Grafana API URL (e.g. http://grafana:3000)
	RotationInterval time.Duration // Interval to trigger sliding keep-alive rotation (default 5m)
	SessionTTL       time.Duration // Session validity lifetime to slide on rotation (default 2h)
	Logger           *slog.Logger
	PeerClient       *http.Client
	GrafanaClient    *http.Client
	RotateFunc       RotateFunc // Optional custom rotator for testing
	// ClientProtocols and ClientRegistry are the client admission policy, fixed for the life of the
	// process. A session whose client_id the policy no longer admits is ended and gets 401. A zero
	// ClientProtocols disables the check: configuration validation rejects an empty protocol set,
	// so only callers that never configure a policy (tests, embedders) leave it unset.
	ClientProtocols clients.Protocols
	ClientRegistry  *clients.Registry
	// StreamCheckInterval is how often an open event stream re-validates its session (default 30s).
	StreamCheckInterval time.Duration
	// PeerAllowedCIDRs are the networks peer replicas may be reached on (default: loopback, private,
	// unique local and carrier-grade NAT ranges). Ignored when PeerClient is set.
	PeerAllowedCIDRs []*net.IPNet
	// PeerForwarding turns on replaying a request to the replica that owns its MCP session, which
	// needs a pointer to the owner in Redis. Off by default: a "session not found" answer then goes
	// back to the client unchanged and no pointer is written.
	PeerForwarding bool
}

// Proxy is a reverse proxy that authenticates incoming MCP requests via Bearer token,
// translates the token into a grafana_session cookie, and forwards to stock mcp-grafana.
type Proxy struct {
	targetURL           *url.URL
	baseURL             string
	instanceURL         string
	grafanaURL          string
	rotationInterval    time.Duration
	sessionTTL          time.Duration
	streamCheckInterval time.Duration
	store               store.SessionStore
	logger              *slog.Logger
	upstream            http.RoundTripper
	peerClient          *http.Client
	peerForwarding      bool
	grafanaClient       *http.Client
	rotateFunc          RotateFunc
	clientProtocols     clients.Protocols
	clientRegistry      *clients.Registry
	rp                  *httputil.ReverseProxy
	inFlightRotation    sync.Map
	rotationCooldown    sync.Map
	activeSessions      sync.Map
	stopKeepalive       context.CancelFunc
}

// NewProxy creates a new authenticated MCP reverse proxy.
func NewProxy(cfg Config, s store.SessionStore) (*Proxy, error) {
	if cfg.TargetURL == "" {
		cfg.TargetURL = "http://127.0.0.1:8000"
	}
	target, err := url.Parse(cfg.TargetURL)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}

	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://localhost:8080"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")

	if cfg.InstanceURL == "" {
		cfg.InstanceURL = cfg.BaseURL
	}
	cfg.InstanceURL = strings.TrimRight(cfg.InstanceURL, "/")

	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.PeerForwarding && strings.HasPrefix(strings.ToLower(cfg.InstanceURL), "http://") {
		cfg.Logger.Warn("Peer forwarding is enabled and INSTANCE_URL uses plain http: the bearer token then travels unencrypted between replicas. " +
			"Use a service mesh, a TLS terminator in front of INSTANCE_URL, or sticky routing on the MCP session ID instead")
	}

	peerClient := cfg.PeerClient
	if peerClient == nil {
		peerClient = newPeerClient(cfg.PeerAllowedCIDRs)
	}

	streamCheckInterval := cfg.StreamCheckInterval
	if streamCheckInterval <= 0 {
		streamCheckInterval = defaultStreamCheckInterval
	}

	grafanaClient := cfg.GrafanaClient
	if grafanaClient == nil {
		grafanaClient = &http.Client{Timeout: 5 * time.Second}
	}

	rotationInterval := cfg.RotationInterval
	if rotationInterval < 0 {
		rotationInterval = 0 // explicitly disabled
	} else if rotationInterval == 0 && cfg.GrafanaURL != "" {
		rotationInterval = 5 * time.Minute
	}

	rotateFunc := cfg.RotateFunc
	if rotateFunc == nil {
		rotateFunc = func(ctx context.Context, gURL, curSess string) (string, error) {
			return oauth.RotateGrafanaSession(ctx, gURL, curSess, grafanaClient)
		}
	}

	sessionTTL := cfg.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = 2 * time.Hour
	}

	p := &Proxy{
		targetURL:           target,
		baseURL:             cfg.BaseURL,
		instanceURL:         cfg.InstanceURL,
		grafanaURL:          strings.TrimRight(cfg.GrafanaURL, "/"),
		rotationInterval:    rotationInterval,
		sessionTTL:          sessionTTL,
		streamCheckInterval: streamCheckInterval,
		store:               s,
		logger:              cfg.Logger,
		upstream:            http.DefaultTransport,
		peerClient:          peerClient,
		peerForwarding:      cfg.PeerForwarding,
		grafanaClient:       grafanaClient,
		rotateFunc:          rotateFunc,
		clientProtocols:     cfg.ClientProtocols,
		clientRegistry:      cfg.ClientRegistry,
	}

	keepaliveCtx, keepaliveCancel := context.WithCancel(context.Background())
	p.stopKeepalive = keepaliveCancel
	if p.rotationInterval > 0 && p.grafanaURL != "" {
		go p.startKeepaliveWorker(keepaliveCtx)
	}

	rp := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host
			// /mcp is the Streamable HTTP endpoint for every method, including the GET that opens its
			// optional stream. An SSE-only upstream does not have it: fallBackToSSE answers that GET.
			if req.URL.Path == "/mcp/" {
				req.URL.Path = "/mcp"
			}
			// If request carries Mcp-Session-Id or X-Session-Id header but no query param,
			// populate query parameter sessionid so upstream go-sdk SSE handler accepts it seamlessly.
			if q := req.URL.Query(); q.Get("sessionid") == "" && q.Get("sessionId") == "" && q.Get("session_id") == "" {
				if sid := extractSessionID(req); sid != "" {
					q.Set("sessionid", sid)
					req.URL.RawQuery = q.Encode()
				}
			}
		},
		// FlushInterval: -1 ensures immediate flushing for SSE text/event-stream
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			p.fallBackToSSE(resp)

			// Register Streamable HTTP session if Mcp-Session-Id header is returned by upstream
			if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" && p.registerRoute(sid) {
				p.logger.Info("Registered active MCP Streamable HTTP session in Redis", "session_ref", oauth.LogRef(sid), "instance", p.instanceURL)
			}

			if !isEventStream(resp) && resp.Request != nil && resp.Body != nil {
				if body, ok := resp.Request.Context().Value(requestBodyContextKey).([]byte); ok && len(body) > 0 {
					p.recoverResponse(resp, body)
				}
			}

			// Checked last: a retry or a peer may have answered with a stream
			if isEventStream(resp) {
				p.watchStream(resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.logger.Error("Upstream proxy error", "error", err, "path", r.URL.Path)
			http.Error(w, "Bad Gateway: Upstream MCP server unavailable", http.StatusBadGateway)
		},
	}

	p.rp = rp
	return p, nil
}

// ServeHTTP handles incoming requests, validates MCP access tokens, injects the session cookie,
// and proxies to upstream stock mcp-grafana.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	token := extractBearerToken(authHeader)

	if token == "" {
		p.logger.Warn("Missing or invalid Authorization header", "path", r.URL.Path, "method", r.Method)
		p.send401(w, `Bearer resource_metadata="`+p.baseURL+`/.well-known/oauth-protected-resource"`, "Unauthorized: Missing Bearer token")
		return
	}

	session, err := p.store.GetSession(r.Context(), token)
	if err != nil {
		p.logger.Warn("Session validation failed", "error", err, "path", r.URL.Path)
		p.send401(w, `Bearer error="invalid_token", resource_metadata="`+p.baseURL+`/.well-known/oauth-protected-resource"`, "Unauthorized: Session invalid or expired")
		return
	}

	if !p.clientProtocols.IsZero() && !clients.Admissible(p.clientProtocols, p.clientRegistry, session.ClientID) {
		p.activeSessions.Delete(token)
		p.rotationCooldown.Delete(token)
		oauth.EndInadmissibleClientSession(r.Context(), p.store, token, session, p.grafanaURL, p.grafanaClient, p.logger)
		p.send401(w, `Bearer error="invalid_token", error_description="`+oauth.InadmissibleClientErrorDescription+`", resource_metadata="`+p.baseURL+`/.well-known/oauth-protected-resource"`, "Unauthorized: client is no longer authorized")
		return
	}

	grafanaSession := session.GrafanaSession
	username := session.Username

	// Record active session for continuous sliding keepalive
	p.touchActiveSession(token, username)

	// Trigger proactive sliding keep-alive rotation of Grafana session if due
	if p.grafanaURL != "" && p.rotationInterval > 0 && grafanaSession != "" {
		lastRotated := session.LastRotatedAt
		if lastRotated.IsZero() {
			lastRotated = session.CreatedAt
		}
		if time.Since(lastRotated) >= p.rotationInterval {
			p.triggerAsyncGrafanaRotation(token, grafanaSession, username, p.sessionTTL)
		}
	}

	// Clone request and mutate headers for upstream forwarding. The context can be cancelled apart
	// from the client's so that a stream whose session ends is cut off upstream too.
	ctx, abort := context.WithCancel(r.Context())
	defer abort()
	outReq := r.Clone(ctx)

	// Client headers that choose the Grafana instance or credential must not travel next to the
	// injected session. Retries and peer forwarding copy these headers, so this covers them.
	headers.Strip(outReq.Header)
	// A client could name a header the gateway injects below in Connection, and the reverse proxy
	// would remove it after the injection.
	headers.StripHopByHop(outReq.Header)

	// Strip Bearer Authorization header so internal token never leaks upstream
	outReq.Header.Del("Authorization")

	// Inject grafana_session cookie
	existingCookie := r.Header.Get("Cookie")
	outReq.Header.Set("Cookie", buildCookieHeader(existingCookie, grafanaSession))
	outReq.Header.Set("X-Forwarded-User", username)

	p.logger.Debug("Forwarding authenticated MCP request",
		"username", username,
		"path", r.URL.Path,
		"method", r.Method,
	)

	// Buffer POST request bodies to support transparent retry on session initialization
	if r.Method == http.MethodPost && r.Body != nil {
		const maxBodyBytes = 4 * 1024 * 1024
		bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
		if err != nil {
			http.Error(w, "Failed to read request body", http.StatusBadRequest)
			return
		}
		_ = r.Body.Close()
		if len(bodyBytes) > maxBodyBytes {
			p.logger.Warn("Request body exceeded maximum size limit", "size", len(bodyBytes), "limit", maxBodyBytes)
			http.Error(w, "Payload Too Large: MCP message body exceeds 4MB limit", http.StatusRequestEntityTooLarge)
			return
		}
		outReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		outReq.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}
		outReq = outReq.WithContext(context.WithValue(outReq.Context(), requestBodyContextKey, bodyBytes))
	}

	outReq = outReq.WithContext(context.WithValue(outReq.Context(), requestAuthContextKey, &requestAuth{
		token:     token,
		username:  username,
		expiresAt: session.ExpiresAt,
		abort:     abort,
	}))
	p.rp.ServeHTTP(w, outReq)
}

func extractSessionID(req *http.Request) string {
	if req == nil {
		return ""
	}
	// 1. Check MCP standard headers (Streamable HTTP & SSE)
	for _, h := range []string{"Mcp-Session-Id", "X-Session-Id", "Session-Id"} {
		if val := strings.TrimSpace(req.Header.Get(h)); val != "" {
			return val
		}
	}
	// 2. Check URL query parameters
	if req.URL != nil {
		q := req.URL.Query()
		for _, k := range []string{"sessionId", "sessionid", "session_id"} {
			if val := strings.TrimSpace(q.Get(k)); val != "" {
				return val
			}
		}
	}
	return ""
}

func isSelf(a, b string) bool {
	if a == b {
		return true
	}
	uA, errA := url.Parse(a)
	uB, errB := url.Parse(b)
	if errA == nil && errB == nil {
		return strings.EqualFold(uA.Host, uB.Host)
	}
	return false
}

type activeSessionInfo struct {
	token            string
	username         string
	lastActivityNano atomic.Int64
	lastRotatedNano  atomic.Int64
}

func (a *activeSessionInfo) LastActivity() time.Time {
	return time.Unix(0, a.lastActivityNano.Load())
}

func (a *activeSessionInfo) SetLastActivity(t time.Time) {
	a.lastActivityNano.Store(t.UnixNano())
}

func (a *activeSessionInfo) LastRotated() time.Time {
	return time.Unix(0, a.lastRotatedNano.Load())
}

func (a *activeSessionInfo) SetLastRotated(t time.Time) {
	a.lastRotatedNano.Store(t.UnixNano())
}

func newActiveSessionInfo(token, username string, lastActivity, lastRotated time.Time) *activeSessionInfo {
	info := &activeSessionInfo{
		token:    token,
		username: username,
	}
	info.SetLastActivity(lastActivity)
	info.SetLastRotated(lastRotated)
	return info
}

func (p *Proxy) touchActiveSession(token, username string) {
	if token == "" {
		return
	}
	now := time.Now()
	if val, ok := p.activeSessions.Load(token); ok {
		if info, ok := val.(*activeSessionInfo); ok && info != nil {
			info.SetLastActivity(now)
			return
		}
	}
	p.activeSessions.Store(token, newActiveSessionInfo(token, username, now, now))
}

func (p *Proxy) startKeepaliveWorker(ctx context.Context) {
	checkInterval := p.rotationInterval / 2
	if checkInterval > time.Minute {
		checkInterval = time.Minute
	}
	if checkInterval < 10*time.Millisecond {
		checkInterval = 10 * time.Millisecond
	}

	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.activeSessions.Range(func(key, val any) bool {
				token, ok := key.(string)
				if !ok || token == "" {
					p.activeSessions.Delete(key)
					p.rotationCooldown.Delete(key)
					return true
				}
				info, ok := val.(*activeSessionInfo)
				if !ok || info == nil {
					p.activeSessions.Delete(key)
					p.rotationCooldown.Delete(key)
					return true
				}

				// If session has been inactive longer than sessionTTL, prune it
				remainingTTL := p.sessionTTL - time.Since(info.LastActivity())
				if remainingTTL <= 0 {
					p.activeSessions.Delete(key)
					p.rotationCooldown.Delete(key)
					return true
				}

				if p.store == nil || p.grafanaURL == "" || p.rotationInterval <= 0 {
					return true
				}

				// Fast in-memory check to prevent redundant Redis calls and HKDF-SHA3-512 decryptions every tick
				if time.Since(info.LastRotated()) < p.rotationInterval {
					return true
				}

				sCtx, sCancel := context.WithTimeout(ctx, 5*time.Second)
				sess, err := p.store.GetSession(sCtx, info.token)
				sCancel()
				if err != nil {
					if errors.Is(err, store.ErrSessionNotFound) || errors.Is(err, store.ErrSessionExpired) {
						// Session expired or revoked in store
						p.activeSessions.Delete(key)
						p.rotationCooldown.Delete(key)
					} else {
						// Transient network or Redis timeout; preserve active session for retry on next tick
						p.logger.Warn("Transient store error during keepalive check; retaining for next tick",
							"error", err,
							"username", info.username,
						)
					}
					return true
				}

				if sess.GrafanaSession == "" {
					return true
				}

				lastRotated := sess.LastRotatedAt
				if lastRotated.IsZero() {
					lastRotated = sess.CreatedAt
				}

				// Synchronize in-memory lastRotated if another replica rotated this session
				if lastRotated.After(info.LastRotated()) {
					info.SetLastRotated(lastRotated)
				}

				if time.Since(lastRotated) >= p.rotationInterval {
					if remainingTTL > p.sessionTTL {
						remainingTTL = p.sessionTTL
					}
					p.triggerAsyncGrafanaRotation(info.token, sess.GrafanaSession, info.username, remainingTTL)
					info.SetLastRotated(time.Now())
				}
				return true
			})
		}
	}
}

// Close gracefully stops the proxy background keepalive worker.
func (p *Proxy) Close() {
	if p.stopKeepalive != nil {
		p.stopKeepalive()
	}
}

func (p *Proxy) triggerAsyncGrafanaRotation(token, currentSession, username string, slidingTTL time.Duration) {
	if nextRetry, ok := p.rotationCooldown.Load(token); ok {
		if t, ok := nextRetry.(time.Time); ok && time.Now().Before(t) {
			return // Cooldown active after previous rotation failure to prevent upstream stampede
		}
		p.rotationCooldown.Delete(token)
	}

	if _, loaded := p.inFlightRotation.LoadOrStore(token, true); loaded {
		return // Rotation already in-flight for this session
	}

	go func() {
		defer p.inFlightRotation.Delete(token)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		// latestSession is the session as stored when the rotation started; it stays nil when the
		// store could not be read, and then no upstream logout is attempted for it.
		var latestSession *store.SessionData

		lockID, err := crypto.GenerateRandomToken("lock_", 16)
		if err != nil {
			lockID = fmt.Sprintf("lock_%d", time.Now().UnixNano())
		}

		if p.store != nil {
			acquired, err := p.store.AcquireRotationLock(ctx, token, lockID, 15*time.Second)
			if err != nil {
				p.logger.Debug("Failed to acquire distributed rotation lock", "error", err)
			}
			if !acquired {
				return // Another replica/pod is already rotating this session
			}
			defer func() {
				_ = p.store.ReleaseRotationLock(ctx, token, lockID)
			}()

			// Re-fetch latest session under distributed lock to prevent double-rotation race conditions
			latestSession, err = p.store.GetSession(ctx, token)
			if errors.Is(err, store.ErrSessionNotFound) || errors.Is(err, store.ErrSessionExpired) {
				// The session ended (revocation, client cut-off, expiry): never mint a new Grafana session for it.
				p.activeSessions.Delete(token)
				p.rotationCooldown.Delete(token)
				return
			}
			if err == nil && latestSession != nil {
				lastRotated := latestSession.LastRotatedAt
				if lastRotated.IsZero() {
					lastRotated = latestSession.CreatedAt
				}
				if time.Since(lastRotated) < p.rotationInterval {
					if val, ok := p.activeSessions.Load(token); ok {
						if info, ok := val.(*activeSessionInfo); ok && info != nil {
							info.SetLastRotated(lastRotated)
						}
					}
					return // Already rotated by another pod/goroutine
				}
				if latestSession.GrafanaSession != "" {
					currentSession = latestSession.GrafanaSession
				}
			}
		}

		newSession, err := p.rotateFunc(ctx, p.grafanaURL, currentSession)
		if err != nil {
			if errors.Is(err, oauth.ErrGrafanaSessionInvalid) {
				p.activeSessions.Delete(token)
				p.rotationCooldown.Delete(token)
				if p.store != nil {
					if delErr := p.store.DeleteSession(ctx, token); delErr != nil {
						p.logger.Warn("Failed to delete expired/revoked session from store", "error", delErr, "username", username)
					}
				}
				p.logger.Warn("Grafana session expired or revoked upstream; pruned from active keepalive and session store", "username", username)
				return
			}
			// Enforce a 1-minute cooldown so failure does not stampede Grafana on subsequent requests
			p.rotationCooldown.Store(token, time.Now().Add(1*time.Minute))
			p.logger.Warn("Failed to rotate Grafana session cookie in background", "error", err, "username", username)
			return
		}

		p.rotationCooldown.Delete(token)
		if val, ok := p.activeSessions.Load(token); ok {
			if info, ok := val.(*activeSessionInfo); ok && info != nil {
				info.SetLastRotated(time.Now())
			}
		}

		if newSession == "" {
			newSession = currentSession
		}

		if slidingTTL <= 0 {
			slidingTTL = p.sessionTTL
		}

		if p.store != nil {
			if err := p.store.UpdateGrafanaSession(ctx, token, newSession, slidingTTL); err != nil {
				if errors.Is(err, store.ErrSessionNotFound) || errors.Is(err, store.ErrSessionExpired) {
					p.activeSessions.Delete(token)
					p.rotationCooldown.Delete(token)
					p.logoutOrphanedRotatedSession(latestSession, currentSession, newSession, username)
					return
				}
				p.logger.Warn("Failed to persist rotated Grafana session cookie in store", "error", err, "username", username)
				return
			}
		}

		if newSession != currentSession {
			p.logger.Info("Successfully rotated and persisted Grafana session cookie in background",
				"username", username,
			)
		} else {
			p.logger.Info("Successfully kept Grafana session active in background (SkipRotation threshold)",
				"username", username,
			)
		}
	}()
}

// logoutOrphanedRotatedSession deals with the Grafana session minted by a rotation whose MCP access
// session ended while the rotation was in flight.
//
// While the login's refresh session exists the access session only expired: the new cookie is stored
// there, so the refresh token keeps working. Otherwise the new cookie is logged out upstream so it,
// stored nowhere, does not stay valid in Grafana. Shared browser sessions are never logged out, and
// nothing is done when the rotation kept the current cookie or when the session as stored before the
// rotation is unknown.
func (p *Proxy) logoutOrphanedRotatedSession(session *store.SessionData, currentSession, newSession, username string) {
	if session == nil || newSession == "" || newSession == currentSession {
		p.logger.Info("Session ended while its Grafana session was rotating; rotation discarded", "username", username)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), orphanedSessionLogoutTimeout)
	defer cancel()

	refreshToken := session.RefreshToken
	if session.FamilyID != "" {
		if family, err := p.store.GetTokenFamily(ctx, session.FamilyID); err == nil {
			refreshToken = family.RefreshToken
		}
	}
	if refreshToken != "" {
		refresh, err := p.store.GetRefreshSession(ctx, refreshToken)
		if !errors.Is(err, store.ErrInvalidRefreshToken) {
			if err == nil && refresh.GrafanaSession == currentSession {
				if err := p.store.UpdateRefreshGrafanaSession(ctx, refreshToken, newSession); err != nil {
					p.logger.Warn("Failed to store the rotated Grafana session in the refresh session", "error", err, "username", username)
				}
			}
			p.logger.Info("Access session expired while its Grafana session was rotating; kept the Grafana session of its refresh token", "username", username)
			return
		}
	}

	orphaned := *session
	orphaned.GrafanaSession = newSession
	attempted, err := oauth.LogoutDedicatedGrafanaSession(ctx, p.grafanaURL, &orphaned, p.grafanaClient)
	switch {
	case err != nil:
		p.logger.Warn("Failed to log out Grafana session rotated for an ended session", "error", err, "username", username)
	case attempted:
		p.logger.Info("Session ended while its Grafana session was rotating; logged out the rotated Grafana session", "username", username)
	default:
		p.logger.Info("Session ended while its shared Grafana session was rotating; rotation discarded", "username", username)
	}
}

func (p *Proxy) send401(w http.ResponseWriter, challenge string, message string) {
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(message + "\n"))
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

func buildCookieHeader(existingCookie, grafanaSession string) string {
	// Replace any untrusted or stale grafana_session cookie provided by the client (cookie smuggling)
	parts := withoutGrafanaSession(existingCookie)
	return strings.Join(append(parts, fmt.Sprintf("grafana_session=%s", grafanaSession)), "; ")
}

// withoutGrafanaSession returns the cookies of a Cookie header except grafana_session, matched
// case-insensitively.
func withoutGrafanaSession(cookieHeader string) []string {
	var parts []string
	for _, c := range strings.Split(cookieHeader, ";") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		name, _, _ := strings.Cut(c, "=")
		if !strings.EqualFold(strings.TrimSpace(name), "grafana_session") {
			parts = append(parts, c)
		}
	}
	return parts
}
