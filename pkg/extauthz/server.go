package extauthz

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/headers"
	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

// Options configures an Envoy external authorization server.
type Options struct {
	// BaseURL is the public gateway URL advertised in resource_metadata challenges.
	BaseURL string
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// ClientProtocols and ClientRegistry are the client admission policy, fixed for the life of the
	// process. A session whose client_id the policy no longer admits is ended and denied with 401.
	// A zero ClientProtocols disables the check: configuration validation rejects an empty protocol
	// set, so only callers that never configure a policy (tests, embedders) leave it unset.
	ClientProtocols clients.Protocols
	ClientRegistry  *clients.Registry
	// GrafanaURL and GrafanaClient are used to log out the dedicated Grafana session of an ended
	// session upstream. An empty GrafanaURL skips the upstream logout.
	GrafanaURL    string
	GrafanaClient *http.Client
}

// Server implements Envoy external authorization for both gRPC and HTTP protocols.
type Server struct {
	authv3.UnimplementedAuthorizationServer
	store           store.SessionStore
	baseURL         string
	logger          *slog.Logger
	clientProtocols clients.Protocols
	clientRegistry  *clients.Registry
	grafanaURL      string
	grafanaClient   *http.Client
}

// NewServer creates a new Envoy external authorization server.
func NewServer(s store.SessionStore, opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	baseURL := opts.BaseURL
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}
	grafanaClient := opts.GrafanaClient
	if grafanaClient == nil {
		grafanaClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &Server{
		store:           s,
		baseURL:         strings.TrimRight(baseURL, "/"),
		logger:          logger,
		clientProtocols: opts.ClientProtocols,
		clientRegistry:  opts.ClientRegistry,
		grafanaURL:      strings.TrimRight(opts.GrafanaURL, "/"),
		grafanaClient:   grafanaClient,
	}
}

// endIfClientInadmissible ends the session and returns true when the configured client admission
// policy no longer admits the session's client_id.
func (s *Server) endIfClientInadmissible(ctx context.Context, token string, session *store.SessionData) bool {
	if s.clientProtocols.IsZero() || clients.Admissible(s.clientProtocols, s.clientRegistry, session.ClientID) {
		return false
	}
	oauth.EndInadmissibleClientSession(ctx, s.store, token, session, s.grafanaURL, s.grafanaClient, s.logger)
	return true
}

// challenge builds the RFC 6750 / RFC 9728 WWW-Authenticate value. An empty errorCode omits the
// error attribute, and an empty description omits error_description.
func (s *Server) challenge(errorCode, description string) string {
	var b strings.Builder
	b.WriteString("Bearer ")
	if errorCode != "" {
		fmt.Fprintf(&b, `error="%s", `, errorCode)
	}
	if description != "" {
		fmt.Fprintf(&b, `error_description="%s", `, description)
	}
	fmt.Fprintf(&b, `resource_metadata="%s/.well-known/oauth-protected-resource"`, s.baseURL)
	return b.String()
}

// Check handles Envoy gRPC external authorization checks (envoy.service.auth.v3.Authorization/Check).
func (s *Server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	httpReq := req.GetAttributes().GetRequest().GetHttp()
	if httpReq == nil {
		return s.buildDeniedResponse("Missing HTTP request attributes", http.StatusBadRequest, s.challenge("", "")), nil
	}

	reqHeaders := httpReq.GetHeaders()
	authHeader := getHeader(reqHeaders, "authorization")
	token := extractBearerToken(authHeader)

	if token == "" {
		s.logger.Warn("ext_authz rejected: missing or invalid Authorization header",
			"path", pathWithoutQuery(httpReq.GetPath()),
			"method", httpReq.GetMethod(),
		)
		return s.buildDeniedResponse("Unauthorized: Missing or invalid Bearer token", http.StatusUnauthorized, s.challenge("", "")), nil
	}

	// Validate token against encrypted session store
	session, err := s.store.GetSession(ctx, token)
	if err != nil {
		s.logger.Warn("ext_authz rejected: invalid or expired session",
			"error", err,
			"path", pathWithoutQuery(httpReq.GetPath()),
		)
		return s.buildDeniedResponse("Unauthorized: Session invalid or expired", http.StatusUnauthorized, s.challenge("invalid_token", "")), nil
	}

	if s.endIfClientInadmissible(ctx, token, session) {
		return s.buildDeniedResponse("Unauthorized: client is no longer authorized", http.StatusUnauthorized,
			s.challenge("invalid_token", oauth.InadmissibleClientErrorDescription)), nil
	}

	s.logger.Debug("ext_authz approved: injecting grafana_session",
		"username", session.Username,
		"path", pathWithoutQuery(httpReq.GetPath()),
	)

	// Combine with existing cookies if any, ensuring grafana_session is injected
	existingCookie := getHeader(reqHeaders, "cookie")
	injectedCookie := buildCookieHeader(existingCookie, session.GrafanaSession)

	// Build success response with header mutation
	okResponse := &authv3.OkHttpResponse{
		Headers: []*corev3.HeaderValueOption{
			{
				Header: &corev3.HeaderValue{
					Key:   "Cookie",
					Value: injectedCookie,
				},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			},
			{
				Header: &corev3.HeaderValue{
					Key:   "X-Forwarded-User",
					Value: session.Username,
				},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			},
		},
		// Remove the incoming Bearer credential so it cannot leak upstream, and every client header
		// that could redirect or re-authenticate the request carrying the injected session.
		HeadersToRemove: append([]string{"authorization"}, headers.ToRemove(slices.Collect(maps.Keys(reqHeaders)))...),
	}

	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{
			Code: int32(codes.OK),
		},
		HttpResponse: &authv3.CheckResponse_OkResponse{
			OkResponse: okResponse,
		},
	}, nil
}

// HandleHTTPCheck implements an HTTP endpoint for Envoy's HTTP ext_authz filter.
func (s *Server) HandleHTTPCheck(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	token := extractBearerToken(authHeader)

	if token == "" {
		w.Header().Set("WWW-Authenticate", s.challenge("", ""))
		http.Error(w, "Unauthorized: Missing Bearer token", http.StatusUnauthorized)
		return
	}

	session, err := s.store.GetSession(r.Context(), token)
	if err != nil {
		w.Header().Set("WWW-Authenticate", s.challenge("invalid_token", ""))
		http.Error(w, "Unauthorized: Session invalid or expired", http.StatusUnauthorized)
		return
	}

	if s.endIfClientInadmissible(r.Context(), token, session) {
		w.Header().Set("WWW-Authenticate", s.challenge("invalid_token", oauth.InadmissibleClientErrorDescription))
		http.Error(w, "Unauthorized: client is no longer authorized", http.StatusUnauthorized)
		return
	}

	// For Envoy HTTP ext_authz, NGINX auth_request & Kong forward-auth:
	cookieVal := buildCookieHeader(r.Header.Get("Cookie"), session.GrafanaSession)
	w.Header().Set("Cookie", cookieVal)
	w.Header().Set("X-Forwarded-User", session.Username)
	remove := headers.ToRemove(slices.Collect(maps.Keys(r.Header)))
	w.Header().Set("x-envoy-auth-headers-to-remove", strings.Join(append([]string{"authorization"}, remove...), ","))
	w.WriteHeader(http.StatusOK)
}

// buildDeniedResponse denies the request with httpStatus, message as body and challenge as the
// WWW-Authenticate value.
func (s *Server) buildDeniedResponse(message string, httpStatus int, challenge string) *authv3.CheckResponse {
	statusCode := typev3.StatusCode_Unauthorized
	if httpStatus == http.StatusBadRequest {
		statusCode = typev3.StatusCode_BadRequest
	} else if httpStatus == http.StatusForbidden {
		statusCode = typev3.StatusCode_Forbidden
	}

	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{
			Code: int32(codes.PermissionDenied),
		},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: &authv3.DeniedHttpResponse{
				Status: &typev3.HttpStatus{
					Code: statusCode,
				},
				Headers: []*corev3.HeaderValueOption{
					{
						Header: &corev3.HeaderValue{
							Key:   "WWW-Authenticate",
							Value: challenge,
						},
						AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
					},
					{
						Header: &corev3.HeaderValue{
							Key:   "Content-Type",
							Value: "text/plain; charset=utf-8",
						},
						AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
					},
				},
				Body: message + "\n",
			},
		},
	}
}

// pathWithoutQuery keeps query parameters, which carry MCP session IDs, out of the logs.
func pathWithoutQuery(path string) string {
	path, _, _ = strings.Cut(path, "?")
	return path
}

func extractBearerToken(h string) string {
	const prefix = "bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

func getHeader(headers map[string]string, key string) string {
	keyLower := strings.ToLower(key)
	for k, v := range headers {
		if strings.ToLower(k) == keyLower {
			return v
		}
	}
	return ""
}

func buildCookieHeader(existingCookie, session string) string {
	grafanaCookie := fmt.Sprintf("grafana_session=%s", session)
	if existingCookie == "" {
		return grafanaCookie
	}

	// Remove any existing stale grafana_session case-insensitively and append fresh one
	var parts []string
	for _, c := range strings.Split(existingCookie, ";") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		kv := strings.SplitN(c, "=", 2)
		cookieName := strings.TrimSpace(kv[0])
		if !strings.EqualFold(cookieName, "grafana_session") {
			parts = append(parts, c)
		}
	}
	parts = append(parts, grafanaCookie)
	return strings.Join(parts, "; ")
}
