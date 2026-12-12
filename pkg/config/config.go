package config

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/store"
)

// AppConfig contains runtime settings loaded from environment variables.
type AppConfig struct {
	Mode                       string
	BaseURL                    string
	HTTPHost                   string
	HTTPPort                   string
	GRPCHost                   string
	GRPCPort                   string
	CookieSecure               bool
	CookiePath                 string // Path for Grafana session and redirect cookies (default "/")
	TargetMCPURL               string
	GrafanaURL                 string
	GrafanaPublicURL           string
	CallbackBaseURL            string
	RedisAddr                  string
	RedisPassword              string
	RedisDB                    int
	RedisTLSEnabled            bool
	RedisCAPath                string
	RedisCertPath              string
	RedisKeyPath               string
	RedisTLSInsecureSkipVerify bool
	RedisTLSServerName         string
	MasterSecret               []byte
	SessionTTL                 time.Duration
	RefreshTTL                 time.Duration
	PendingAuthTTL             time.Duration
	AuthCodeTTL                time.Duration
	RateLimitLoginRPM          int
	RateLimitTokenRPM          int
	TrustedProxies             []*net.IPNet      // Parsed CIDRs/IPs allowed to supply X-Forwarded-For headers
	TrustedProxiesRaw          string            // Raw comma-separated string from TRUSTED_PROXIES
	CIMDEnforcement            string            // Deprecated legacy input: "required" (default), "permissive", "disabled". Use ClientProtocols.
	ClientProtocols            clients.Protocols // Effective client protocols from OAUTH_CLIENT_PROTOCOLS (or the legacy CIMD_ENFORCEMENT mapping)
	OAuthClientsFile           string            // Path to the static client registry YAML (OAUTH_CLIENTS_FILE), used only when dcr is enabled
	CIMDAllowInsecureHTTP      bool              // Allow http:// and loopback IPs for testing/dev (default false)
	CIMDCacheTTL               time.Duration     // Cache TTL for fetched CIMD metadata (default 1 hour)
	InstanceURL                string            // Reachable URL for this proxy instance used for cross-replica peer forwarding (e.g. "http://mcp-proxy-1:8080")
	GrafanaRotationInterval    time.Duration     // Sliding keep-alive rotation interval for Grafana session cookie (default 5m)
	ForceDedicatedSession      bool              // Enforce creating a separate, dedicated Grafana session for MCP and restoring web cookie (default true)
	LogLevel                   slog.Level
	MaxAccessTokenLifetime     time.Duration // Maximum usable lifetime of an access token after issue (default 24h)
	MaxRefreshTokenLifetime    time.Duration // Longest a login can keep refreshing, measured from the login (default 720h)
	DisableConsent             bool          // OAUTH_CONSENT_ENABLED=false: skip the consent page
	ExtAuthzHTTPHost           string        // Interface of the internal HTTP ext_authz listener
	ExtAuthzHTTPPort           string        // Port of the internal HTTP ext_authz listener; empty disables it
	GRPCReflectionEnabled      bool          // Register gRPC server reflection (default false)
	PeerAllowedCIDRs           []*net.IPNet  // Networks peer replicas may be reached on; empty uses the private ranges
	PeerForwardingEnabled      bool          // PEER_FORWARDING_ENABLED: replay requests to the replica that owns the MCP session (default false)
}

// LoadFromEnv loads configuration from environment variables with safe defaults.
func LoadFromEnv() *AppConfig {
	mode := strings.ToLower(strings.TrimSpace(getEnv("MODE", getEnv("GATEWAY_MODE", "proxy"))))
	if mode == "" {
		mode = "proxy"
	}

	baseURL := strings.TrimRight(getEnv("BASE_URL", "http://localhost:8080"), "/")

	// Default HTTP port depends on mode: 8081 for extauthz, 8080 for proxy/all
	defaultHTTPPort := "8080"
	if mode == "extauthz" {
		defaultHTTPPort = "8081"
	}
	httpHost := getEnv("HTTP_HOST", getEnv("BIND_HOST", ""))
	httpPort := getEnv("PORT", getEnv("HTTP_PORT", defaultHTTPPort))

	grpcHost := getEnv("GRPC_HOST", getEnv("BIND_HOST", ""))
	grpcPort := getEnv("GRPC_PORT", "9001")

	cookieSecure := strings.HasPrefix(baseURL, "https://")
	if csStr := os.Getenv("COOKIE_SECURE"); csStr != "" {
		if cs, err := strconv.ParseBool(csStr); err == nil {
			cookieSecure = cs
		}
	}
	targetMCPURL := getEnv("TARGET_MCP_URL", "http://127.0.0.1:8000")
	instanceURL := strings.TrimRight(getEnv("INSTANCE_URL", ""), "/")
	if instanceURL == "" {
		host := httpHost
		if host == "" || host == "0.0.0.0" {
			host = "127.0.0.1"
		}
		instanceURL = "http://" + net.JoinHostPort(host, httpPort)
	}
	grafanaURL := getEnv("GRAFANA_URL", "http://grafana:3000")
	grafanaPublicURL := strings.TrimRight(getEnv("GRAFANA_PUBLIC_URL", baseURL), "/")
	callbackBaseURL := getEnv("CALLBACK_BASE_URL", baseURL+"/mcp/auth/callback")
	redisAddr := getEnv("REDIS_ADDR", "localhost:6379")
	redisPassword := os.Getenv("REDIS_PASSWORD")

	redisDB := 0
	if dbStr := os.Getenv("REDIS_DB"); dbStr != "" {
		if db, err := strconv.Atoi(dbStr); err == nil {
			redisDB = db
		}
	}

	redisTLSEnabled := false
	redisCAPath := os.Getenv("REDIS_CA_PATH")
	redisCertPath := os.Getenv("REDIS_CERT_PATH")
	redisKeyPath := os.Getenv("REDIS_KEY_PATH")
	redisTLSServerName := os.Getenv("REDIS_TLS_SERVER_NAME")

	if tlsStr := os.Getenv("REDIS_TLS_ENABLED"); tlsStr != "" {
		if b, err := strconv.ParseBool(tlsStr); err == nil {
			redisTLSEnabled = b
		}
	} else if redisCAPath != "" || redisCertPath != "" || redisKeyPath != "" || redisTLSServerName != "" {
		// Auto-enable TLS if cert/key/CA/SNI paths are configured and REDIS_TLS_ENABLED was not explicitly set
		redisTLSEnabled = true
	}

	redisTLSInsecureSkipVerify := false
	if isvStr := os.Getenv("REDIS_TLS_INSECURE_SKIP_VERIFY"); isvStr != "" {
		if b, err := strconv.ParseBool(isvStr); err == nil {
			redisTLSInsecureSkipVerify = b
		}
	}

	secretStr := os.Getenv("MCP_MASTER_SECRET")
	var masterSecret []byte
	if secretStr != "" {
		if len(secretStr) < 16 {
			slog.Error("MCP_MASTER_SECRET is too short; must be at least 16 bytes (recommended 32 bytes)")
			os.Exit(1)
		}
		masterSecret = []byte(secretStr)
		slog.Info("Loaded custom MCP_MASTER_SECRET from environment")
	} else {
		// Zero-config mode: Pure Client-Derived Key (RFC 5869) with standard domain salt.
		// Eliminates admin burden and multi-pod desynchronization with no master secret required.
		masterSecret = nil
		slog.Info("MCP_MASTER_SECRET not set; running in Zero-Knowledge Client-Derived Key mode (zero-config multi-pod sync)")
	}

	var sessionTTL time.Duration
	if stStr := os.Getenv("SESSION_TTL"); stStr != "" {
		if d, err := time.ParseDuration(stStr); err == nil && d > 0 {
			sessionTTL = d
		}
	}
	if sessionTTL == 0 {
		sessionHours := 2
		if shStr := os.Getenv("SESSION_TTL_HOURS"); shStr != "" {
			if sh, err := strconv.Atoi(shStr); err == nil && sh > 0 {
				sessionHours = sh
			}
		}
		sessionTTL = time.Duration(sessionHours) * time.Hour
	}

	refreshDays := 30
	if rdStr := os.Getenv("REFRESH_TTL_DAYS"); rdStr != "" {
		if rd, err := strconv.Atoi(rdStr); err == nil && rd > 0 {
			refreshDays = rd
		}
	}

	pendingAuthMinutes := 5
	if pamStr := os.Getenv("PENDING_AUTH_TTL_MINUTES"); pamStr != "" {
		if pam, err := strconv.Atoi(pamStr); err == nil && pam > 0 {
			pendingAuthMinutes = pam
		}
	}

	authCodeSeconds := 60
	if acsStr := os.Getenv("AUTH_CODE_TTL_SECONDS"); acsStr != "" {
		if acs, err := strconv.Atoi(acsStr); err == nil && acs > 0 {
			authCodeSeconds = acs
		}
	}

	var grafanaRotationInterval time.Duration
	if griStr := os.Getenv("GRAFANA_ROTATION_INTERVAL"); griStr != "" {
		if d, err := time.ParseDuration(griStr); err == nil {
			if d <= 0 {
				grafanaRotationInterval = -1
			} else {
				grafanaRotationInterval = d
			}
		}
	}
	if grafanaRotationInterval == 0 {
		grafanaRotationMinutes := 5
		if grmStr := os.Getenv("GRAFANA_ROTATION_INTERVAL_MINUTES"); grmStr != "" {
			if grm, err := strconv.Atoi(grmStr); err == nil {
				grafanaRotationMinutes = grm
			}
		}
		if grafanaRotationMinutes <= 0 {
			grafanaRotationInterval = -1 // Explicitly disabled
		} else {
			grafanaRotationInterval = time.Duration(grafanaRotationMinutes) * time.Minute
		}
	}

	rateLimitLoginRPM := 60
	if loginRpmStr := os.Getenv("RATE_LIMIT_LOGIN_RPM"); loginRpmStr != "" {
		if rpm, err := strconv.Atoi(loginRpmStr); err == nil && rpm > 0 {
			rateLimitLoginRPM = rpm
		}
	}

	rateLimitTokenRPM := 120
	if tokenRpmStr := os.Getenv("RATE_LIMIT_TOKEN_RPM"); tokenRpmStr != "" {
		if rpm, err := strconv.Atoi(tokenRpmStr); err == nil && rpm > 0 {
			rateLimitTokenRPM = rpm
		}
	}

	cimdEnforcement := strings.ToLower(strings.TrimSpace(getEnv("CIMD_ENFORCEMENT", "required")))
	if cimdEnforcement != "permissive" && cimdEnforcement != "disabled" {
		cimdEnforcement = "required"
	}

	clientProtocols, protocolsWarning, err := ResolveClientProtocols(os.Getenv("OAUTH_CLIENT_PROTOCOLS"), os.Getenv("CIMD_ENFORCEMENT"))
	if err != nil {
		slog.Error("Invalid OAUTH_CLIENT_PROTOCOLS", "error", err)
		os.Exit(1)
	}
	if protocolsWarning != "" {
		slog.Warn(protocolsWarning)
	}
	oauthClientsFile := strings.TrimSpace(os.Getenv("OAUTH_CLIENTS_FILE"))

	cimdAllowInsecureHTTP := false
	if v := os.Getenv("CIMD_ALLOW_INSECURE_HTTP"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cimdAllowInsecureHTTP = b
		}
	}

	cimdCacheTTL := 1 * time.Hour
	if v := os.Getenv("CIMD_CACHE_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cimdCacheTTL = d
		}
	}

	forceDedicatedSession := true
	if v := os.Getenv("FORCE_DEDICATED_SESSION"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			forceDedicatedSession = b
		}
	}

	cookiePath := strings.TrimSpace(getEnv("COOKIE_PATH", "/"))
	if cookiePath == "" {
		cookiePath = "/"
	} else if !strings.HasPrefix(cookiePath, "/") {
		cookiePath = "/" + cookiePath
	}
	if !IsValidCookiePath(cookiePath) {
		slog.Warn("Invalid characters in COOKIE_PATH; falling back to '/'", "cookie_path", cookiePath)
		cookiePath = "/"
	}

	logLevel := slog.LevelInfo
	switch strings.ToLower(os.Getenv("LOG_LEVEL")) {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	}

	trustedProxiesRaw := getEnv("TRUSTED_PROXIES", "")
	trustedProxies := ParseTrustedProxies(trustedProxiesRaw)

	maxAccessTokenLifetime, err := ParseMaxAccessTokenLifetime(os.Getenv("MAX_ACCESS_TOKEN_LIFETIME"))
	if err != nil {
		slog.Error("Invalid MAX_ACCESS_TOKEN_LIFETIME", "error", err)
		os.Exit(1)
	}

	maxRefreshTokenLifetime, err := ParseMaxRefreshTokenLifetime(os.Getenv("MAX_REFRESH_TOKEN_LIFETIME"))
	if err != nil {
		slog.Error("Invalid MAX_REFRESH_TOKEN_LIFETIME", "error", err)
		os.Exit(1)
	}

	// Consent stays on unless it is turned off with a recognized boolean
	consentEnabled := true
	if v := os.Getenv("OAUTH_CONSENT_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			consentEnabled = b
		} else {
			slog.Warn("Invalid OAUTH_CONSENT_ENABLED; keeping the consent page enabled", "value", v)
		}
	}

	grpcReflection, _ := strconv.ParseBool(os.Getenv("GRPC_REFLECTION_ENABLED"))

	peerAllowedCIDRs, err := ParsePeerAllowedCIDRs(os.Getenv("PEER_ALLOWED_CIDRS"))
	if err != nil {
		slog.Error("Invalid PEER_ALLOWED_CIDRS", "error", err)
		os.Exit(1)
	}

	peerForwarding, err := ParsePeerForwardingEnabled(os.Getenv("PEER_FORWARDING_ENABLED"))
	if err != nil {
		slog.Error("Invalid PEER_FORWARDING_ENABLED", "error", err)
		os.Exit(1)
	}

	return &AppConfig{
		Mode:                       mode,
		BaseURL:                    baseURL,
		HTTPHost:                   httpHost,
		HTTPPort:                   httpPort,
		GRPCHost:                   grpcHost,
		GRPCPort:                   grpcPort,
		CookieSecure:               cookieSecure,
		CookiePath:                 cookiePath,
		TargetMCPURL:               targetMCPURL,
		GrafanaURL:                 grafanaURL,
		GrafanaPublicURL:           grafanaPublicURL,
		CallbackBaseURL:            callbackBaseURL,
		RedisAddr:                  redisAddr,
		RedisPassword:              redisPassword,
		RedisDB:                    redisDB,
		RedisTLSEnabled:            redisTLSEnabled,
		RedisCAPath:                redisCAPath,
		RedisCertPath:              redisCertPath,
		RedisKeyPath:               redisKeyPath,
		RedisTLSInsecureSkipVerify: redisTLSInsecureSkipVerify,
		RedisTLSServerName:         redisTLSServerName,
		MasterSecret:               masterSecret,
		SessionTTL:                 sessionTTL,
		RefreshTTL:                 time.Duration(refreshDays) * 24 * time.Hour,
		PendingAuthTTL:             time.Duration(pendingAuthMinutes) * time.Minute,
		AuthCodeTTL:                time.Duration(authCodeSeconds) * time.Second,
		RateLimitLoginRPM:          rateLimitLoginRPM,
		RateLimitTokenRPM:          rateLimitTokenRPM,
		TrustedProxies:             trustedProxies,
		TrustedProxiesRaw:          trustedProxiesRaw,
		CIMDEnforcement:            cimdEnforcement,
		ClientProtocols:            clientProtocols,
		OAuthClientsFile:           oauthClientsFile,
		CIMDAllowInsecureHTTP:      cimdAllowInsecureHTTP,
		CIMDCacheTTL:               cimdCacheTTL,
		InstanceURL:                instanceURL,
		GrafanaRotationInterval:    grafanaRotationInterval,
		ForceDedicatedSession:      forceDedicatedSession,
		LogLevel:                   logLevel,
		MaxAccessTokenLifetime:     maxAccessTokenLifetime,
		MaxRefreshTokenLifetime:    maxRefreshTokenLifetime,
		DisableConsent:             !consentEnabled,
		ExtAuthzHTTPHost:           getEnv("EXTAUTHZ_HTTP_HOST", getEnv("BIND_HOST", "")),
		ExtAuthzHTTPPort:           strings.TrimSpace(os.Getenv("EXTAUTHZ_HTTP_PORT")),
		GRPCReflectionEnabled:      grpcReflection,
		PeerAllowedCIDRs:           peerAllowedCIDRs,
		PeerForwardingEnabled:      peerForwarding,
	}
}

// ParseMaxAccessTokenLifetime parses MAX_ACCESS_TOKEN_LIFETIME, a positive Go duration; empty means
// the 24h default.
func ParseMaxAccessTokenLifetime(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return store.DefaultMaxAccessTokenLifetime, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration such as 12h or 30m", raw)
	}
	if d < time.Second {
		return 0, fmt.Errorf("%q must be at least 1s", raw)
	}
	return d, nil
}

// maxRefreshTokenLifetimeLimit is the largest MAX_REFRESH_TOKEN_LIFETIME, 10 years. It keeps the
// lifetime arithmetic far from the limits of a Go duration.
const maxRefreshTokenLifetimeLimit = 87600 * time.Hour

// ParseMaxRefreshTokenLifetime parses MAX_REFRESH_TOKEN_LIFETIME, a Go duration of at least 1s and at
// most 87600h; empty means the 720h (30 day) default.
func ParseMaxRefreshTokenLifetime(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return store.DefaultMaxRefreshTokenLifetime, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration such as 720h", raw)
	}
	if d < time.Second {
		return 0, fmt.Errorf("%q must be at least 1s", raw)
	}
	if d > maxRefreshTokenLifetimeLimit {
		return 0, fmt.Errorf("%q must be at most 87600h (10 years)", raw)
	}
	return d, nil
}

// ParsePeerForwardingEnabled parses PEER_FORWARDING_ENABLED. Empty means off. An unrecognized value is
// an error: guessing could leave forwarding on, or off, against the operator's intent.
func ParsePeerForwardingEnabled(raw string) (bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false, nil
	}
	enabled, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%q is not a boolean", raw)
	}
	return enabled, nil
}

// ParsePeerAllowedCIDRs parses PEER_ALLOWED_CIDRS. An unreadable entry is an error: ignoring it could
// leave the list empty, which means the default networks.
func ParsePeerAllowedCIDRs(raw string) ([]*net.IPNet, error) {
	var list []*net.IPNet
	for _, entry := range strings.Split(raw, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		parsed := ParseTrustedProxies(entry)
		if len(parsed) == 0 {
			return nil, fmt.Errorf("%q is not an IP address or CIDR", entry)
		}
		list = append(list, parsed...)
	}
	return list, nil
}

// ResolveClientProtocols computes the effective client protocols from the raw OAUTH_CLIENT_PROTOCOLS
// and legacy CIMD_ENFORCEMENT values. The new variable wins when set; otherwise the legacy value is
// mapped, and with neither set the default "cimd,dcr" applies. The second return value is a
// deprecation warning, empty when the legacy variable is not set.
func ResolveClientProtocols(protocolsRaw, cimdEnforcementRaw string) (clients.Protocols, string, error) {
	legacy := strings.TrimSpace(cimdEnforcementRaw)
	if protocolsRaw != "" {
		p, err := clients.ParseProtocols(protocolsRaw)
		if err != nil {
			return clients.Protocols{}, "", fmt.Errorf("OAUTH_CLIENT_PROTOCOLS: %w", err)
		}
		warning := ""
		if legacy != "" {
			warning = "CIMD_ENFORCEMENT is deprecated and ignored because OAUTH_CLIENT_PROTOCOLS is set"
		}
		return p, warning, nil
	}
	if legacy != "" {
		p := clients.ProtocolsFromCIMDEnforcement(legacy)
		return p, fmt.Sprintf("CIMD_ENFORCEMENT is deprecated; set OAUTH_CLIENT_PROTOCOLS=%s instead", p.String()), nil
	}
	p, err := clients.ParseProtocols(clients.DefaultProtocols)
	return p, "", err
}

// MasterSecretMode describes where encryption keys come from, for logging. Nothing derived from the
// secret is logged.
func (c *AppConfig) MasterSecretMode() string {
	if len(c.MasterSecret) == 0 {
		return "zero-config (client-derived)"
	}
	return "configured"
}

func getEnv(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDR blocks.
func ParseTrustedProxies(raw string) []*net.IPNet {
	var list []*net.IPNet
	if raw == "" {
		return list
	}
	parts := strings.Split(raw, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			_, ipNet, err := net.ParseCIDR(p)
			if err == nil && ipNet != nil {
				list = append(list, ipNet)
			}
		} else {
			ip := net.ParseIP(p)
			if ip != nil {
				var mask net.IPMask
				if ip.To4() != nil {
					mask = net.CIDRMask(32, 32)
				} else {
					mask = net.CIDRMask(128, 128)
				}
				list = append(list, &net.IPNet{IP: ip, Mask: mask})
			}
		}
	}
	return list
}

// IsValidCookiePath validates that a cookie path string conforms to safe URL path characters.
func IsValidCookiePath(p string) bool {
	if len(p) == 0 || len(p) > 256 {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '/' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
