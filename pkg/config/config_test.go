package config_test

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/config"
)

func TestLoadFromEnv_Defaults(t *testing.T) {
	// Clear any relevant env vars
	os.Unsetenv("MODE")
	os.Unsetenv("GATEWAY_MODE")
	os.Unsetenv("PORT")
	os.Unsetenv("HTTP_PORT")
	os.Unsetenv("GRPC_PORT")
	os.Unsetenv("FORCE_DEDICATED_SESSION")
	os.Unsetenv("COOKIE_PATH")
	os.Unsetenv("OAUTH_CLIENT_PROTOCOLS")
	os.Unsetenv("OAUTH_CLIENTS_FILE")
	os.Unsetenv("CIMD_ENFORCEMENT")

	cfg := config.LoadFromEnv()
	assert.Equal(t, "proxy", cfg.Mode)
	assert.Equal(t, "8080", cfg.HTTPPort)
	assert.Equal(t, "9001", cfg.GRPCPort)
	assert.Equal(t, "http://127.0.0.1:8000", cfg.TargetMCPURL)
	assert.Equal(t, 2*time.Hour, cfg.SessionTTL)
	assert.Equal(t, 30*24*time.Hour, cfg.RefreshTTL)
	assert.Equal(t, 5*time.Minute, cfg.PendingAuthTTL)
	assert.Equal(t, 60*time.Second, cfg.AuthCodeTTL)
	assert.Nil(t, cfg.MasterSecret, "MasterSecret should be nil in zero-config mode")
	assert.Equal(t, "zero-config (client-derived)", cfg.MasterSecretMode())
	assert.False(t, cfg.RedisTLSEnabled)
	assert.Empty(t, cfg.RedisCAPath)
	assert.Empty(t, cfg.RedisCertPath)
	assert.Empty(t, cfg.RedisKeyPath)
	assert.False(t, cfg.RedisTLSInsecureSkipVerify)
	assert.Empty(t, cfg.RedisTLSServerName)
	assert.Equal(t, "required", cfg.CIMDEnforcement)
	assert.Equal(t, clients.Protocols{CIMD: true, DCR: true}, cfg.ClientProtocols)
	assert.Empty(t, cfg.OAuthClientsFile)
	assert.False(t, cfg.CIMDAllowInsecureHTTP)
	assert.Equal(t, 1*time.Hour, cfg.CIMDCacheTTL)
	assert.Equal(t, 5*time.Minute, cfg.GrafanaRotationInterval)
	assert.True(t, cfg.ForceDedicatedSession)
	assert.Equal(t, "/", cfg.CookiePath)
}

func TestLoadFromEnv_ProductionWithoutMasterSecret(t *testing.T) {
	t.Setenv("ENV", "production")
	os.Unsetenv("MCP_MASTER_SECRET")

	cfg := config.LoadFromEnv()
	assert.Nil(t, cfg.MasterSecret)
	assert.Equal(t, "zero-config (client-derived)", cfg.MasterSecretMode())
}

func TestLoadFromEnv_WithCustomMasterSecret(t *testing.T) {
	customSecret := "this-is-a-custom-configured-secret-32b!"
	t.Setenv("MCP_MASTER_SECRET", customSecret)

	cfg := config.LoadFromEnv()
	assert.Equal(t, []byte(customSecret), cfg.MasterSecret)
	assert.Equal(t, "configured", cfg.MasterSecretMode())
}

func TestLoadFromEnv_ExtAuthzModeDefaults(t *testing.T) {
	t.Setenv("MODE", "extauthz")
	os.Unsetenv("PORT")
	os.Unsetenv("HTTP_PORT")

	cfg := config.LoadFromEnv()
	assert.Equal(t, "extauthz", cfg.Mode)
	assert.Equal(t, "8081", cfg.HTTPPort)
	assert.Equal(t, "9001", cfg.GRPCPort)
}

func TestLoadFromEnv_CustomOverrides(t *testing.T) {
	t.Setenv("MODE", "ALL")
	t.Setenv("HTTP_HOST", "127.0.0.1")
	t.Setenv("PORT", "9999")
	t.Setenv("GRPC_HOST", "0.0.0.0")
	t.Setenv("GRPC_PORT", "9998")
	t.Setenv("COOKIE_SECURE", "true")
	t.Setenv("TARGET_MCP_URL", "http://mcp:8080")
	t.Setenv("PENDING_AUTH_TTL_MINUTES", "3")
	t.Setenv("AUTH_CODE_TTL_SECONDS", "30")
	t.Setenv("GRAFANA_ROTATION_INTERVAL_MINUTES", "10")

	cfg := config.LoadFromEnv()
	assert.Equal(t, "all", cfg.Mode)
	assert.Equal(t, "127.0.0.1", cfg.HTTPHost)
	assert.Equal(t, "9999", cfg.HTTPPort)
	assert.Equal(t, "0.0.0.0", cfg.GRPCHost)
	assert.Equal(t, "9998", cfg.GRPCPort)
	assert.True(t, cfg.CookieSecure)
	assert.Equal(t, "http://mcp:8080", cfg.TargetMCPURL)
	assert.Equal(t, 3*time.Minute, cfg.PendingAuthTTL)
	assert.Equal(t, 30*time.Second, cfg.AuthCodeTTL)
	assert.Equal(t, 10*time.Minute, cfg.GrafanaRotationInterval)
}

func TestLoadFromEnv_RedisTLS(t *testing.T) {
	t.Run("explicit TLS enabled", func(t *testing.T) {
		t.Setenv("REDIS_TLS_ENABLED", "true")
		t.Setenv("REDIS_CA_PATH", "/etc/ssl/ca.crt")
		t.Setenv("REDIS_CERT_PATH", "/etc/ssl/client.crt")
		t.Setenv("REDIS_KEY_PATH", "/etc/ssl/client.key")
		t.Setenv("REDIS_TLS_INSECURE_SKIP_VERIFY", "true")
		t.Setenv("REDIS_TLS_SERVER_NAME", "redis.custom.domain")

		cfg := config.LoadFromEnv()
		assert.True(t, cfg.RedisTLSEnabled)
		assert.Equal(t, "/etc/ssl/ca.crt", cfg.RedisCAPath)
		assert.Equal(t, "/etc/ssl/client.crt", cfg.RedisCertPath)
		assert.Equal(t, "/etc/ssl/client.key", cfg.RedisKeyPath)
		assert.True(t, cfg.RedisTLSInsecureSkipVerify)
		assert.Equal(t, "redis.custom.domain", cfg.RedisTLSServerName)
	})

	t.Run("auto-enable TLS if cert path is provided", func(t *testing.T) {
		os.Unsetenv("REDIS_TLS_ENABLED")
		t.Setenv("REDIS_CERT_PATH", "/certs/client.crt")

		cfg := config.LoadFromEnv()
		assert.True(t, cfg.RedisTLSEnabled)
		assert.Equal(t, "/certs/client.crt", cfg.RedisCertPath)
	})

	t.Run("auto-enable TLS if CA path is provided", func(t *testing.T) {
		os.Unsetenv("REDIS_TLS_ENABLED")
		t.Setenv("REDIS_CA_PATH", "/certs/ca.crt")

		cfg := config.LoadFromEnv()
		assert.True(t, cfg.RedisTLSEnabled)
		assert.Equal(t, "/certs/ca.crt", cfg.RedisCAPath)
	})

	t.Run("explicit TLS false overrides cert path presence", func(t *testing.T) {
		t.Setenv("REDIS_TLS_ENABLED", "false")
		t.Setenv("REDIS_CERT_PATH", "/certs/client.crt")

		cfg := config.LoadFromEnv()
		assert.False(t, cfg.RedisTLSEnabled)
		assert.Equal(t, "/certs/client.crt", cfg.RedisCertPath)
	})
}

func TestLoadFromEnv_CIMD(t *testing.T) {
	t.Run("default is required", func(t *testing.T) {
		os.Unsetenv("CIMD_ENFORCEMENT")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "required", cfg.CIMDEnforcement)
	})

	t.Run("permissive mode", func(t *testing.T) {
		t.Setenv("CIMD_ENFORCEMENT", "permissive")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "permissive", cfg.CIMDEnforcement)
	})

	t.Run("disabled mode", func(t *testing.T) {
		t.Setenv("CIMD_ENFORCEMENT", "disabled")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "disabled", cfg.CIMDEnforcement)
	})

	t.Run("invalid enforcement mode falls back to required", func(t *testing.T) {
		t.Setenv("CIMD_ENFORCEMENT", "unknown_mode")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "required", cfg.CIMDEnforcement)
	})

	t.Run("allow insecure http", func(t *testing.T) {
		t.Setenv("CIMD_ALLOW_INSECURE_HTTP", "true")
		cfg := config.LoadFromEnv()
		assert.True(t, cfg.CIMDAllowInsecureHTTP)
	})

	t.Run("custom cache ttl", func(t *testing.T) {
		t.Setenv("CIMD_CACHE_TTL", "30m")
		cfg := config.LoadFromEnv()
		assert.Equal(t, 30*time.Minute, cfg.CIMDCacheTTL)
	})
}

func TestResolveClientProtocols(t *testing.T) {
	tests := []struct {
		name        string
		protocols   string
		legacy      string
		want        clients.Protocols
		wantWarning string
		wantErr     bool
	}{
		{name: "none set uses default", want: clients.Protocols{CIMD: true, DCR: true}},
		{name: "new variable only", protocols: "dcr,unverified", want: clients.Protocols{DCR: true, Unverified: true}},
		{name: "legacy required", legacy: "required", want: clients.Protocols{CIMD: true}, wantWarning: "OAUTH_CLIENT_PROTOCOLS=cimd"},
		{name: "legacy permissive", legacy: "permissive", want: clients.Protocols{CIMD: true, Unverified: true}, wantWarning: "OAUTH_CLIENT_PROTOCOLS=cimd,unverified"},
		{name: "legacy disabled", legacy: "disabled", want: clients.Protocols{Unverified: true}, wantWarning: "OAUTH_CLIENT_PROTOCOLS=unverified"},
		{name: "legacy unknown maps to cimd", legacy: "bogus", want: clients.Protocols{CIMD: true}, wantWarning: "deprecated"},
		{name: "both set: new wins with warning", protocols: "dcr", legacy: "disabled", want: clients.Protocols{DCR: true}, wantWarning: "ignored"},
		{name: "invalid new value", protocols: "cimd,bogus", wantErr: true},
		{name: "empty list", protocols: " , ", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, warning, err := config.ResolveClientProtocols(tc.protocols, tc.legacy)
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "OAUTH_CLIENT_PROTOCOLS")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			if tc.wantWarning == "" {
				assert.Empty(t, warning)
			} else {
				assert.Contains(t, warning, tc.wantWarning)
			}
		})
	}
}

func TestLoadFromEnv_ClientProtocols(t *testing.T) {
	t.Run("legacy CIMD_ENFORCEMENT maps when new variable unset", func(t *testing.T) {
		os.Unsetenv("OAUTH_CLIENT_PROTOCOLS")
		t.Setenv("CIMD_ENFORCEMENT", "permissive")
		cfg := config.LoadFromEnv()
		assert.Equal(t, clients.Protocols{CIMD: true, Unverified: true}, cfg.ClientProtocols)
	})

	t.Run("new variable and clients file", func(t *testing.T) {
		t.Setenv("OAUTH_CLIENT_PROTOCOLS", "DCR")
		t.Setenv("OAUTH_CLIENTS_FILE", "  /etc/grafana-mcp-oauth/clients.yaml ")
		cfg := config.LoadFromEnv()
		assert.Equal(t, clients.Protocols{DCR: true}, cfg.ClientProtocols)
		assert.Equal(t, "/etc/grafana-mcp-oauth/clients.yaml", cfg.OAuthClientsFile)
	})
}

func TestParseTrustedProxies(t *testing.T) {
	t.Run("empty string returns nil", func(t *testing.T) {
		assert.Nil(t, config.ParseTrustedProxies(""))
		assert.Nil(t, config.ParseTrustedProxies("   "))
	})

	t.Run("single IPv4 single IPv6 and CIDRs", func(t *testing.T) {
		res := config.ParseTrustedProxies("192.168.1.1, 10.0.0.0/8, ::1, 2001:db8::/32")
		require.Len(t, res, 4)
		assert.True(t, res[0].Contains(net.ParseIP("192.168.1.1")))
		assert.False(t, res[0].Contains(net.ParseIP("192.168.1.2")))
		assert.True(t, res[1].Contains(net.ParseIP("10.5.1.2")))
		assert.False(t, res[1].Contains(net.ParseIP("172.16.0.1")))
		assert.True(t, res[2].Contains(net.ParseIP("::1")))
		assert.True(t, res[3].Contains(net.ParseIP("2001:db8::1234")))
	})

	t.Run("invalid entries are skipped", func(t *testing.T) {
		res := config.ParseTrustedProxies("invalid-entry, 127.0.0.1, 999.999.999.999, 10.0.0.0/8")
		require.Len(t, res, 2)
		assert.True(t, res[0].Contains(net.ParseIP("127.0.0.1")))
		assert.True(t, res[1].Contains(net.ParseIP("10.1.2.3")))
	})
}

func TestLoadFromEnv_TrustedProxies(t *testing.T) {
	t.Run("default is empty/nil", func(t *testing.T) {
		os.Unsetenv("TRUSTED_PROXIES")
		cfg := config.LoadFromEnv()
		assert.Nil(t, cfg.TrustedProxies)
		assert.Empty(t, cfg.TrustedProxiesRaw)
	})

	t.Run("loaded from environment variable", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8, 172.16.0.0/12")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "10.0.0.0/8, 172.16.0.0/12", cfg.TrustedProxiesRaw)
		require.Len(t, cfg.TrustedProxies, 2)
		assert.True(t, cfg.TrustedProxies[0].Contains(net.ParseIP("10.10.10.10")))
		assert.True(t, cfg.TrustedProxies[1].Contains(net.ParseIP("172.16.5.5")))
	})
}

func TestLoadFromEnv_ForceDedicatedSession(t *testing.T) {
	t.Run("default is true", func(t *testing.T) {
		os.Unsetenv("FORCE_DEDICATED_SESSION")
		cfg := config.LoadFromEnv()
		assert.True(t, cfg.ForceDedicatedSession)
	})

	t.Run("explicitly disabled", func(t *testing.T) {
		t.Setenv("FORCE_DEDICATED_SESSION", "false")
		cfg := config.LoadFromEnv()
		assert.False(t, cfg.ForceDedicatedSession)
	})

	t.Run("explicitly enabled", func(t *testing.T) {
		t.Setenv("FORCE_DEDICATED_SESSION", "true")
		cfg := config.LoadFromEnv()
		assert.True(t, cfg.ForceDedicatedSession)
	})
}

func TestLoadFromEnv_CookiePath(t *testing.T) {
	t.Run("default is slash", func(t *testing.T) {
		os.Unsetenv("COOKIE_PATH")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "/", cfg.CookiePath)
	})

	t.Run("custom path with leading slash", func(t *testing.T) {
		t.Setenv("COOKIE_PATH", "/grafana/")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "/grafana/", cfg.CookiePath)
	})

	t.Run("custom path missing leading slash is normalized", func(t *testing.T) {
		t.Setenv("COOKIE_PATH", "grafana/subpath")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "/grafana/subpath", cfg.CookiePath)
	})

	t.Run("invalid characters in path fallback to slash", func(t *testing.T) {
		t.Setenv("COOKIE_PATH", "/grafana; Secure; SameSite=None")
		cfg := config.LoadFromEnv()
		assert.Equal(t, "/", cfg.CookiePath)
	})
}

func TestIsValidCookiePath(t *testing.T) {
	assert.True(t, config.IsValidCookiePath("/"))
	assert.True(t, config.IsValidCookiePath("/grafana"))
	assert.True(t, config.IsValidCookiePath("/grafana/sub-path_1.0/"))
	assert.False(t, config.IsValidCookiePath(""))
	assert.False(t, config.IsValidCookiePath("/grafana; evil"))
	assert.False(t, config.IsValidCookiePath("/grafana\r\n"))
	assert.False(t, config.IsValidCookiePath("/grafana?query=1"))
}

func TestLoadFromEnv_SecuritySettings(t *testing.T) {
	cfg := config.LoadFromEnv()
	assert.Equal(t, 24*time.Hour, cfg.MaxAccessTokenLifetime)
	assert.False(t, cfg.DisableConsent, "consent is on by default")
	assert.Empty(t, cfg.ExtAuthzHTTPPort, "the HTTP ext_authz listener is off by default")
	assert.False(t, cfg.GRPCReflectionEnabled)
	assert.Empty(t, cfg.PeerAllowedCIDRs)
	assert.False(t, cfg.PeerForwardingEnabled, "peer forwarding is off by default")

	t.Setenv("MAX_ACCESS_TOKEN_LIFETIME", "90m")
	t.Setenv("OAUTH_CONSENT_ENABLED", "false")
	t.Setenv("EXTAUTHZ_HTTP_PORT", "8082")
	t.Setenv("EXTAUTHZ_HTTP_HOST", "127.0.0.1")
	t.Setenv("GRPC_REFLECTION_ENABLED", "true")
	t.Setenv("PEER_ALLOWED_CIDRS", "10.2.0.0/16, 192.0.2.7")
	t.Setenv("PEER_FORWARDING_ENABLED", "true")
	cfg = config.LoadFromEnv()
	assert.Equal(t, 90*time.Minute, cfg.MaxAccessTokenLifetime)
	assert.True(t, cfg.DisableConsent)
	assert.Equal(t, "8082", cfg.ExtAuthzHTTPPort)
	assert.Equal(t, "127.0.0.1", cfg.ExtAuthzHTTPHost)
	assert.True(t, cfg.GRPCReflectionEnabled)
	assert.Len(t, cfg.PeerAllowedCIDRs, 2)
	assert.True(t, cfg.PeerForwardingEnabled)

	t.Setenv("OAUTH_CONSENT_ENABLED", "off-please")
	assert.False(t, config.LoadFromEnv().DisableConsent, "an unrecognized value must not disable consent")
}

func TestParseSecuritySettings_RejectInvalidValues(t *testing.T) {
	for _, raw := range []string{"1d", "0", "-1h", "10ms", "forever"} {
		_, err := config.ParseMaxAccessTokenLifetime(raw)
		assert.Error(t, err, raw)
	}
	for _, raw := range []string{"30d", "0", "-1h", "500ms", "forever", "87601h", "2562040h", "99999999h"} {
		_, err := config.ParseMaxRefreshTokenLifetime(raw)
		assert.Error(t, err, raw)
	}
	for _, raw := range []string{"10.0.0.0/33", "peer.internal", "10.0.0.0/8,nope"} {
		_, err := config.ParsePeerAllowedCIDRs(raw)
		assert.Error(t, err, raw)
	}
	for _, raw := range []string{"yes please", "enabled", "2", "on"} {
		_, err := config.ParsePeerForwardingEnabled(raw)
		assert.Error(t, err, raw)
	}
}

func TestParsePeerForwardingEnabled(t *testing.T) {
	for raw, want := range map[string]bool{"": false, " ": false, "false": false, "0": false, "true": true, "TRUE": true, "1": true, " true ": true} {
		got, err := config.ParsePeerForwardingEnabled(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, want, got, raw)
	}
}

func TestParseMaxRefreshTokenLifetime(t *testing.T) {
	for raw, want := range map[string]time.Duration{"": 720 * time.Hour, " ": 720 * time.Hour, "720h": 720 * time.Hour, "2160h": 2160 * time.Hour, "87600h": 87600 * time.Hour, " 90m ": 90 * time.Minute, "1s": time.Second} {
		got, err := config.ParseMaxRefreshTokenLifetime(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, want, got, raw)
	}
}
