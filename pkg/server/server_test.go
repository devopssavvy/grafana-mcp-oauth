package server_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	reflectionpb "google.golang.org/grpc/reflection/grpc_reflection_v1"
	"grafana-mcp-oauth/pkg/clients"
	"grafana-mcp-oauth/pkg/config"
	"grafana-mcp-oauth/pkg/server"
	"grafana-mcp-oauth/pkg/store"
)

func testHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
	}
}

func setupTestRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return mr, rdb
}

func TestServer_InvalidMode(t *testing.T) {
	_, rdb := setupTestRedis(t)
	cfg := &config.AppConfig{
		Mode:         "unsupported",
		MasterSecret: []byte("01234567890123456789012345678901"),
	}
	_, err := server.New(server.Options{
		Config:      cfg,
		RedisClient: rdb,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid mode")
}

func TestServer_ProxyMode(t *testing.T) {
	_, rdb := setupTestRedis(t)

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	cfg := &config.AppConfig{
		Mode:         server.ModeProxy,
		BaseURL:      "http://" + httpLn.Addr().String(),
		TargetMCPURL: "http://127.0.0.1:9999",
		MasterSecret: []byte("01234567890123456789012345678901"),
		SessionTTL:   time.Hour,
		RefreshTTL:   time.Hour * 24,
	}

	srv, err := server.New(server.Options{
		Config:       cfg,
		HTTPListener: httpLn,
		RedisClient:  rdb,
	})
	require.NoError(t, err)
	assert.Equal(t, server.ModeProxy, srv.Mode())

	errChan, err := srv.Start()
	require.NoError(t, err)
	assert.Empty(t, srv.GRPCAddr(), "Proxy mode should not have gRPC listener")

	client := testHTTPClient()

	// Verify /healthz
	resp, err := client.Get("http://" + srv.HTTPAddr() + "/healthz")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "OK\n", string(body))
	_ = resp.Body.Close()

	// Verify /.well-known/oauth-protected-resource
	respDiscovery, err := client.Get("http://" + srv.HTTPAddr() + "/.well-known/oauth-protected-resource")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, respDiscovery.StatusCode)
	_ = respDiscovery.Body.Close()

	// Verify /extauthz/check is NOT handled (should return 404 or 405)
	respCheck, err := client.Get("http://" + srv.HTTPAddr() + "/extauthz/check")
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, respCheck.StatusCode)
	_ = respCheck.Body.Close()

	// Shutdown
	ctxShut, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShut()
	err = srv.Shutdown(ctxShut)
	require.NoError(t, err)

	select {
	case srvErr := <-errChan:
		t.Fatalf("Unexpected server error: %v", srvErr)
	default:
	}
}

func TestServer_ExtAuthzMode(t *testing.T) {
	_, rdb := setupTestRedis(t)

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	checkLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	cfg := &config.AppConfig{
		Mode:         server.ModeExtAuthz,
		BaseURL:      "http://" + httpLn.Addr().String(),
		MasterSecret: []byte("01234567890123456789012345678901"),
		SessionTTL:   time.Hour,
		RefreshTTL:   time.Hour * 24,
	}

	srv, err := server.New(server.Options{
		Config:           cfg,
		HTTPListener:     httpLn,
		GRPCListener:     grpcLn,
		ExtAuthzListener: checkLn,
		RedisClient:      rdb,
	})
	require.NoError(t, err)
	assert.Equal(t, server.ModeExtAuthz, srv.Mode())

	errChan, err := srv.Start()
	require.NoError(t, err)
	assert.NotEmpty(t, srv.GRPCAddr(), "ExtAuthz mode must have gRPC listener")

	client := testHTTPClient()

	// Verify /healthz
	resp, err := client.Get("http://" + srv.HTTPAddr() + "/healthz")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// /extauthz/check answers on the internal listener (401 without a token) and not on the public one
	respCheck, err := client.Get("http://" + srv.ExtAuthzHTTPAddr() + "/extauthz/check")
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, respCheck.StatusCode)
	assert.Equal(t, "nosniff", respCheck.Header.Get("X-Content-Type-Options"))
	_ = respCheck.Body.Close()
	respPublic, err := client.Get("http://" + srv.HTTPAddr() + "/extauthz/check")
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, respPublic.StatusCode)
	_ = respPublic.Body.Close()

	// Verify /mcp/auth/check is NOT registered (must return 404 to prevent session oracle exposure)
	respOracleCheck, err := client.Get("http://" + srv.HTTPAddr() + "/mcp/auth/check")
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, respOracleCheck.StatusCode)
	_ = respOracleCheck.Body.Close()

	// Shutdown
	ctxShut, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShut()
	err = srv.Shutdown(ctxShut)
	require.NoError(t, err)

	select {
	case srvErr := <-errChan:
		t.Fatalf("Unexpected server error: %v", srvErr)
	default:
	}
}

func TestServer_AllMode(t *testing.T) {
	_, rdb := setupTestRedis(t)

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	checkLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	cfg := &config.AppConfig{
		Mode:         server.ModeAll,
		BaseURL:      "http://" + httpLn.Addr().String(),
		TargetMCPURL: "http://127.0.0.1:9999",
		MasterSecret: []byte("01234567890123456789012345678901"),
		SessionTTL:   time.Hour,
		RefreshTTL:   time.Hour * 24,
	}

	srv, err := server.New(server.Options{
		Config:           cfg,
		HTTPListener:     httpLn,
		GRPCListener:     grpcLn,
		ExtAuthzListener: checkLn,
		RedisClient:      rdb,
	})
	require.NoError(t, err)
	assert.Equal(t, server.ModeAll, srv.Mode())

	errChan, err := srv.Start()
	require.NoError(t, err)
	assert.NotEmpty(t, srv.GRPCAddr(), "All mode must have gRPC listener")

	client := testHTTPClient()

	// Verify /healthz
	resp, err := client.Get("http://" + srv.HTTPAddr() + "/healthz")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// /extauthz/check answers on the internal listener (401 without a token) and not on the public one
	respCheck, err := client.Get("http://" + srv.ExtAuthzHTTPAddr() + "/extauthz/check")
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, respCheck.StatusCode)
	assert.Equal(t, "nosniff", respCheck.Header.Get("X-Content-Type-Options"))
	_ = respCheck.Body.Close()
	respPublic, err := client.Get("http://" + srv.HTTPAddr() + "/extauthz/check")
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, respPublic.StatusCode)
	_ = respPublic.Body.Close()

	// Verify /mcp/auth/health
	respAuthHealth, err := client.Get("http://" + srv.HTTPAddr() + "/mcp/auth/health")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, respAuthHealth.StatusCode)
	_ = respAuthHealth.Body.Close()

	// Shutdown
	ctxShut, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShut()
	err = srv.Shutdown(ctxShut)
	require.NoError(t, err)

	select {
	case srvErr := <-errChan:
		t.Fatalf("Unexpected server error: %v", srvErr)
	default:
	}
}

func TestServer_DefaultListenerBinding(t *testing.T) {
	_, rdb := setupTestRedis(t)

	cfg := &config.AppConfig{
		Mode:         server.ModeAll,
		HTTPPort:     "0",
		GRPCPort:     "0",
		BaseURL:      "http://localhost",
		TargetMCPURL: "http://127.0.0.1:9999",
		MasterSecret: []byte("01234567890123456789012345678901"),
		SessionTTL:   time.Hour,
		RefreshTTL:   time.Hour * 24,
	}

	// Supply nil listeners to exercise internal net.Listen socket creation
	srv, err := server.New(server.Options{
		Config:      cfg,
		RedisClient: rdb,
	})
	require.NoError(t, err)

	errChan, err := srv.Start()
	require.NoError(t, err)

	require.NotEmpty(t, srv.HTTPAddr())
	require.NotEmpty(t, srv.GRPCAddr())

	client := testHTTPClient()
	resp, err := client.Get("http://" + srv.HTTPAddr() + "/healthz")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	ctxShut, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShut()
	err = srv.Shutdown(ctxShut)
	require.NoError(t, err)

	select {
	case srvErr := <-errChan:
		t.Fatalf("Unexpected server error: %v", srvErr)
	default:
	}
}

func TestServer_ExtAuthzDefaultPortResolution(t *testing.T) {
	_, rdb := setupTestRedis(t)

	cfg := &config.AppConfig{
		Mode:         server.ModeExtAuthz,
		HTTPPort:     "", // unset HTTPPort
		MasterSecret: []byte("01234567890123456789012345678901"),
	}

	srv, err := server.New(server.Options{
		Config:      cfg,
		RedisClient: rdb,
	})
	require.NoError(t, err)
	assert.Equal(t, "8081", cfg.HTTPPort, "ExtAuthz mode must default HTTP port to 8081")
	assert.Equal(t, server.ModeExtAuthz, srv.Mode())
}

func TestServer_DefensiveSecurityHeaders(t *testing.T) {
	_, rdb := setupTestRedis(t)

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	cfg := &config.AppConfig{
		Mode:         server.ModeProxy,
		BaseURL:      "http://" + httpLn.Addr().String(),
		TargetMCPURL: "http://127.0.0.1:9999",
		MasterSecret: []byte("01234567890123456789012345678901"),
	}

	srv, err := server.New(server.Options{
		Config:       cfg,
		HTTPListener: httpLn,
		RedisClient:  rdb,
	})
	require.NoError(t, err)

	errChan, err := srv.Start()
	require.NoError(t, err)

	client := testHTTPClient()

	// 1. Check security headers on /healthz
	respHealth, err := client.Get("http://" + srv.HTTPAddr() + "/healthz")
	require.NoError(t, err)
	assert.Equal(t, "nosniff", respHealth.Header.Get("X-Content-Type-Options"))
	assert.Equal(t, "DENY", respHealth.Header.Get("X-Frame-Options"))
	assert.Equal(t, "strict-origin-when-cross-origin", respHealth.Header.Get("Referrer-Policy"))
	assert.Equal(t, "default-src 'none'; style-src 'unsafe-inline'", respHealth.Header.Get("Content-Security-Policy"))
	_ = respHealth.Body.Close()

	// 2. Check security headers on root /
	respRoot, err := client.Get("http://" + srv.HTTPAddr() + "/")
	require.NoError(t, err)
	assert.Equal(t, "nosniff", respRoot.Header.Get("X-Content-Type-Options"))
	assert.Equal(t, "DENY", respRoot.Header.Get("X-Frame-Options"))
	assert.Equal(t, "strict-origin-when-cross-origin", respRoot.Header.Get("Referrer-Policy"))
	assert.Equal(t, "default-src 'none'; style-src 'unsafe-inline'", respRoot.Header.Get("Content-Security-Policy"))
	_ = respRoot.Body.Close()

	ctxShut, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShut()
	err = srv.Shutdown(ctxShut)
	require.NoError(t, err)

	select {
	case srvErr := <-errChan:
		t.Fatalf("Unexpected server error: %v", srvErr)
	default:
	}
}

func writeClientsFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestServer_InvalidClientsFileWithDCRFailsInit(t *testing.T) {
	_, rdb := setupTestRedis(t)
	cfg := &config.AppConfig{
		Mode:             server.ModeProxy,
		TargetMCPURL:     "http://127.0.0.1:9999",
		MasterSecret:     []byte("01234567890123456789012345678901"),
		ClientProtocols:  clients.Protocols{CIMD: true, DCR: true},
		OAuthClientsFile: writeClientsFile(t, "clients:\n  - client_id: a\n    redirect_uri: https://a.example.com/cb\n"),
	}
	_, err := server.New(server.Options{Config: cfg, RedisClient: rdb})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to load OAuth client registry")

	cfg.OAuthClientsFile = filepath.Join(t.TempDir(), "missing.yaml")
	_, err = server.New(server.Options{Config: cfg, RedisClient: rdb})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to load OAuth client registry")
}

func TestServer_ClientsFileIgnoredWhenDCRDisabled(t *testing.T) {
	_, rdb := setupTestRedis(t)

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	cfg := &config.AppConfig{
		Mode:             server.ModeProxy,
		BaseURL:          "http://" + httpLn.Addr().String(),
		TargetMCPURL:     "http://127.0.0.1:9999",
		MasterSecret:     []byte("01234567890123456789012345678901"),
		SessionTTL:       time.Hour,
		RefreshTTL:       24 * time.Hour,
		ClientProtocols:  clients.Protocols{CIMD: true},
		OAuthClientsFile: writeClientsFile(t, "not: [valid"),
	}
	srv, err := server.New(server.Options{Config: cfg, HTTPListener: httpLn, RedisClient: rdb})
	require.NoError(t, err)

	_, err = srv.Start()
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	resp, err := testHTTPClient().Get("http://" + srv.HTTPAddr() + "/.well-known/oauth-authorization-server")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.NotContains(t, string(body), "registration_endpoint")
}

func TestServer_DCRWithClientsFileServesRegistration(t *testing.T) {
	_, rdb := setupTestRedis(t)

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	cfg := &config.AppConfig{
		Mode:             server.ModeProxy,
		BaseURL:          "http://" + httpLn.Addr().String(),
		TargetMCPURL:     "http://127.0.0.1:9999",
		MasterSecret:     []byte("01234567890123456789012345678901"),
		SessionTTL:       time.Hour,
		RefreshTTL:       24 * time.Hour,
		ClientProtocols:  clients.Protocols{CIMD: true, DCR: true},
		OAuthClientsFile: writeClientsFile(t, "clients:\n  - client_id: web-app\n    redirect_uris: [\"https://app.example.com/cb\"]\n"),
	}
	srv, err := server.New(server.Options{Config: cfg, HTTPListener: httpLn, RedisClient: rdb})
	require.NoError(t, err)

	_, err = srv.Start()
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	resp, err := testHTTPClient().Post("http://"+srv.HTTPAddr()+"/mcp/auth/register", "application/json",
		strings.NewReader(`{"redirect_uris":["https://app.example.com/cb"]}`))
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusCreated, resp.StatusCode, string(body))
	assert.Contains(t, string(body), `"client_id":"web-app"`)
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
}

// TestServer_EndsInadmissibleClientSession proves that server.New hands the resolved client policy
// (protocols and registry) to every request path it builds: a session whose client_id the policy does
// not admit must be ended by the proxy (/mcp) and by ext_authz (/extauthz/check), while a session of a
// registered client must pass the same check.
func TestServer_EndsInadmissibleClientSession(t *testing.T) {
	const challengeFragment = `error="invalid_token", error_description="client is no longer authorized"`
	masterSecret := []byte("01234567890123456789012345678901")
	registry := "clients:\n  - client_id: web-app\n    redirect_uris: [\"https://app.example.com/cb\"]\n"

	cases := []struct {
		mode  string
		paths []string
	}{
		{server.ModeProxy, []string{"/mcp"}},
		{server.ModeExtAuthz, []string{"/extauthz/check"}},
		{server.ModeAll, []string{"/mcp", "/extauthz/check"}},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			_, rdb := setupTestRedis(t)

			httpLn, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)

			cfg := &config.AppConfig{
				Mode:         tc.mode,
				BaseURL:      "http://" + httpLn.Addr().String(),
				TargetMCPURL: "http://127.0.0.1:9999",
				MasterSecret: masterSecret,
				SessionTTL:   time.Hour,
				RefreshTTL:   24 * time.Hour,
				// Without unverified, a non-URL client_id is admissible only through the registry.
				ClientProtocols:  clients.Protocols{CIMD: true, DCR: true},
				OAuthClientsFile: writeClientsFile(t, registry),
			}
			checkLn, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			srv, err := server.New(server.Options{
				Config:           cfg,
				HTTPListener:     httpLn,
				GRPCListener:     grpcLn,
				ExtAuthzListener: checkLn,
				RedisClient:      rdb,
			})
			require.NoError(t, err)
			_, err = srv.Start()
			require.NoError(t, err)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = srv.Shutdown(ctx)
			})

			st, err := store.NewRedisSessionStore(rdb, masterSecret)
			require.NoError(t, err)

			// send seeds a session for clientID and presents its token at path.
			send := func(t *testing.T, path, clientID string) (string, *http.Response) {
				t.Helper()
				token := "tok-" + clientID + strings.ReplaceAll(path, "/", "-")
				// A shared browser session is never logged out upstream, so no Grafana is needed.
				require.NoError(t, st.SaveSession(context.Background(), token, &store.SessionData{
					UserID:               "7",
					Username:             "alice",
					ClientID:             clientID,
					GrafanaSession:       "gs-" + token,
					AccessToken:          token,
					CreatedAt:            time.Now(),
					ExpiresAt:            time.Now().Add(time.Hour),
					SharedBrowserSession: true,
				}, time.Hour))

				addr := srv.HTTPAddr()
				if path == "/extauthz/check" {
					addr = srv.ExtAuthzHTTPAddr()
				}
				req, err := http.NewRequest(http.MethodPost, "http://"+addr+path, strings.NewReader(`{}`))
				require.NoError(t, err)
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err := testHTTPClient().Do(req)
				require.NoError(t, err)
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return token, resp
			}

			for _, path := range tc.paths {
				t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
					token, resp := send(t, path, "removed-app")
					assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
					assert.Contains(t, resp.Header.Get("WWW-Authenticate"), challengeFragment)
					_, err := st.GetSession(context.Background(), token)
					assert.ErrorIs(t, err, store.ErrSessionNotFound, "inadmissible session must be deleted")

					// The registered client is admitted (the proxy then fails upstream with 502).
					token, resp = send(t, path, "web-app")
					assert.NotEqual(t, http.StatusUnauthorized, resp.StatusCode)
					_, err = st.GetSession(context.Background(), token)
					assert.NoError(t, err, "admissible session must be kept")
				})
			}
		})
	}
}

func TestServer_InternalListenersAndReflectionAreOptIn(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		_, rdb := setupTestRedis(t)
		cfg := &config.AppConfig{
			Mode:                  server.ModeAll,
			HTTPHost:              "127.0.0.1",
			HTTPPort:              "0",
			GRPCHost:              "127.0.0.1",
			GRPCPort:              "0",
			ExtAuthzHTTPHost:      "127.0.0.1",
			TargetMCPURL:          "http://127.0.0.1:9999",
			GRPCReflectionEnabled: enabled,
		}
		if enabled {
			cfg.ExtAuthzHTTPPort = "0"
		}
		srv, err := server.New(server.Options{Config: cfg, RedisClient: rdb})
		require.NoError(t, err)
		_, err = srv.Start()
		require.NoError(t, err)

		assert.Equal(t, enabled, srv.ExtAuthzHTTPAddr() != "")

		conn, err := grpc.NewClient(srv.GRPCAddr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		stream, err := reflectionpb.NewServerReflectionClient(conn).ServerReflectionInfo(ctx)
		require.NoError(t, err)
		err = stream.Send(&reflectionpb.ServerReflectionRequest{
			MessageRequest: &reflectionpb.ServerReflectionRequest_ListServices{},
		})
		// A server that rejects the stream before the request is sent surfaces as EOF here, and its
		// status on Recv
		if !errors.Is(err, io.EOF) {
			require.NoError(t, err)
		}
		_, err = stream.Recv()
		assert.Equal(t, enabled, err == nil, "reflection enabled=%v, err=%v", enabled, err)

		cancel()
		_ = conn.Close()
		ctxShut, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
		require.NoError(t, srv.Shutdown(ctxShut))
		cancelShut()
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServer_WarnsWhenTheInternalExtAuthzListenerIsNotLoopback(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		wantWarn   bool
	}{
		{"all interfaces", "", true},
		{"unspecified IPv4", "0.0.0.0", true},
		{"loopback", "127.0.0.1", false},
		{"IPv6 loopback", "::1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.host == "::1" {
				if ln, err := net.Listen("tcp", "[::1]:0"); err != nil {
					t.Skip("IPv6 loopback is not available")
				} else {
					_ = ln.Close()
				}
			}
			_, rdb := setupTestRedis(t)
			var logs syncBuffer
			cfg := &config.AppConfig{
				Mode:             server.ModeAll,
				HTTPHost:         "127.0.0.1",
				HTTPPort:         "0",
				GRPCHost:         "127.0.0.1",
				GRPCPort:         "0",
				ExtAuthzHTTPHost: tc.host,
				ExtAuthzHTTPPort: "0",
				TargetMCPURL:     "http://127.0.0.1:9999",
			}
			srv, err := server.New(server.Options{Config: cfg, RedisClient: rdb, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			require.NoError(t, err)
			_, err = srv.Start()
			require.NoError(t, err)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = srv.Shutdown(ctx)
			})

			assert.Equal(t, tc.wantWarn, strings.Contains(logs.String(), "ext_authz listener is not bound to loopback"), logs.String())
		})
	}
}
