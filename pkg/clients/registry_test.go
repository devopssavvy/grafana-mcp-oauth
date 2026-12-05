package clients_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/clients"
)

const sampleRegistryYAML = `
clients:
  - client_id: web-app
    client_name: Web App
    redirect_uris:
      - https://app.example.com/oauth/callback
  - client_id: web-app-mirror
    redirect_uris:
      - https://app.example.com/oauth/callback
      - https://mirror.example.com/cb
  - client_id: multi-app
    redirect_uris:
      - https://a.example.com/cb
      - https://b.example.com/cb
  - client_id: named-cli
    client_name: Named CLI
  - client_id: loopback-explicit
    redirect_uris:
      - http://127.0.0.1/callback
`

func mustParse(t *testing.T, data string) *clients.Registry {
	t.Helper()
	r, err := clients.ParseRegistry([]byte(data))
	require.NoError(t, err)
	return r
}

func TestDefaultRegistry(t *testing.T) {
	r := clients.DefaultRegistry()
	assert.Equal(t, 1, r.Len())
	cli, ok := r.Lookup(clients.DefaultCLIClientID)
	require.True(t, ok)
	assert.Equal(t, "Grafana MCP CLI", cli.ClientName)
	assert.True(t, cli.LoopbackPolicy())
}

func TestParseRegistry_Valid(t *testing.T) {
	t.Run("empty file yields the implicit CLI client", func(t *testing.T) {
		for _, data := range []string{"", "   \n", "# comment only\n"} {
			r := mustParse(t, data)
			assert.Equal(t, 1, r.Len())
			_, ok := r.Lookup(clients.DefaultCLIClientID)
			assert.True(t, ok)
		}
	})

	t.Run("empty clients list", func(t *testing.T) {
		r := mustParse(t, "clients: []\n")
		assert.Equal(t, 1, r.Len())
	})

	t.Run("https entry", func(t *testing.T) {
		r := mustParse(t, "clients:\n  - client_id: web\n    redirect_uris: [\"https://app.example.com/cb\"]\n")
		c, ok := r.Lookup("web")
		require.True(t, ok)
		assert.False(t, c.LoopbackPolicy())
		assert.Equal(t, []string{"https://app.example.com/cb"}, c.RedirectURIs)
		assert.Equal(t, 2, r.Len())
	})

	t.Run("loopback-default entry", func(t *testing.T) {
		r := mustParse(t, "clients:\n  - client_id: named-cli\n    client_name: Named\n")
		c, ok := r.Lookup("named-cli")
		require.True(t, ok)
		assert.True(t, c.LoopbackPolicy())
		assert.Equal(t, "Named", c.ClientName)
	})

	t.Run("duplicate redirect URIs within one entry are tolerated", func(t *testing.T) {
		r := mustParse(t, "clients:\n  - client_id: web\n    redirect_uris: [\"https://a.example.com/cb\", \"https://a.example.com/cb\"]\n")
		_, ok := r.Lookup("web")
		assert.True(t, ok)
	})

	t.Run("override of grafana-mcp-cli without URIs", func(t *testing.T) {
		r := mustParse(t, "clients:\n  - client_id: grafana-mcp-cli\n    client_name: Custom CLI\n")
		assert.Equal(t, 1, r.Len())
		c, ok := r.Lookup(clients.DefaultCLIClientID)
		require.True(t, ok)
		assert.Equal(t, "Custom CLI", c.ClientName)
		assert.True(t, c.LoopbackPolicy())
	})

	t.Run("override of grafana-mcp-cli with URIs", func(t *testing.T) {
		r := mustParse(t, "clients:\n  - client_id: grafana-mcp-cli\n    redirect_uris: [\"http://127.0.0.1/callback\"]\n")
		c, ok := r.Lookup(clients.DefaultCLIClientID)
		require.True(t, ok)
		assert.Empty(t, c.ClientName)
		assert.False(t, c.LoopbackPolicy())
		assert.True(t, c.AllowsRedirectURI("http://127.0.0.1:4711/callback"))
		assert.False(t, c.AllowsRedirectURI("http://127.0.0.1:4711/other"))
	})
}

func TestParseRegistry_Errors(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		wantErr string
	}{
		{name: "invalid YAML", data: "clients: [\n", wantErr: "invalid client registry YAML"},
		{name: "unknown key", data: "clients:\n  - client_id: a\n    redirect_uri: https://a.example.com/cb\n", wantErr: "redirect_uri"},
		{name: "unknown top-level key", data: "client: []\n", wantErr: "invalid client registry YAML"},
		{name: "multiple documents", data: "clients: []\n---\nclients: []\n", wantErr: "single YAML document"},
		{name: "missing client_id", data: "clients:\n  - client_name: nameless\n", wantErr: "clients[0] (client_id \"\"): client_id is required"},
		{name: "duplicate client_id", data: "clients:\n  - client_id: a\n  - client_id: a\n", wantErr: "clients[1] (client_id \"a\"): duplicate client_id"},
		{name: "URL-shaped https client_id", data: "clients:\n  - client_id: https://x.example.com/c.json\n", wantErr: "URL-shaped"},
		{name: "URL-shaped http client_id", data: "clients:\n  - client_id: HTTP://x.example.com\n", wantErr: "URL-shaped"},
		{name: "whitespace client_id", data: "clients:\n  - client_id: \"my app\"\n", wantErr: "whitespace"},
		{name: "relative URI", data: "clients:\n  - client_id: a\n    redirect_uris: [\"/callback\"]\n", wantErr: "absolute"},
		{name: "fragment", data: "clients:\n  - client_id: a\n    redirect_uris: [\"https://a.example.com/cb#frag\"]\n", wantErr: "fragment"},
		{name: "trailing hash", data: "clients:\n  - client_id: a\n    redirect_uris: [\"https://a.example.com/cb#\"]\n", wantErr: "fragment"},
		{name: "custom scheme", data: "clients:\n  - client_id: a\n    redirect_uris: [\"myapp://callback\"]\n", wantErr: "scheme"},
		{name: "plain http to non-loopback", data: "clients:\n  - client_id: a\n    redirect_uris: [\"http://app.example.com/cb\"]\n", wantErr: "loopback"},
		{name: "missing host", data: "clients:\n  - client_id: a\n    redirect_uris: [\"https:///cb\"]\n", wantErr: "host"},
		{name: "explicit empty redirect_uris", data: "clients:\n  - client_id: a\n    redirect_uris: []\n", wantErr: "omit the key to use the loopback policy"},
		{name: "null redirect_uris", data: "clients:\n  - client_id: a\n    redirect_uris:\n", wantErr: "omit the key to use the loopback policy"},
		{name: "scalar redirect_uris", data: "clients:\n  - client_id: a\n    redirect_uris: https://a.example.com/cb\n", wantErr: "list of strings"},
		{name: "userinfo in redirect URI", data: "clients:\n  - client_id: a\n    redirect_uris: [\"http://user@127.0.0.1/cb\"]\n", wantErr: "userinfo"},
		{name: "second entry reports its index", data: "clients:\n  - client_id: ok\n  - client_id: bad\n    redirect_uris: [\"ftp://x\"]\n", wantErr: "clients[1] (client_id \"bad\")"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := clients.ParseRegistry([]byte(tc.data))
			require.Error(t, err)
			assert.Nil(t, r)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestClient_AllowsRedirectURI(t *testing.T) {
	r := mustParse(t, sampleRegistryYAML)

	web, _ := r.Lookup("web-app")
	assert.True(t, web.AllowsRedirectURI("https://app.example.com/oauth/callback"))
	for _, nearMiss := range []string{
		"https://app.example.com/oauth/callback/",
		"https://app.example.com/oauth/callback?x=1",
		"https://APP.example.com/oauth/callback",
		"https://app.example.com/OAuth/callback",
		"https://app.example.com:8443/oauth/callback",
		"http://app.example.com/oauth/callback",
		"https://app.example.com/oauth/callback#",
		"http://127.0.0.1:5000/oauth/callback",
	} {
		assert.False(t, web.AllowsRedirectURI(nearMiss), nearMiss)
	}

	loop, _ := r.Lookup("loopback-explicit")
	assert.True(t, loop.AllowsRedirectURI("http://127.0.0.1/callback"))
	assert.True(t, loop.AllowsRedirectURI("http://127.0.0.1:53111/callback"))
	assert.False(t, loop.AllowsRedirectURI("http://127.0.0.1:53111/other"))
	assert.False(t, loop.AllowsRedirectURI("http://localhost:53111/callback"), "loopback match keeps the host")

	named, _ := r.Lookup("named-cli")
	assert.True(t, named.AllowsRedirectURI("http://localhost:1234/anything?x=y"), "loopback policy accepts any loopback path and query")

	assert.True(t, named.AllowsRedirectURI("http://localhost:1234/anything"))
	assert.True(t, named.AllowsRedirectURI("http://[::1]:9/cb"))
	assert.True(t, named.AllowsRedirectURI("http://127.0.0.1/"))
	assert.False(t, named.AllowsRedirectURI("https://app.example.com/oauth/callback"), "loopback policy rejects https non-loopback")
	assert.False(t, named.AllowsRedirectURI("http://localhost:1234/cb#frag"))
	assert.False(t, named.AllowsRedirectURI("myapp://localhost/cb"))
}

func TestRegistry_MatchRegistration(t *testing.T) {
	r := mustParse(t, sampleRegistryYAML)

	match := func(uris ...string) string {
		c, ok := r.MatchRegistration(uris)
		if !ok {
			return ""
		}
		return c.ClientID
	}

	t.Run("first entry in file order wins", func(t *testing.T) {
		assert.Equal(t, "web-app", match("https://app.example.com/oauth/callback"))
		assert.Equal(t, "web-app-mirror", match("https://mirror.example.com/cb"))
	})

	t.Run("all requested URIs must be allowed by the same entry", func(t *testing.T) {
		assert.Equal(t, "web-app-mirror", match("https://app.example.com/oauth/callback", "https://mirror.example.com/cb"))
		assert.Equal(t, "multi-app", match("https://a.example.com/cb", "https://b.example.com/cb"))
		assert.Equal(t, "", match("https://a.example.com/cb", "https://mirror.example.com/cb"))
	})

	t.Run("unknown URI does not match", func(t *testing.T) {
		assert.Equal(t, "", match("https://evil.example.com/cb"))
	})

	t.Run("mixed loopback and https is rejected without a covering entry", func(t *testing.T) {
		assert.Equal(t, "", match("http://127.0.0.1:5000/callback", "https://app.example.com/oauth/callback"))
	})

	t.Run("loopback-only requests resolve to the CLI client", func(t *testing.T) {
		assert.Equal(t, clients.DefaultCLIClientID, match("http://127.0.0.1:5000/callback"))
		assert.Equal(t, clients.DefaultCLIClientID, match("http://localhost:6000/cb", "http://[::1]:7000/x"))
		// loopback-explicit allows this URI too, but loopback-only requests only consider grafana-mcp-cli
		assert.Equal(t, clients.DefaultCLIClientID, match("http://127.0.0.1/callback"))
	})

	t.Run("loopback-policy entries are never returned", func(t *testing.T) {
		only := mustParse(t, "clients:\n  - client_id: named-cli\n")
		c, ok := only.MatchRegistration([]string{"http://127.0.0.1:5000/cb"})
		require.True(t, ok)
		assert.Equal(t, clients.DefaultCLIClientID, c.ClientID)
	})

	t.Run("CLI override with only https URIs rejects loopback", func(t *testing.T) {
		ov := mustParse(t, "clients:\n  - client_id: grafana-mcp-cli\n    redirect_uris: [\"https://cli.example.com/cb\"]\n")
		_, ok := ov.MatchRegistration([]string{"http://127.0.0.1:5000/cb"})
		assert.False(t, ok)
		c, ok := ov.MatchRegistration([]string{"https://cli.example.com/cb"})
		require.True(t, ok)
		assert.Equal(t, clients.DefaultCLIClientID, c.ClientID)
	})

	t.Run("empty input does not match", func(t *testing.T) {
		_, ok := r.MatchRegistration(nil)
		assert.False(t, ok)
		_, ok = r.MatchRegistration([]string{})
		assert.False(t, ok)
	})
}

func TestIsLoopbackRedirectURI(t *testing.T) {
	for _, ok := range []string{"http://localhost/cb", "http://127.0.0.1:8080/cb", "https://localhost:3000/", "http://[::1]:1/x", "http://127.0.0.2/cb"} {
		assert.True(t, clients.IsLoopbackRedirectURI(ok), ok)
	}
	for _, bad := range []string{"", "https://example.com/cb", "http://localhost/cb#x", "http://localhost/cb#", "ftp://localhost/cb", "http://localhost.evil.com/cb", "::not a url"} {
		assert.False(t, clients.IsLoopbackRedirectURI(bad), bad)
	}
}

func TestValidateRedirectURISyntax(t *testing.T) {
	assert.NoError(t, clients.ValidateRedirectURISyntax("https://app.example.com/cb?x=1"))
	assert.NoError(t, clients.ValidateRedirectURISyntax("http://example.com/cb"), "syntax check does not apply the loopback rule")
	for _, bad := range []string{"", "/cb", "app.example.com/cb", "https://a.example.com/cb#f", "https://a.example.com/cb#", "javascript://x/alert", "https:///cb", "https://%zz"} {
		assert.Error(t, clients.ValidateRedirectURISyntax(bad), bad)
	}
}

func TestLoadRegistry(t *testing.T) {
	t.Run("empty path returns the default registry", func(t *testing.T) {
		r, err := clients.LoadRegistry("")
		require.NoError(t, err)
		assert.Equal(t, 1, r.Len())
	})

	t.Run("missing file is an error", func(t *testing.T) {
		_, err := clients.LoadRegistry(filepath.Join(t.TempDir(), "missing.yaml"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "read client registry")
	})

	t.Run("file from temp dir", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "clients.yaml")
		require.NoError(t, os.WriteFile(path, []byte(sampleRegistryYAML), 0o600))
		r, err := clients.LoadRegistry(path)
		require.NoError(t, err)
		assert.Equal(t, 6, r.Len())
		_, ok := r.Lookup("web-app")
		assert.True(t, ok)
	})

	t.Run("invalid file content is an error", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "clients.yaml")
		require.NoError(t, os.WriteFile(path, []byte("clients:\n  - client_id: \"\"\n"), 0o600))
		_, err := clients.LoadRegistry(path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "parse client registry")
	})
}

func TestClient_AllowsRedirectURI_ExplicitLoopbackIsStrict(t *testing.T) {
	r := mustParse(t, `
clients:
  - client_id: loopback-strict
    redirect_uris:
      - http://127.0.0.1/cb
      - http://[::1]/cb?mode=ide
`)
	c, ok := r.Lookup("loopback-strict")
	require.True(t, ok)

	allowed := []string{
		"http://127.0.0.1/cb",
		"http://127.0.0.1:9999/cb",
		"http://[::1]:4711/cb?mode=ide",
		"HTTP://127.0.0.1:9999/cb",
	}
	for _, uri := range allowed {
		assert.True(t, c.AllowsRedirectURI(uri), "port variation must be allowed: %s", uri)
	}

	rejected := map[string]string{
		"http://127.0.0.1:9999/cb?x=y":           "query added",
		"http://127.0.0.1:9999/cb?":              "empty query marker is not the registered query",
		"http://[::1]:4711/cb":                   "registered query dropped",
		"http://[::1]:4711/cb?mode=other":        "query changed",
		"http://u@127.0.0.1:9999/cb":             "userinfo",
		"http://u:p@127.0.0.1/cb":                "userinfo with password",
		"http://127.0.0.1:9999/cb/":              "trailing slash",
		"http://127.0.0.1:9999/other":            "path mismatch",
		"http://127.0.0.1:9999/CB":               "path case",
		"http://127.0.0.1:9999/c%62":             "escaped path",
		"http://127.0.0.1:9999/":                 "root path",
		"http://localhost:9999/cb":               "host mismatch",
		"https://127.0.0.1:9999/cb":              "scheme mismatch",
		"http://127.0.0.1:9999/cb#frag":          "fragment",
		"http://evil.example.com\\@127.0.0.1/cb": "backslash userinfo",
	}
	for uri, reason := range rejected {
		assert.False(t, c.AllowsRedirectURI(uri), "%s must be rejected: %s", uri, reason)
	}
}
