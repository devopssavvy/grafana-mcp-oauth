package clients_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/clients"
)

const classifyRegistryYAML = `
clients:
  - client_id: web-app
    redirect_uris:
      - https://app.example.com/oauth/callback
`

const classifyCIMDID = "https://client.example.com/oauth/client.json"

func TestClassify(t *testing.T) {
	reg, err := clients.ParseRegistry([]byte(classifyRegistryYAML))
	require.NoError(t, err)

	all := clients.Protocols{CIMD: true, DCR: true, Unverified: true}
	verified := clients.Protocols{CIMD: true, DCR: true}

	tests := []struct {
		name      string
		protocols clients.Protocols
		reg       *clients.Registry
		clientID  string
		wantKind  clients.Kind
		wantErr   error
	}{
		{"empty id accepted with unverified", all, reg, "", clients.KindUnverified, nil},
		{"empty id rejected without unverified", verified, reg, "", 0, clients.ErrMissingClientID},
		{"URL-shaped id resolves to CIMD", verified, reg, classifyCIMDID, clients.KindCIMD, nil},
		{"http URL-shaped id resolves to CIMD", verified, reg, "http://127.0.0.1:9/client.json", clients.KindCIMD, nil},
		{"URL-shaped id without CIMD falls back to unverified", clients.Protocols{DCR: true, Unverified: true}, reg, classifyCIMDID, clients.KindUnverified, nil},
		{"URL-shaped id rejected without CIMD and unverified", clients.Protocols{DCR: true}, reg, classifyCIMDID, 0, clients.ErrUnknownClient},
		{"registry id resolves to registry", verified, reg, "web-app", clients.KindRegistry, nil},
		{"implicit CLI client resolves to registry", verified, clients.DefaultRegistry(), clients.DefaultCLIClientID, clients.KindRegistry, nil},
		{"registry id rejected when DCR is disabled", clients.Protocols{CIMD: true}, reg, "web-app", 0, clients.ErrUnknownClient},
		{"registry id falls back to unverified when DCR is disabled", clients.Protocols{CIMD: true, Unverified: true}, reg, "web-app", clients.KindUnverified, nil},
		{"unknown id rejected without unverified", verified, reg, "removed-app", 0, clients.ErrUnknownClient},
		{"unknown id accepted with unverified", all, reg, "removed-app", clients.KindUnverified, nil},
		{"nil registry rejects registry lookups", clients.Protocols{DCR: true}, nil, "web-app", 0, clients.ErrUnknownClient},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, c, err := clients.Classify(tc.protocols, tc.reg, tc.clientID)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, c)
				assert.False(t, clients.Admissible(tc.protocols, tc.reg, tc.clientID))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantKind, kind)
			assert.Equal(t, tc.wantKind == clients.KindRegistry, c != nil, "a client is returned only for registry ids")
			if c != nil {
				assert.Equal(t, tc.clientID, c.ClientID)
			}
			assert.True(t, clients.Admissible(tc.protocols, tc.reg, tc.clientID))
		})
	}
}

func TestIsPossibleURL(t *testing.T) {
	assert.True(t, clients.IsPossibleURL("https://client.example.com/c.json"))
	assert.True(t, clients.IsPossibleURL("http://127.0.0.1/c.json"))
	assert.False(t, clients.IsPossibleURL("web-app"))
	assert.False(t, clients.IsPossibleURL("ftp://client.example.com"))
	assert.False(t, clients.IsPossibleURL(""))
}

// BenchmarkAdmissible measures the admission check run on every authenticated proxy and ext_authz
// request, for the client_id shapes a stored session can carry.
func BenchmarkAdmissible(b *testing.B) {
	reg, err := clients.ParseRegistry([]byte(classifyRegistryYAML))
	require.NoError(b, err)
	p := clients.Protocols{CIMD: true, DCR: true}

	cases := []struct {
		name     string
		clientID string
		want     bool
	}{
		{"registry_hit", "web-app", true},
		{"cimd_url", classifyCIMDID, true},
		{"unknown", "removed-app", false},
		{"empty", "", false},
	}
	for _, bc := range cases {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if clients.Admissible(p, reg, bc.clientID) != bc.want {
					b.Fatalf("Admissible(%q) != %v", bc.clientID, bc.want)
				}
			}
		})
	}
}
