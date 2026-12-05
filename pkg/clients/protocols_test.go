package clients_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/clients"
)

func TestParseProtocols(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    clients.Protocols
		wantErr bool
	}{
		{name: "single cimd", raw: "cimd", want: clients.Protocols{CIMD: true}},
		{name: "single dcr", raw: "dcr", want: clients.Protocols{DCR: true}},
		{name: "single unverified", raw: "unverified", want: clients.Protocols{Unverified: true}},
		{name: "default list", raw: clients.DefaultProtocols, want: clients.Protocols{CIMD: true, DCR: true}},
		{name: "all three", raw: "cimd,dcr,unverified", want: clients.Protocols{CIMD: true, DCR: true, Unverified: true}},
		{name: "whitespace and case", raw: "  CIMD , Dcr ", want: clients.Protocols{CIMD: true, DCR: true}},
		{name: "duplicates allowed", raw: "dcr,dcr,DCR", want: clients.Protocols{DCR: true}},
		{name: "empty segments skipped", raw: ",cimd,,", want: clients.Protocols{CIMD: true}},
		{name: "empty string", raw: "", wantErr: true},
		{name: "only commas", raw: " , ,", wantErr: true},
		{name: "unknown token", raw: "cimd,oauth", wantErr: true},
		{name: "legacy word required is not a protocol", raw: "required", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := clients.ParseProtocols(tc.raw)
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "cimd, dcr, unverified")
				assert.True(t, got.IsZero())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestProtocolsFromCIMDEnforcement(t *testing.T) {
	tests := []struct {
		mode string
		want clients.Protocols
	}{
		{mode: "required", want: clients.Protocols{CIMD: true}},
		{mode: "", want: clients.Protocols{CIMD: true}},
		{mode: "bogus", want: clients.Protocols{CIMD: true}},
		{mode: "permissive", want: clients.Protocols{CIMD: true, Unverified: true}},
		{mode: " Permissive ", want: clients.Protocols{CIMD: true, Unverified: true}},
		{mode: "disabled", want: clients.Protocols{Unverified: true}},
	}
	for _, tc := range tests {
		t.Run("mode="+tc.mode, func(t *testing.T) {
			assert.Equal(t, tc.want, clients.ProtocolsFromCIMDEnforcement(tc.mode))
		})
	}
}

func TestProtocols_Predicates(t *testing.T) {
	assert.True(t, clients.Protocols{}.IsZero())
	assert.False(t, clients.Protocols{DCR: true}.IsZero())

	assert.True(t, clients.Protocols{CIMD: true, DCR: true}.VerificationRequired())
	assert.False(t, clients.Protocols{CIMD: true, Unverified: true}.VerificationRequired())
}

func TestProtocols_StringStableOrder(t *testing.T) {
	p, err := clients.ParseProtocols("unverified,dcr,cimd")
	require.NoError(t, err)
	assert.Equal(t, "cimd,dcr,unverified", p.String())
	assert.Equal(t, "dcr", clients.Protocols{DCR: true}.String())
	assert.Equal(t, "cimd,unverified", clients.Protocols{CIMD: true, Unverified: true}.String())
	assert.Equal(t, "", clients.Protocols{}.String())
}
