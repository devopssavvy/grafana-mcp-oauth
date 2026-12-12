package headers_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"grafana-mcp-oauth/pkg/headers"
)

func TestStrip(t *testing.T) {
	h := http.Header{}
	for _, name := range []string{
		"X-Grafana-URL", "x-grafana-api-key", "X-Grafana-Service-Account-Token", "X-Grafana-Id",
		"X-Access-Token", "X-Grafana-Something-New", "X-Grafana-Org-Id", "Content-Type", "Mcp-Session-Id",
	} {
		h.Set(name, "v")
	}
	h["x-grafana-url"] = []string{"non-canonical key"}

	headers.Strip(h)

	assert.Equal(t, http.Header{
		"X-Grafana-Org-Id": {"v"},
		"Content-Type":     {"v"},
		"Mcp-Session-Id":   {"v"},
	}, h)
}

func TestToRemove(t *testing.T) {
	got := headers.ToRemove([]string{"authorization", "x-grafana-org-id", "X-Grafana-Custom", "x-grafana-url"})
	assert.Equal(t, []string{
		"x-access-token", "x-grafana-api-key", "x-grafana-custom", "x-grafana-id",
		"x-grafana-service-account-token", "x-grafana-url",
	}, got)
}

func TestStripHopByHop(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "Keep-Alive, Cookie, x-forwarded-user")
	h.Add("Connection", "X-Other")
	for _, name := range []string{
		"Keep-Alive", "Cookie", "X-Forwarded-User", "X-Other", "Proxy-Connection", "Proxy-Authorization",
		"Proxy-Authenticate", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Type", "Mcp-Session-Id", "Authorization",
	} {
		h.Set(name, "v")
	}

	headers.StripHopByHop(h)

	// Authorization is end-to-end and is handled by the caller
	assert.Equal(t, http.Header{
		"Content-Type":   {"v"},
		"Mcp-Session-Id": {"v"},
		"Authorization":  {"v"},
	}, h)
}
