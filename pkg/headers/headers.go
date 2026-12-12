// Package headers defines which client-supplied request headers must never reach stock mcp-grafana.
//
// The gateway attaches the user's Grafana session to every forwarded request, so a client must not be
// able to choose where mcp-grafana sends it or which other credential it uses alongside it.
package headers

import (
	"net/http"
	"slices"
	"strings"
)

const (
	grafanaPrefix = "x-grafana-"
	// allowedOrgID selects the Grafana organization of the authenticated user; Grafana authorizes it
	// against that user's memberships, so it carries no credential and no target.
	allowedOrgID = "x-grafana-org-id"
)

// known lists the restricted headers that are removed by name, for the gateways that cannot match a
// prefix or do not report which headers a request carried.
var known = []string{
	"x-grafana-url",
	"x-grafana-api-key",
	"x-grafana-service-account-token",
	"x-grafana-id",
	"x-access-token",
}

// IsRestricted reports whether a client-supplied header must be removed before the request is forwarded:
// every X-Grafana-* header except X-Grafana-Org-Id, and X-Access-Token.
func IsRestricted(name string) bool {
	lower := strings.ToLower(name)
	if lower == allowedOrgID {
		return false
	}
	return strings.HasPrefix(lower, grafanaPrefix) || slices.Contains(known, lower)
}

// Strip removes the restricted headers from h.
func Strip(h http.Header) {
	for name := range h {
		if IsRestricted(name) {
			delete(h, name)
		}
	}
}

// ToRemove returns, in lower case, the header names a gateway must remove from a request: the known
// restricted headers plus any other restricted header among present.
func ToRemove(present []string) []string {
	remove := slices.Clone(known)
	for _, name := range present {
		lower := strings.ToLower(name)
		if IsRestricted(lower) && !slices.Contains(remove, lower) {
			remove = append(remove, lower)
		}
	}
	slices.Sort(remove)
	return remove
}

// hopByHop are the headers that apply to one connection only (RFC 9110 Section 7.6.1).
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// StripHopByHop removes the hop-by-hop headers from h, and every header the client named in its
// Connection header. A reverse proxy does this after it has set the headers it injects, so without
// doing it first a client could name an injected header in Connection and have it removed.
func StripHopByHop(h http.Header) {
	for _, value := range h.Values("Connection") {
		for name := range strings.SplitSeq(value, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHop {
		h.Del(name)
	}
}
