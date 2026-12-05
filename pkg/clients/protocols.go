// Package clients defines how OAuth clients are identified (client protocols) and holds the
// operator-managed static client registry that backs stateless Dynamic Client Registration.
package clients

import (
	"fmt"
	"strings"
)

// Client protocol tokens accepted by OAUTH_CLIENT_PROTOCOLS.
const (
	// ProtocolCIMD accepts URL-shaped client_id values verified through a Client ID Metadata Document.
	ProtocolCIMD = "cimd"
	// ProtocolDCR accepts client_id values from the static registry and exposes the registration endpoint.
	ProtocolDCR = "dcr"
	// ProtocolUnverified accepts any other client_id, including an empty one, without verification.
	ProtocolUnverified = "unverified"
	// DefaultProtocols is the protocol list used when OAUTH_CLIENT_PROTOCOLS is unset.
	DefaultProtocols = ProtocolCIMD + "," + ProtocolDCR
)

// Protocols is the set of enabled client identification protocols.
type Protocols struct {
	CIMD       bool
	DCR        bool
	Unverified bool
}

// ParseProtocols parses a comma-separated protocol list. Tokens are trimmed and matched
// case-insensitively, empty segments are skipped and duplicates are allowed. An unknown token
// or a list that enables nothing returns an error.
func ParseProtocols(raw string) (Protocols, error) {
	var p Protocols
	for _, part := range strings.Split(raw, ",") {
		token := strings.ToLower(strings.TrimSpace(part))
		switch token {
		case "":
			continue
		case ProtocolCIMD:
			p.CIMD = true
		case ProtocolDCR:
			p.DCR = true
		case ProtocolUnverified:
			p.Unverified = true
		default:
			return Protocols{}, fmt.Errorf("unknown client protocol %q: valid values are %s, %s, %s",
				token, ProtocolCIMD, ProtocolDCR, ProtocolUnverified)
		}
	}
	if p.IsZero() {
		return Protocols{}, fmt.Errorf("no client protocol enabled: valid values are %s, %s, %s",
			ProtocolCIMD, ProtocolDCR, ProtocolUnverified)
	}
	return p, nil
}

// ProtocolsFromCIMDEnforcement maps the legacy CIMD_ENFORCEMENT value to a protocol set:
// "permissive" enables cimd and unverified, "disabled" enables unverified, and "required",
// an empty value or any unknown value enables cimd only.
func ProtocolsFromCIMDEnforcement(mode string) Protocols {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "permissive":
		return Protocols{CIMD: true, Unverified: true}
	case "disabled":
		return Protocols{Unverified: true}
	default:
		return Protocols{CIMD: true}
	}
}

// IsZero reports whether no protocol is enabled.
func (p Protocols) IsZero() bool {
	return !p.CIMD && !p.DCR && !p.Unverified
}

// VerificationRequired reports whether every client must be verified (unverified is not enabled).
func (p Protocols) VerificationRequired() bool {
	return !p.Unverified
}

// String renders the enabled protocols in the stable order cimd,dcr,unverified.
func (p Protocols) String() string {
	parts := make([]string, 0, 3)
	if p.CIMD {
		parts = append(parts, ProtocolCIMD)
	}
	if p.DCR {
		parts = append(parts, ProtocolDCR)
	}
	if p.Unverified {
		parts = append(parts, ProtocolUnverified)
	}
	return strings.Join(parts, ",")
}
