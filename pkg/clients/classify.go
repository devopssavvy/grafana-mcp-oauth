package clients

import (
	"errors"
	"strings"
)

// Kind identifies how a client_id is resolved under the enabled client protocols.
type Kind int

const (
	// KindUnverified is a client_id accepted without verification (unverified protocol).
	KindUnverified Kind = iota
	// KindCIMD is a URL-shaped client_id verified through a Client ID Metadata Document.
	KindCIMD
	// KindRegistry is a client_id found in the static registry (dcr protocol).
	KindRegistry
)

var (
	// ErrMissingClientID is returned for an empty client_id when unverified is not enabled.
	ErrMissingClientID = errors.New("client_id is required")
	// ErrUnknownClient is returned for a client_id no enabled protocol accepts.
	ErrUnknownClient = errors.New("client_id is not recognized by this authorization server")
)

// Classify resolves clientID against the enabled protocols and the static registry without any
// network access: an empty id is accepted only with unverified, a URL-shaped id goes to CIMD when
// enabled, an id in the registry goes to the registry when DCR is enabled, and any other id is
// accepted only with unverified. The returned Client is non-nil only for KindRegistry.
func Classify(p Protocols, reg *Registry, clientID string) (Kind, *Client, error) {
	if clientID == "" {
		if p.Unverified {
			return KindUnverified, nil, nil
		}
		return 0, nil, ErrMissingClientID
	}
	if p.CIMD && IsPossibleURL(clientID) {
		return KindCIMD, nil, nil
	}
	if p.DCR {
		if c, ok := reg.Lookup(clientID); ok {
			return KindRegistry, c, nil
		}
	}
	if p.Unverified {
		return KindUnverified, nil, nil
	}
	return 0, nil, ErrUnknownClient
}

// Admissible reports whether clientID is accepted under the enabled protocols and registry.
func Admissible(p Protocols, reg *Registry, clientID string) bool {
	_, _, err := Classify(p, reg, clientID)
	return err == nil
}

// IsPossibleURL reports whether clientID is URL-shaped (http or https), i.e. a CIMD candidate.
func IsPossibleURL(clientID string) bool {
	return strings.HasPrefix(clientID, "https://") || strings.HasPrefix(clientID, "http://")
}
