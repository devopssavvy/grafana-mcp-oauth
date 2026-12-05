package clients

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"

	"grafana-mcp-oauth/pkg/cimd"
)

// DefaultCLIClientID is the implicit public client shared by CLI and IDE clients that redirect to a
// loopback address. It is always present when DCR is enabled; a registry entry with the same
// client_id replaces it.
const DefaultCLIClientID = "grafana-mcp-cli"

const defaultCLIClientName = "Grafana MCP CLI"

// Client is a statically registered public OAuth client. Values are read-only after load.
type Client struct {
	ClientID     string   `yaml:"client_id"`
	ClientName   string   `yaml:"client_name"`
	RedirectURIs []string `yaml:"redirect_uris"`
}

// LoopbackPolicy reports whether the client has no explicit redirect_uris and therefore accepts
// any loopback redirect URI (any loopback host, port and path, RFC 8252 Section 7.3).
func (c *Client) LoopbackPolicy() bool {
	return len(c.RedirectURIs) == 0
}

// AllowsRedirectURI reports whether uri is an acceptable redirect target for this client.
// Explicit redirect_uris require an exact match, except that loopback entries accept any port
// for the same scheme, host and path (RFC 8252 Section 7.3).
func (c *Client) AllowsRedirectURI(uri string) bool {
	if c.LoopbackPolicy() {
		return IsLoopbackRedirectURI(uri)
	}
	return cimd.ValidateRedirectURI(&cimd.Document{RedirectURIs: c.RedirectURIs}, uri)
}

// Registry is the immutable static client registry loaded from OAUTH_CLIENTS_FILE.
type Registry struct {
	ordered []*Client          // file entries in file order
	byID    map[string]*Client // every resolvable client, including the implicit CLI client
}

// DefaultRegistry returns a registry that contains only the implicit grafana-mcp-cli client.
func DefaultRegistry() *Registry {
	r := &Registry{byID: make(map[string]*Client, 1)}
	r.byID[DefaultCLIClientID] = defaultCLIClient()
	return r
}

func defaultCLIClient() *Client {
	return &Client{ClientID: DefaultCLIClientID, ClientName: defaultCLIClientName}
}

type registryFile struct {
	Clients []Client `yaml:"clients"`
}

// ParseRegistry decodes and validates a YAML client registry. Unknown keys are rejected and an
// empty document yields a registry with only the implicit grafana-mcp-cli client.
func ParseRegistry(data []byte) (*Registry, error) {
	var file registryFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("invalid client registry YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid client registry YAML: expected a single YAML document")
	}

	r := &Registry{
		ordered: make([]*Client, 0, len(file.Clients)),
		byID:    make(map[string]*Client, len(file.Clients)+1),
	}
	for i := range file.Clients {
		c := &file.Clients[i]
		if err := validateClient(c); err != nil {
			return nil, fmt.Errorf("clients[%d] (client_id %q): %w", i, c.ClientID, err)
		}
		if _, dup := r.byID[c.ClientID]; dup {
			return nil, fmt.Errorf("clients[%d] (client_id %q): duplicate client_id", i, c.ClientID)
		}
		r.byID[c.ClientID] = c
		r.ordered = append(r.ordered, c)
	}
	if _, overridden := r.byID[DefaultCLIClientID]; !overridden {
		r.byID[DefaultCLIClientID] = defaultCLIClient()
	}
	return r, nil
}

// LoadRegistry reads and parses the registry file at path. An empty path returns DefaultRegistry().
func LoadRegistry(path string) (*Registry, error) {
	if path == "" {
		return DefaultRegistry(), nil
	}
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-supplied OAUTH_CLIENTS_FILE path, not request input
	if err != nil {
		return nil, fmt.Errorf("read client registry %q: %w", path, err)
	}
	r, err := ParseRegistry(data)
	if err != nil {
		return nil, fmt.Errorf("parse client registry %q: %w", path, err)
	}
	return r, nil
}

// Lookup returns the client registered under clientID.
func (r *Registry) Lookup(clientID string) (*Client, bool) {
	if r == nil {
		return nil, false
	}
	c, ok := r.byID[clientID]
	return c, ok
}

// Len returns the number of resolvable clients, including the implicit grafana-mcp-cli client.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.byID)
}

// MatchRegistration resolves a Dynamic Client Registration request to a registry client.
// When every requested URI is loopback, only the grafana-mcp-cli client (implicit or overridden)
// is considered. Otherwise the first file entry with explicit redirect_uris that allows every
// requested URI wins. Entries using the loopback policy, other than grafana-mcp-cli, are never
// returned.
func (r *Registry) MatchRegistration(redirectURIs []string) (*Client, bool) {
	if r == nil || len(redirectURIs) == 0 {
		return nil, false
	}

	allLoopback := true
	for _, u := range redirectURIs {
		if !IsLoopbackRedirectURI(u) {
			allLoopback = false
			break
		}
	}
	if allLoopback {
		cli, ok := r.byID[DefaultCLIClientID]
		if ok && allowsAll(cli, redirectURIs) {
			return cli, true
		}
		return nil, false
	}

	for _, c := range r.ordered {
		if c.LoopbackPolicy() {
			continue
		}
		if allowsAll(c, redirectURIs) {
			return c, true
		}
	}
	return nil, false
}

func allowsAll(c *Client, uris []string) bool {
	for _, u := range uris {
		if !c.AllowsRedirectURI(u) {
			return false
		}
	}
	return true
}

// IsLoopbackRedirectURI reports whether raw is an http or https URI without a fragment whose host
// is a loopback address (RFC 8252 Section 7.3).
func IsLoopbackRedirectURI(raw string) bool {
	if strings.Contains(raw, "#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return cimd.IsLoopbackHost(u.Hostname())
}

// ValidateRedirectURISyntax checks that raw is an absolute http or https URI with a host and
// without a fragment (RFC 6749 Section 3.1.2).
func ValidateRedirectURISyntax(raw string) error {
	if strings.Contains(raw, "#") {
		return errors.New("redirect_uri must not contain a fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("redirect_uri is not a valid URI: %w", err)
	}
	if !u.IsAbs() {
		return errors.New("redirect_uri must be an absolute URI")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("redirect_uri scheme must be http or https, got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("redirect_uri must include a host")
	}
	return nil
}

func validateClient(c *Client) error {
	if c.ClientID == "" {
		return errors.New("client_id is required")
	}
	if strings.IndexFunc(c.ClientID, unicode.IsSpace) >= 0 {
		return errors.New("client_id must not contain whitespace")
	}
	lower := strings.ToLower(c.ClientID)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return errors.New("client_id must not be URL-shaped (reserved for Client ID Metadata Documents)")
	}
	for _, raw := range c.RedirectURIs {
		if err := ValidateRedirectURISyntax(raw); err != nil {
			return fmt.Errorf("redirect_uri %q: %w", raw, err)
		}
		u, _ := url.Parse(raw) // already validated above
		if u.Scheme == "http" && !cimd.IsLoopbackHost(u.Hostname()) {
			return fmt.Errorf("redirect_uri %q: plain http is only allowed for loopback hosts", raw)
		}
	}
	return nil
}
