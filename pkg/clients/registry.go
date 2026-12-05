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
	ClientID     string
	ClientName   string
	RedirectURIs []string
}

// LoopbackPolicy reports whether the client has no explicit redirect_uris and therefore accepts
// any loopback redirect URI (any loopback host, port and path, RFC 8252 Section 7.3).
func (c *Client) LoopbackPolicy() bool {
	return len(c.RedirectURIs) == 0
}

// AllowsRedirectURI reports whether uri is an acceptable redirect target for this client.
// Explicit redirect_uris require an exact string match. The only exception is a registered
// loopback entry, which also accepts a request that differs from it in the port alone (RFC 8252
// Section 7.3): scheme and host compare case-insensitively, while the escaped path and the query
// string must be identical and userinfo is never accepted.
func (c *Client) AllowsRedirectURI(uri string) bool {
	if c.LoopbackPolicy() {
		return IsLoopbackRedirectURI(uri)
	}
	if strings.Contains(uri, "#") {
		return false
	}
	for _, allowed := range c.RedirectURIs {
		if allowed == uri {
			return true
		}
	}

	req, err := url.Parse(uri)
	if err != nil || req.User != nil || !IsLoopbackRedirectURI(uri) {
		return false
	}
	for _, allowed := range c.RedirectURIs {
		reg, err := url.Parse(allowed)
		if err != nil || reg.User != nil || !cimd.IsLoopbackHost(reg.Hostname()) {
			continue
		}
		if strings.EqualFold(reg.Scheme, req.Scheme) &&
			strings.EqualFold(reg.Hostname(), req.Hostname()) &&
			reg.EscapedPath() == req.EscapedPath() &&
			reg.RawQuery == req.RawQuery && reg.ForceQuery == req.ForceQuery {
			return true
		}
	}
	return false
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
	Clients []clientEntry `yaml:"clients"`
}

// clientEntry is the YAML shape of one registry entry. redirect_uris is kept as a raw node so an
// omitted key (loopback policy) can be told apart from an explicit empty list or null, which is
// rejected rather than silently widened to the loopback policy.
type clientEntry struct {
	ClientID     string    `yaml:"client_id"`
	ClientName   string    `yaml:"client_name"`
	RedirectURIs yaml.Node `yaml:"redirect_uris"`
}

func (e *clientEntry) toClient() (*Client, error) {
	c := &Client{ClientID: e.ClientID, ClientName: e.ClientName}
	node := &e.RedirectURIs
	if node.Kind == 0 {
		return c, nil // key omitted: loopback policy
	}
	if node.Tag == "!!null" || (node.Kind == yaml.SequenceNode && len(node.Content) == 0) {
		return nil, errors.New("redirect_uris must not be empty or null; omit the key to use the loopback policy")
	}
	if err := node.Decode(&c.RedirectURIs); err != nil {
		return nil, fmt.Errorf("redirect_uris must be a list of strings: %w", err)
	}
	return c, nil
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
		c, err := file.Clients[i].toClient()
		if err == nil {
			err = validateClient(c)
		}
		if err != nil {
			return nil, fmt.Errorf("clients[%d] (client_id %q): %w", i, file.Clients[i].ClientID, err)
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
		if u.User != nil {
			return fmt.Errorf("redirect_uri %q: userinfo is not allowed", raw)
		}
		if u.Scheme == "http" && !cimd.IsLoopbackHost(u.Hostname()) {
			return fmt.Errorf("redirect_uri %q: plain http is only allowed for loopback hosts", raw)
		}
	}
	return nil
}
