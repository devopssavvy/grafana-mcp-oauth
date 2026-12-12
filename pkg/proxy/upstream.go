package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"grafana-mcp-oauth/pkg/oauth"
)

const (
	// maxInspectedResponseBytes bounds how much of an upstream response is held in memory to recognize
	// the small error responses handled below. Larger responses are streamed through untouched.
	maxInspectedResponseBytes = 64 << 10
	initializationErrorMarker = "is invalid during session initialization"
)

var initializationBackoffs = []time.Duration{150 * time.Millisecond, 250 * time.Millisecond, 400 * time.Millisecond}

// failingReader replays a body read error after the bytes read before it.
type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// peekBody reads at most maxInspectedResponseBytes of the response and puts them back, so the response
// is still delivered in full. complete reports whether peek is the whole body.
func peekBody(resp *http.Response) (peek []byte, complete bool) {
	body := resp.Body
	peek, err := io.ReadAll(io.LimitReader(body, maxInspectedResponseBytes+1))
	var rest io.Reader = body
	if err != nil {
		rest = failingReader{err}
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(peek), rest), body}
	return peek, err == nil && len(peek) <= maxInspectedResponseBytes
}

// isSessionInitializationError reports whether body is a JSON-RPC error response saying the request
// arrived before the MCP session finished initializing, which means it was not executed. A result
// that merely quotes that phrase is not one.
func isSessionInitializationError(body []byte) bool {
	var msg struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		return false
	}
	return msg.Result == nil && msg.Error != nil && strings.Contains(msg.Error.Message, initializationErrorMarker)
}

func replaceResponse(resp, with *http.Response) {
	_ = resp.Body.Close()
	*resp = *with
}

// resend builds a copy of the forwarded request for another target.
func resend(orig *http.Request, target url.URL, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(orig.Context(), orig.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = orig.Header.Clone()
	return req, nil
}

// recoverResponse handles the upstream failures the gateway can repair for a buffered request: it may
// replace resp with the response of a retry or of the replica that owns the MCP session.
func (p *Proxy) recoverResponse(resp *http.Response, body []byte) {
	peek, complete := peekBody(resp)
	switch {
	case complete && isSessionInitializationError(peek):
		p.retryAfterInitialization(resp, body)
	case resp.StatusCode == http.StatusNotFound:
		if p.adaptTransportPath(resp, body) {
			peek, _ = peekBody(resp)
		}
		if resp.StatusCode == http.StatusNotFound && isSessionNotFound(peek) {
			p.forwardToPeer(resp, body)
		}
	}
}

// retryAfterInitialization resends the request after a short backoff, because
// notifications/initialized arrives within milliseconds.
func (p *Proxy) retryAfterInitialization(resp *http.Response, body []byte) {
	path := resp.Request.URL.Path
	p.logger.Info("Upstream MCP session is still initializing; retrying message request after brief backoff", "path", path)
	for _, backoff := range initializationBackoffs {
		select {
		case <-resp.Request.Context().Done():
			return
		case <-time.After(backoff):
		}
		req, err := resend(resp.Request, *resp.Request.URL, body)
		if err != nil {
			return
		}
		retry, err := p.upstream.RoundTrip(req)
		if err != nil {
			continue
		}
		if !isEventStream(retry) {
			if peek, complete := peekBody(retry); complete && isSessionInitializationError(peek) {
				_ = retry.Body.Close()
				continue
			}
		}
		p.logger.Info("Transparent retry succeeded: MCP session initialized", "path", path)
		replaceResponse(resp, retry)
		return
	}
}

// fallBackToSSE answers a GET on /mcp that an SSE-only upstream does not have (404) with the stream
// at /mcp/sse. Any other answer, including the 405 a Streamable HTTP server gives when it offers no
// standalone stream, reaches the client as it is, and so does the 404 when /mcp/sse is missing too.
func (p *Proxy) fallBackToSSE(resp *http.Response) {
	orig := resp.Request
	if orig == nil || orig.Method != http.MethodGet || orig.URL.Path != "/mcp" || resp.StatusCode != http.StatusNotFound {
		return
	}
	target := *orig.URL
	target.Path = "/mcp/sse"
	req, err := resend(orig, target, nil)
	if err != nil {
		return
	}
	retry, err := p.upstream.RoundTrip(req)
	if err != nil {
		return
	}
	if retry.StatusCode == http.StatusNotFound {
		_ = retry.Body.Close()
		return
	}
	p.logger.Info("The upstream has no Streamable HTTP endpoint; using its SSE stream", "status", retry.StatusCode)
	replaceResponse(resp, retry)
}

func isSessionNotFound(body []byte) bool {
	return bytes.Contains(body, []byte("session not found"))
}

// adaptTransportPath retries a 404 on the other transport's path: /mcp (Streamable HTTP) or /mcp/sse.
// It reports whether resp now holds that path's answer, which includes a "session not found": the path
// then exists and another replica may hold the session.
func (p *Proxy) adaptTransportPath(resp *http.Response, body []byte) bool {
	original := resp.Request.URL.Path
	target := *resp.Request.URL
	switch original {
	case "/mcp":
		target.Path = "/mcp/sse"
	case "/mcp/sse":
		target.Path = "/mcp"
	default:
		return false
	}
	req, err := resend(resp.Request, target, body)
	if err != nil {
		return false
	}
	retry, err := p.upstream.RoundTrip(req)
	if err != nil {
		return false
	}
	if retry.StatusCode == http.StatusNotFound {
		if peek, _ := peekBody(retry); !isSessionNotFound(peek) {
			_ = retry.Body.Close()
			return false
		}
	}
	p.logger.Info("Transparent path adaptation succeeded", "original_path", original, "adapted_path", target.Path, "status", retry.StatusCode)
	replaceResponse(resp, retry)
	return true
}

// forwardToPeer replays the request on the replica that owns its MCP session, when peer forwarding is
// enabled. Otherwise the "session not found" answer stays as it is.
func (p *Proxy) forwardToPeer(resp *http.Response, body []byte) {
	sessID := extractSessionID(resp.Request)
	ref := oauth.LogRef(sessID)
	path := resp.Request.URL.Path
	defer func() {
		if resp.StatusCode == http.StatusNotFound {
			p.logger.Warn("Upstream MCP session not found; client is using a stale session ID or server restarted",
				"session_ref", ref, "path", path)
		}
	}()

	if !p.peerForwarding || sessID == "" || resp.Request.Header.Get("X-MCP-Peer-Hop") == "true" {
		return
	}
	ctx := resp.Request.Context()
	owner, err := p.store.GetMCPSession(ctx, sessID)
	if err != nil || owner == "" || isSelf(owner, p.instanceURL) {
		return
	}
	ownerURL, err := url.Parse(owner)
	if err != nil || (ownerURL.Scheme != "http" && ownerURL.Scheme != "https") {
		return
	}
	target := *resp.Request.URL
	target.Scheme, target.Host = ownerURL.Scheme, ownerURL.Host
	req, err := resend(resp.Request, target, body)
	if err != nil {
		return
	}
	req.Header.Set("X-MCP-Peer-Hop", "true")
	// The owner authenticates the bearer token and attaches the Grafana session itself, so the cookie
	// does not cross the network between replicas.
	if cookies := withoutGrafanaSession(req.Header.Get("Cookie")); len(cookies) > 0 {
		req.Header.Set("Cookie", strings.Join(cookies, "; "))
	} else {
		req.Header.Del("Cookie")
	}
	if auth, ok := ctx.Value(requestAuthContextKey).(*requestAuth); ok {
		req.Header.Set("Authorization", "Bearer "+auth.token)
	}

	p.logger.Info("Upstream MCP session not found locally; forwarding to peer replica", "session_ref", ref, "peer", owner, "path", path)
	peerResp, err := p.peerClient.Do(req)
	if err != nil {
		var urlErr *url.Error // its message repeats the URL, whose query carries the session ID
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		p.logger.Warn("Cross-replica peer forwarding network error", "session_ref", ref, "peer", owner, "error", err)
		return
	}
	if peerResp.StatusCode == http.StatusNotFound {
		_ = peerResp.Body.Close()
		_ = p.store.DeleteMCPSession(ctx, sessID)
		p.logger.Info("Pruned dead MCP session from Redis following peer 404", "session_ref", ref, "peer", owner)
		return
	}
	p.logger.Info("Cross-replica peer forwarding succeeded", "session_ref", ref, "peer", owner, "status", peerResp.StatusCode)
	renewCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = p.store.RegisterMCPSession(renewCtx, sessID, owner, mcpSessionRouteTTL)
	cancel()
	replaceResponse(resp, peerResp)
}
