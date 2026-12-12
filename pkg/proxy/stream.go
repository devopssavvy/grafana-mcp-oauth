package proxy

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

const (
	// defaultStreamCheckInterval is how often an open event stream re-validates its session.
	defaultStreamCheckInterval = 30 * time.Second
	minStreamCheckWait         = 100 * time.Millisecond
	streamStoreTimeout         = 5 * time.Second
	mcpSessionRouteTTL         = 120 * time.Second
)

// requestAuth is what the response side needs to know about the authenticated request it answers.
type requestAuth struct {
	token     string
	username  string
	expiresAt time.Time
	// abort cancels the upstream request, and with it any response body still being read.
	abort context.CancelFunc
}

func isEventStream(resp *http.Response) bool {
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return err == nil && mediaType == "text/event-stream"
}

// eventStream wraps the body of an event stream. It ends the stream once the access token that opened
// it stops being valid, and records the route of a legacy SSE session announced in it.
type eventStream struct {
	io.ReadCloser
	proxy *Proxy
	auth  *requestAuth

	done      chan struct{}
	closeOnce sync.Once
	ended     atomic.Bool

	mu        sync.Mutex
	sniff     bool // still looking for the SSE endpoint event
	buf       []byte
	sessionID string
}

// watchStream monitors an event stream response for as long as it is being read.
func (p *Proxy) watchStream(resp *http.Response) {
	resp.Header.Set("X-Accel-Buffering", "no")
	if resp.Request == nil || resp.Body == nil {
		return
	}
	auth, ok := resp.Request.Context().Value(requestAuthContextKey).(*requestAuth)
	if !ok {
		return
	}
	s := &eventStream{
		ReadCloser: resp.Body,
		proxy:      p,
		auth:       auth,
		done:       make(chan struct{}),
		// Only the stream a client opens with GET announces a session endpoint.
		sniff: p.peerForwarding && resp.Request.Method == http.MethodGet,
	}
	resp.Body = s
	go s.monitor()
}

func (s *eventStream) monitor() {
	p := s.proxy
	expiresAt := s.auth.expiresAt
	for {
		wait := p.streamCheckInterval
		if !expiresAt.IsZero() {
			wait = max(min(wait, time.Until(expiresAt)), minStreamCheckWait)
		}
		select {
		case <-s.done:
			return
		case <-time.After(wait):
		}

		ctx, cancel := context.WithTimeout(context.Background(), streamStoreTimeout)
		session, err := p.store.GetSession(ctx, s.auth.token)
		cancel()
		switch {
		case err == nil:
			expiresAt = session.ExpiresAt
			p.touchActiveSession(s.auth.token, s.auth.username)
		case errors.Is(err, store.ErrSessionNotFound) || errors.Is(err, store.ErrSessionExpired),
			!expiresAt.IsZero() && time.Now().After(expiresAt):
			s.end()
			return
		default:
			// Transient network or Redis timeout; keep the stream for the next check
			p.logger.Warn("Transient store error during SSE session verification; retaining",
				"error", err,
				"username", s.auth.username,
			)
		}
		if sid := s.routedSessionID(); sid != "" {
			p.registerRoute(sid)
		}
	}
}

// end terminates the stream: the client sees it close and the upstream request is cancelled.
func (s *eventStream) end() {
	sid := s.routedSessionID()
	s.proxy.logger.Warn("Terminating active MCP SSE session: session expired or revoked",
		"session_ref", oauth.LogRef(sid),
		"username", s.auth.username,
	)
	if sid != "" {
		ctx, cancel := context.WithTimeout(context.Background(), streamStoreTimeout)
		_ = s.proxy.store.DeleteMCPSession(ctx, sid)
		cancel()
	}
	s.ended.Store(true)
	if s.auth.abort != nil {
		s.auth.abort()
	}
}

func (s *eventStream) routedSessionID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionID
}

func (s *eventStream) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	if s.ended.Load() {
		// Nothing read after the session ended is forwarded
		return 0, io.EOF
	}
	if n > 0 {
		s.findSessionEndpoint(p[:n])
	}
	return n, err
}

func (s *eventStream) findSessionEndpoint(chunk []byte) {
	s.mu.Lock()
	if !s.sniff {
		s.mu.Unlock()
		return
	}
	s.buf = append(s.buf, chunk...)
	m := sessionIDRegex.FindSubmatch(s.buf)
	if len(m) < 2 {
		if len(s.buf) > 4096 {
			s.buf = s.buf[len(s.buf)-1024:]
		}
		s.mu.Unlock()
		return
	}
	sid := string(m[1])
	s.sessionID, s.sniff, s.buf = sid, false, nil
	s.mu.Unlock()

	if s.proxy.registerRoute(sid) {
		s.proxy.logger.Info("Registered active MCP SSE session in Redis", "session_ref", oauth.LogRef(sid), "instance", s.proxy.instanceURL)
	}
}

// registerRoute records that this replica serves the MCP session, for peer forwarding. It writes
// nothing unless forwarding is enabled, because the pointer has no other use.
func (p *Proxy) registerRoute(sessionID string) bool {
	if !p.peerForwarding {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), streamStoreTimeout)
	defer cancel()
	if err := p.store.RegisterMCPSession(ctx, sessionID, p.instanceURL, mcpSessionRouteTTL); err != nil {
		p.logger.Warn("Failed to register MCP session in Redis", "session_ref", oauth.LogRef(sessionID), "error", err)
		return false
	}
	return true
}

// Close stops monitoring. The session route is not deleted here: keeping it for its TTL lets a client
// that reconnects or refreshes its token still reach the owning replica through another one. Dead
// routes expire, or are pruned when the owner answers 404.
func (s *eventStream) Close() error {
	s.closeOnce.Do(func() { close(s.done) })
	if sid := s.routedSessionID(); sid != "" {
		s.proxy.logger.Debug("SSE stream closed for MCP session (retained in Redis for TTL)", "session_ref", oauth.LogRef(sid))
	}
	return s.ReadCloser.Close()
}
