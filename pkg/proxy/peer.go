package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// defaultPeerCIDRs are the networks replicas are expected to reach each other on. Peer requests carry
// the client's bearer token, so they never leave these by default.
var defaultPeerCIDRs = mustParseCIDRs(
	"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7",
)

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		nets = append(nets, n)
	}
	return nets
}

// checkPeerIP rejects link-local addresses (cloud metadata) always, and any address outside allowed.
func checkPeerIP(ip net.IP, allowed []*net.IPNet) error {
	if ip.IsLinkLocalUnicast() {
		return fmt.Errorf("peer forward to link-local address blocked: %s", ip)
	}
	for _, n := range allowed {
		if n.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("peer address %s is outside the allowed peer networks", ip)
}

// newPeerClient returns the client used to forward requests between replicas. It ignores proxy
// environment variables, follows no redirects, and dials only addresses it has checked. It has no
// overall timeout because a forwarded response may be a stream.
func newPeerClient(allowed []*net.IPNet) *http.Client {
	if len(allowed) == 0 {
		allowed = defaultPeerCIDRs
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // Prohibit redirects on peer forwarding to prevent credential leakage
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, fmt.Errorf("invalid address %q: %w", addr, err)
				}
				ips := []net.IP{net.ParseIP(host)}
				if ips[0] == nil {
					if ips, err = net.DefaultResolver.LookupIP(ctx, "ip", host); err != nil {
						return nil, fmt.Errorf("DNS lookup failed for peer host %s: %w", host, err)
					}
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("no IP addresses resolved for peer host %s", host)
				}
				for _, ip := range ips {
					if err := checkPeerIP(ip, allowed); err != nil {
						return nil, err
					}
				}
				var lastErr error
				for _, ip := range ips {
					conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
				return nil, fmt.Errorf("failed to connect to resolved IPs for %s: %w", host, lastErr)
			},
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		},
	}
}
