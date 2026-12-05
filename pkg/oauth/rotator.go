package oauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	// ErrGrafanaSessionInvalid is returned when Grafana explicitly rejects the session token (401, 403, or 3xx redirect to login).
	ErrGrafanaSessionInvalid = errors.New("grafana session expired or revoked")
)

// RotateGrafanaSession calls Grafana's POST /api/user/auth-tokens/rotate endpoint
// with the existing grafana_session cookie and returns the newly rotated session cookie value.
// If Grafana returns 200 OK without a Set-Cookie (e.g. SkipRotationTime threshold),
// it returns (currentSession, nil).
// It strictly rejects HTTP redirects (e.g. 302 to /login) to prevent session validation bypass
// and credential leakage.
func RotateGrafanaSession(ctx context.Context, grafanaURL string, currentSession string, client *http.Client) (string, error) {
	if grafanaURL == "" {
		return "", errors.New("grafanaURL must not be empty")
	}
	if currentSession == "" {
		return "", errors.New("currentSession must not be empty")
	}

	reqURL := fmt.Sprintf("%s/api/user/auth-tokens/rotate", strings.TrimRight(grafanaURL, "/"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create rotation request: %w", err)
	}

	req.Header.Set("Cookie", fmt.Sprintf("grafana_session=%s", currentSession))
	req.Header.Set("Accept", "application/json")

	// Disallow HTTP redirects to prevent credential leakage and false-positive 200 OK responses from /login
	rotClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if client != nil {
		if client.Timeout > 0 {
			rotClient.Timeout = client.Timeout
		}
		if client.Transport != nil {
			rotClient.Transport = client.Transport
		}
	}

	resp, err := rotClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to execute rotation request: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	// 3xx redirects (e.g. 302 to /login) indicate an unauthenticated/expired session in Grafana
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		return "", ErrGrafanaSessionInvalid
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("grafana rotation returned unexpected status %d", resp.StatusCode)
	}

	for _, c := range resp.Cookies() {
		if strings.EqualFold(c.Name, "grafana_session") {
			if c.MaxAge < 0 || c.Value == "" {
				return "", ErrGrafanaSessionInvalid
			}
			return c.Value, nil
		}
	}

	// Grafana returns 200 OK without Set-Cookie if SkipRotationTime was triggered; session is still valid.
	return currentSession, nil
}

// RevokeGrafanaSession calls Grafana's GET /logout endpoint with the existing session cookie,
// explicitly destroying the session upstream in Grafana's database. It returns an error for a
// transport failure and for any response other than a 2xx or a 3xx redirect, naming the status.
func RevokeGrafanaSession(ctx context.Context, grafanaURL string, currentSession string, client *http.Client) error {
	if grafanaURL == "" {
		return errors.New("grafanaURL must not be empty")
	}
	if currentSession == "" {
		return nil
	}

	reqURL := fmt.Sprintf("%s/logout", strings.TrimRight(grafanaURL, "/"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create logout request: %w", err)
	}

	req.Header.Set("Cookie", fmt.Sprintf("grafana_session=%s", currentSession))

	rotClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if client != nil {
		if client.Timeout > 0 {
			rotClient.Timeout = client.Timeout
		}
		if client.Transport != nil {
			rotClient.Transport = client.Transport
		}
	}

	resp, err := rotClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to execute logout request: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	// Grafana answers a completed logout with a redirect (to /login, or to signout_redirect_url when
	// one is configured); a 2xx is accepted as well. Any other status means Grafana did not confirm
	// the logout, so the session may still be valid upstream and the caller must be told.
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("grafana logout returned unexpected status %d", resp.StatusCode)
	}
	return nil
}
