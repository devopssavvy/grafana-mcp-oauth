package oauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/oauth"
	"grafana-mcp-oauth/pkg/store"
)

// fakeGrafana serves the three endpoints the token lifecycle uses.
type fakeGrafana struct {
	status   atomic.Int32 // status of rotate and /api/user
	rotated  atomic.Value // cookie set by rotate; empty keeps the current one
	logouts  atomic.Int32
	onRotate atomic.Value // func()
	server   *httptest.Server
}

func newFakeGrafana(t *testing.T) *fakeGrafana {
	g := &fakeGrafana{}
	g.status.Store(http.StatusOK)
	g.rotated.Store("")
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			g.logouts.Add(1)
			return
		}
		if r.URL.Path == "/api/user/auth-tokens/rotate" {
			if hook, ok := g.onRotate.Load().(func()); ok && hook != nil {
				hook()
			}
			if cookie := g.rotated.Load().(string); cookie != "" && g.status.Load() == http.StatusOK {
				http.SetCookie(w, &http.Cookie{Name: "grafana_session", Value: cookie})
			}
		}
		if status := int(g.status.Load()); status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		_, _ = w.Write([]byte(`{"id":7,"login":"carol"}`))
	}))
	t.Cleanup(g.server.Close)
	return g
}

type tokenEnv struct {
	h       *oauth.Handler
	st      *store.RedisSessionStore
	grafana *fakeGrafana
	mr      *miniredis.Miniredis
}

func newTokenEnv(t *testing.T, mutate ...func(*oauth.Config)) *tokenEnv {
	return newTokenEnvOver(t, nil, mutate...)
}

// newTokenEnvOver builds the environment with the handler talking to wrap(store), when given.
func newTokenEnvOver(t *testing.T, wrap func(*store.RedisSessionStore) store.SessionStore, mutate ...func(*oauth.Config)) *tokenEnv {
	g := newFakeGrafana(t)
	mr := miniredis.RunT(t)
	st, err := store.NewRedisSessionStore(redis.NewClient(&redis.Options{Addr: mr.Addr()}), nil)
	require.NoError(t, err)
	cfg := oauth.Config{
		GrafanaURL:      g.server.URL,
		SessionTTL:      time.Hour,
		RefreshTTL:      24 * time.Hour,
		CIMDEnforcement: "disabled",
		DisableConsent:  true,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	st.SetMaxAccessTokenLifetime(cfg.MaxAccessTokenLifetime)
	var handlerStore store.SessionStore = st
	if wrap != nil {
		handlerStore = wrap(st)
	}
	return &tokenEnv{h: oauth.NewHandler(cfg, handlerStore), st: st, grafana: g, mr: mr}
}

type tokenResult struct {
	status int
	Error  string `json:"error"`
	oauth.TokenResponse
}

func (e *tokenEnv) post(handler http.HandlerFunc, form url.Values) tokenResult {
	req := httptest.NewRequest(http.MethodPost, "/mcp/auth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handler(w, req)
	result := tokenResult{status: w.Code}
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	return result
}

// exchangeCode redeems a fresh authorization code and returns the answer, whatever it is.
func (e *tokenEnv) exchangeCode(t *testing.T, shared bool) tokenResult {
	t.Helper()
	verifier, challenge := generateTestPKCE()
	require.NoError(t, e.st.SaveAuthCode(context.Background(), "code", &store.AuthCodeContext{
		GrafanaSession:       "grafana_session_value_1",
		UserInfo:             &store.GrafanaUser{ID: 7, Login: "carol"},
		ClientID:             "cli",
		RedirectURI:          "http://127.0.0.1/cb",
		CodeChallenge:        challenge,
		CodeChallengeMethod:  "S256",
		ExpiresAt:            time.Now().Add(time.Minute),
		SharedBrowserSession: shared,
	}, time.Minute))
	return e.post(e.h.HandleToken, url.Values{
		"grant_type": {"authorization_code"}, "code": {"code"}, "client_id": {"cli"},
		"redirect_uri": {"http://127.0.0.1/cb"}, "code_verifier": {verifier},
	})
}

// login redeems an authorization code, the way every token family starts.
func (e *tokenEnv) login(t *testing.T, shared bool) tokenResult {
	t.Helper()
	res := e.exchangeCode(t, shared)
	require.Equal(t, http.StatusOK, res.status)
	return res
}

func (e *tokenEnv) refresh(refreshToken, clientID string) tokenResult {
	return e.post(e.h.HandleToken, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {clientID}})
}

func (e *tokenEnv) usable(accessToken string) bool {
	_, err := e.st.GetSession(context.Background(), accessToken)
	return err == nil
}

func TestRefresh_RejectedRequestsDoNotConsumeTheToken(t *testing.T) {
	t.Run("client mismatch", func(t *testing.T) {
		e := newTokenEnv(t)
		first := e.login(t, false)

		res := e.refresh(first.RefreshToken, "someone-else")
		assert.Equal(t, "invalid_grant", res.Error)
		assert.Equal(t, http.StatusOK, e.refresh(first.RefreshToken, "cli").status)
	})

	t.Run("grafana unavailable", func(t *testing.T) {
		e := newTokenEnv(t)
		first := e.login(t, false)

		e.grafana.status.Store(http.StatusServiceUnavailable)
		res := e.refresh(first.RefreshToken, "cli")
		assert.Equal(t, http.StatusServiceUnavailable, res.status)
		assert.Equal(t, "temporarily_unavailable", res.Error)
		assert.True(t, e.usable(first.AccessToken))

		e.grafana.status.Store(http.StatusOK)
		assert.Equal(t, http.StatusOK, e.refresh(first.RefreshToken, "cli").status)
	})

	t.Run("grafana session dead ends the tokens", func(t *testing.T) {
		e := newTokenEnv(t)
		first := e.login(t, false)

		e.grafana.status.Store(http.StatusUnauthorized)
		assert.Equal(t, "invalid_grant", e.refresh(first.RefreshToken, "cli").Error)
		assert.False(t, e.usable(first.AccessToken))
		e.grafana.status.Store(http.StatusOK)
		assert.Equal(t, "invalid_grant", e.refresh(first.RefreshToken, "cli").Error)
	})
}

func TestRefresh_ReplacesTheAccessToken(t *testing.T) {
	e := newTokenEnv(t)
	first := e.login(t, false)
	e.grafana.rotated.Store("grafana_session_value_2")

	second := e.refresh(first.RefreshToken, "cli")
	require.Equal(t, http.StatusOK, second.status)

	assert.False(t, e.usable(first.AccessToken), "the replaced access token must stop working")
	session, err := e.st.GetSession(context.Background(), second.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, "grafana_session_value_2", session.GrafanaSession)
}

func TestRefresh_ReuseEndsTheTokenFamily(t *testing.T) {
	for _, tc := range []struct {
		name    string
		shared  bool
		logouts int32
	}{
		{"dedicated grafana session is logged out", false, 1},
		{"shared browser session is left alone", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTokenEnv(t)
			oauth.DisableRefreshReuseGraceForTest(e.h)
			first := e.login(t, tc.shared)
			second := e.refresh(first.RefreshToken, "cli")
			third := e.refresh(second.RefreshToken, "cli")
			require.Equal(t, http.StatusOK, third.status)

			assert.Equal(t, "invalid_grant", e.refresh(first.RefreshToken, "cli").Error)

			assert.False(t, e.usable(third.AccessToken))
			assert.Equal(t, "invalid_grant", e.refresh(third.RefreshToken, "cli").Error)
			assert.Equal(t, tc.logouts, e.grafana.logouts.Load())
		})
	}
}

func TestRefresh_ReuseWithinTheGraceKeepsTheFamily(t *testing.T) {
	e := newTokenEnv(t)
	first := e.login(t, false)
	second := e.refresh(first.RefreshToken, "cli")
	require.Equal(t, http.StatusOK, second.status)

	assert.Equal(t, "invalid_grant", e.refresh(first.RefreshToken, "cli").Error)
	assert.True(t, e.usable(second.AccessToken))
	assert.Equal(t, int32(0), e.grafana.logouts.Load())
}

func TestRefresh_ConcurrentUseIssuesOneSetOfTokens(t *testing.T) {
	e := newTokenEnv(t)
	first := e.login(t, false)
	e.grafana.onRotate.Store(func() { time.Sleep(150 * time.Millisecond) })

	results := make([]tokenResult, 5)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = e.refresh(first.RefreshToken, "cli")
		}()
	}
	wg.Wait()

	var issued []tokenResult
	for _, r := range results {
		if r.status == http.StatusOK {
			issued = append(issued, r)
		}
	}
	require.Len(t, issued, 1)
	assert.True(t, e.usable(issued[0].AccessToken), "losers of the race must not end the family")
	assert.Equal(t, int32(0), e.grafana.logouts.Load())
}

func TestRefresh_RevocationDuringTheExchangeWins(t *testing.T) {
	e := newTokenEnv(t)
	first := e.login(t, false)
	e.grafana.rotated.Store("grafana_session_value_2")
	e.grafana.onRotate.Store(func() {
		res := e.post(e.h.HandleRevoke, url.Values{"token": {first.AccessToken}, "client_id": {"cli"}})
		assert.Equal(t, http.StatusOK, res.status)
	})

	res := e.refresh(first.RefreshToken, "cli")
	assert.Equal(t, "invalid_grant", res.Error)
	assert.Empty(t, res.AccessToken)
	assert.False(t, e.usable(first.AccessToken))
	assert.Equal(t, int32(2), e.grafana.logouts.Load(), "both the revoked and the freshly rotated cookie are logged out")
}

func TestRevoke_ExchangedRefreshTokenEndsTheReplacementTokens(t *testing.T) {
	e := newTokenEnv(t)
	first := e.login(t, false)
	second := e.refresh(first.RefreshToken, "cli")
	require.Equal(t, http.StatusOK, second.status)

	res := e.post(e.h.HandleRevoke, url.Values{"token": {first.RefreshToken}, "client_id": {"other"}})
	assert.Equal(t, "invalid_grant", res.Error)
	assert.True(t, e.usable(second.AccessToken))

	res = e.post(e.h.HandleRevoke, url.Values{"token": {first.RefreshToken}, "client_id": {"cli"}})
	assert.Equal(t, http.StatusOK, res.status)
	assert.False(t, e.usable(second.AccessToken))
	assert.Equal(t, "invalid_grant", e.refresh(second.RefreshToken, "cli").Error)
}

func TestMaxAccessTokenLifetime(t *testing.T) {
	e := newTokenEnv(t, func(c *oauth.Config) { c.MaxAccessTokenLifetime = time.Second })
	first := e.login(t, false)
	assert.Equal(t, int64(1), first.ExpiresIn, "expires_in is bounded by the maximum lifetime")

	session, err := e.st.GetSession(context.Background(), first.AccessToken)
	require.NoError(t, err)
	assert.WithinDuration(t, session.IssuedAt.Add(time.Second), session.ExpiresAt, 10*time.Millisecond)

	// A rotation cannot extend the token
	require.NoError(t, e.st.UpdateGrafanaSession(context.Background(), first.AccessToken, "grafana_session_value_2", time.Hour))
	time.Sleep(1100 * time.Millisecond)
	assert.False(t, e.usable(first.AccessToken))

	// The refresh token still works without a new login and opens a new window
	second := e.refresh(first.RefreshToken, "cli")
	require.Equal(t, http.StatusOK, second.status)
	assert.True(t, e.usable(second.AccessToken))
}

// familyWriteFails simulates a Redis write that fails for the token family record only.
type familyWriteFails struct{ *store.RedisSessionStore }

func (familyWriteFails) SaveTokenFamily(context.Context, string, store.TokenFamily, time.Duration) error {
	return errors.New("simulated write failure")
}

func TestCodeExchange_FailsWhenTheTokenFamilyCannotBeRecorded(t *testing.T) {
	e := newTokenEnvOver(t, func(st *store.RedisSessionStore) store.SessionStore { return familyWriteFails{st} })
	verifier, challenge := generateTestPKCE()
	require.NoError(t, e.st.SaveAuthCode(context.Background(), "code", &store.AuthCodeContext{
		GrafanaSession:      "grafana_session_value_1",
		UserInfo:            &store.GrafanaUser{ID: 7, Login: "carol"},
		ClientID:            "cli",
		RedirectURI:         "http://127.0.0.1/cb",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(time.Minute),
	}, time.Minute))

	res := e.post(e.h.HandleToken, url.Values{
		"grant_type": {"authorization_code"}, "code": {"code"}, "client_id": {"cli"},
		"redirect_uri": {"http://127.0.0.1/cb"}, "code_verifier": {verifier},
	})

	// A login whose reuse detection cannot work must not hand out tokens that later break a refresh
	assert.Equal(t, http.StatusInternalServerError, res.status)
	assert.Equal(t, "server_error", res.Error)
	assert.Empty(t, res.AccessToken)
	assert.Empty(t, res.RefreshToken)

	// The code is single use even though the exchange failed
	retry := e.post(e.h.HandleToken, url.Values{
		"grant_type": {"authorization_code"}, "code": {"code"}, "client_id": {"cli"},
		"redirect_uri": {"http://127.0.0.1/cb"}, "code_verifier": {verifier},
	})
	assert.Equal(t, "invalid_grant", retry.Error)
}

// A family that is missing may have been revoked a moment ago, so a refresh must not recreate it: that
// would let tokens survive a revocation running at the same time.
func TestRefresh_AMissingTokenFamilyIsNotRecreated(t *testing.T) {
	e := newTokenEnv(t)
	first := e.login(t, false)
	session, err := e.st.GetSession(context.Background(), first.AccessToken)
	require.NoError(t, err)
	_, err = e.st.TakeTokenFamily(context.Background(), session.FamilyID)
	require.NoError(t, err)

	res := e.refresh(first.RefreshToken, "cli")

	assert.Equal(t, "invalid_grant", res.Error)
	assert.Empty(t, res.AccessToken)
	_, err = e.st.GetTokenFamily(context.Background(), session.FamilyID)
	assert.ErrorIs(t, err, store.ErrTokenFamilyNotFound)
}

// setFamilyStart rewrites the login start time recorded in a refresh session, to move the login
// closer to its maximum lifetime without waiting.
func (e *tokenEnv) setFamilyStart(t *testing.T, refreshToken string, start time.Time) {
	t.Helper()
	session, err := e.st.GetRefreshSession(context.Background(), refreshToken)
	require.NoError(t, err)
	session.FamilyStartedAt = start
	require.NoError(t, e.st.SaveRefreshTokenSession(context.Background(), refreshToken, session, time.Hour))
}

// longestTTL is the longest remaining lifetime of any key in Redis.
func (e *tokenEnv) longestTTL() time.Duration {
	var longest time.Duration
	for _, key := range e.mr.Keys() {
		longest = max(longest, e.mr.TTL(key))
	}
	return longest
}

func TestMaxRefreshTokenLifetime_BoundsTheStoredTokens(t *testing.T) {
	// The records are kept for the cap plus one access token lifetime, so a late refresh can end the login
	e := newTokenEnv(t, func(c *oauth.Config) {
		c.RefreshTTL = 48 * time.Hour
		c.MaxRefreshTokenLifetime = time.Hour
		c.MaxAccessTokenLifetime = 30 * time.Minute
	})
	first := e.login(t, false)
	session, err := e.st.GetRefreshSession(context.Background(), first.RefreshToken)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), session.FamilyStartedAt, 5*time.Second)
	assert.LessOrEqual(t, e.longestTTL(), 90*time.Minute, "the window is 48h, the cap is the smaller")
	assert.Greater(t, e.longestTTL(), time.Hour)

	second := e.refresh(first.RefreshToken, "cli")
	require.Equal(t, http.StatusOK, second.status)
	renewed, err := e.st.GetRefreshSession(context.Background(), second.RefreshToken)
	require.NoError(t, err)
	assert.True(t, session.FamilyStartedAt.Equal(renewed.FamilyStartedAt), "a refresh keeps the start of the login")
	assert.LessOrEqual(t, e.longestTTL(), 90*time.Minute)
}

func TestMaxRefreshTokenLifetime_DefaultsToThirtyDays(t *testing.T) {
	e := newTokenEnv(t, func(c *oauth.Config) { c.RefreshTTL = 90 * 24 * time.Hour })
	e.login(t, false)
	assert.LessOrEqual(t, e.longestTTL(), 31*24*time.Hour, "30 days plus the default access token lifetime")
	assert.Greater(t, e.longestTTL(), 30*24*time.Hour)
}

func TestMaxRefreshTokenLifetime_TheWindowStaysWhenItIsShorter(t *testing.T) {
	e := newTokenEnv(t, func(c *oauth.Config) { c.RefreshTTL = time.Hour; c.MaxRefreshTokenLifetime = 48 * time.Hour })
	e.login(t, false)
	assert.LessOrEqual(t, e.longestTTL(), time.Hour)
}

func TestMaxRefreshTokenLifetime_RefreshAfterTheCapEndsTheLogin(t *testing.T) {
	for _, tc := range []struct {
		name    string
		shared  bool
		logouts int32
		age     time.Duration
	}{
		{"dedicated session, past the cap", false, 1, 2*time.Hour + time.Second},
		{"dedicated session, exactly at the cap", false, 1, 2 * time.Hour},
		{"shared browser session is left alone", true, 0, 3 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTokenEnv(t, func(c *oauth.Config) { c.MaxRefreshTokenLifetime = 2 * time.Hour })
			first := e.login(t, tc.shared)
			session, err := e.st.GetSession(context.Background(), first.AccessToken)
			require.NoError(t, err)
			e.setFamilyStart(t, first.RefreshToken, time.Now().Add(-tc.age))

			res := e.refresh(first.RefreshToken, "cli")

			assert.Equal(t, http.StatusBadRequest, res.status)
			assert.Equal(t, "invalid_grant", res.Error)
			assert.Empty(t, res.AccessToken)
			assert.False(t, e.usable(first.AccessToken), "the login ends, like a revocation")
			_, err = e.st.GetTokenFamily(context.Background(), session.FamilyID)
			assert.ErrorIs(t, err, store.ErrTokenFamilyNotFound)
			assert.Equal(t, "invalid_grant", e.refresh(first.RefreshToken, "cli").Error)
			assert.Equal(t, tc.logouts, e.grafana.logouts.Load())
		})
	}
}

func TestMaxRefreshTokenLifetime_RefreshJustBeforeTheCapWorksAndKeepsTheClock(t *testing.T) {
	e := newTokenEnv(t, func(c *oauth.Config) {
		c.MaxRefreshTokenLifetime = 2 * time.Hour
		c.SessionTTL = 30 * time.Second
		c.MaxAccessTokenLifetime = 30 * time.Second
	})
	first := e.login(t, false)
	start := time.Now().Add(-2*time.Hour + time.Minute)
	e.setFamilyStart(t, first.RefreshToken, start)

	second := e.refresh(first.RefreshToken, "cli")

	require.Equal(t, http.StatusOK, second.status)
	renewed, err := e.st.GetRefreshSession(context.Background(), second.RefreshToken)
	require.NoError(t, err)
	assert.True(t, start.Equal(renewed.FamilyStartedAt))
	assert.LessOrEqual(t, e.longestTTL(), time.Minute+30*time.Second+time.Second, "the new refresh token does not outlive the cap by more than an access token lifetime")

	// A refresh after the cap ends the login, including the tokens of that last refresh
	e.setFamilyStart(t, second.RefreshToken, time.Now().Add(-3*time.Hour))
	assert.Equal(t, "invalid_grant", e.refresh(second.RefreshToken, "cli").Error)
	assert.False(t, e.usable(second.AccessToken))
}

func TestMaxRefreshTokenLifetime_LoginsFromBeforeTheUpgradeStartTheirClockAtTheFirstRefresh(t *testing.T) {
	e := newTokenEnv(t, func(c *oauth.Config) {
		c.MaxRefreshTokenLifetime = 2 * time.Hour
		c.MaxAccessTokenLifetime = 30 * time.Minute
	})
	first := e.login(t, false)
	// A login written before the setting existed: old, and without a start time
	session, err := e.st.GetRefreshSession(context.Background(), first.RefreshToken)
	require.NoError(t, err)
	session.CreatedAt = time.Now().Add(-90 * 24 * time.Hour)
	session.FamilyStartedAt = time.Time{}
	require.NoError(t, e.st.SaveRefreshTokenSession(context.Background(), first.RefreshToken, session, time.Hour))

	second := e.refresh(first.RefreshToken, "cli")

	require.Equal(t, http.StatusOK, second.status, "nothing expires at the upgrade")
	renewed, err := e.st.GetRefreshSession(context.Background(), second.RefreshToken)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), renewed.FamilyStartedAt, 5*time.Second)
	assert.LessOrEqual(t, e.longestTTL(), 2*time.Hour+30*time.Minute)

	third := e.refresh(second.RefreshToken, "cli")
	require.Equal(t, http.StatusOK, third.status)
	again, err := e.st.GetRefreshSession(context.Background(), third.RefreshToken)
	require.NoError(t, err)
	assert.True(t, renewed.FamilyStartedAt.Equal(again.FamilyStartedAt), "the clock started once")
}

func TestMaxRefreshTokenLifetime_IsIndependentOfTheAccessTokenLifetime(t *testing.T) {
	e := newTokenEnv(t, func(c *oauth.Config) {
		c.MaxRefreshTokenLifetime = time.Hour
		c.MaxAccessTokenLifetime = 24 * time.Hour
		c.SessionTTL = 24 * time.Hour
	})
	first := e.login(t, false)
	assert.Equal(t, int64(24*3600), first.ExpiresIn, "the access token keeps its own lifetime")
	e.setFamilyStart(t, first.RefreshToken, time.Now().Add(-time.Hour+time.Minute))

	second := e.refresh(first.RefreshToken, "cli")
	require.Equal(t, http.StatusOK, second.status)
	assert.Equal(t, int64(24*3600), second.ExpiresIn)
	assert.True(t, e.usable(second.AccessToken))
}

func TestMaxRefreshTokenLifetime_ReuseDetectionStillEndsTheFamily(t *testing.T) {
	e := newTokenEnv(t, func(c *oauth.Config) { c.MaxRefreshTokenLifetime = time.Hour })
	oauth.DisableRefreshReuseGraceForTest(e.h)
	first := e.login(t, false)
	second := e.refresh(first.RefreshToken, "cli")
	third := e.refresh(second.RefreshToken, "cli")
	require.Equal(t, http.StatusOK, third.status)

	assert.Equal(t, "invalid_grant", e.refresh(first.RefreshToken, "cli").Error)

	assert.False(t, e.usable(third.AccessToken))
	assert.Equal(t, "invalid_grant", e.refresh(third.RefreshToken, "cli").Error)
	assert.Equal(t, int32(1), e.grafana.logouts.Load())
}

// A login that comes back after the cap, with no backdated records, still finds its refresh token and
// has it end the login: the records are kept past the cap for exactly that.
func TestMaxRefreshTokenLifetime_ARefreshAfterTheCapFindsTheLoginAndEndsIt(t *testing.T) {
	e := newTokenEnv(t, func(c *oauth.Config) { c.MaxRefreshTokenLifetime = time.Second })
	first := e.login(t, false)
	require.True(t, e.usable(first.AccessToken))
	time.Sleep(1200 * time.Millisecond)
	e.mr.FastForward(1200 * time.Millisecond) // the TTLs of the records, which miniredis does not run down by itself

	res := e.refresh(first.RefreshToken, "cli")

	assert.Equal(t, "invalid_grant", res.Error)
	assert.False(t, e.usable(first.AccessToken), "the access token ends with the login")
	assert.Equal(t, int32(1), e.grafana.logouts.Load(), "the dedicated Grafana session is logged out")
}

// storeFaults fails chosen store calls with a generic error, as a Redis outage would.
type storeFaults struct {
	*store.RedisSessionStore
	takeFamily, getAndDeleteRefresh, saveSession, saveRefreshSession atomic.Bool
}

var errInjected = errors.New("simulated store failure")

func (s *storeFaults) TakeTokenFamily(ctx context.Context, id string) (*store.TokenFamily, error) {
	if s.takeFamily.Load() {
		return nil, errInjected
	}
	return s.RedisSessionStore.TakeTokenFamily(ctx, id)
}

func (s *storeFaults) GetAndDeleteRefreshSession(ctx context.Context, token string) (*store.SessionData, error) {
	if s.getAndDeleteRefresh.Load() {
		return nil, errInjected
	}
	return s.RedisSessionStore.GetAndDeleteRefreshSession(ctx, token)
}

func (s *storeFaults) SaveSession(ctx context.Context, token string, session *store.SessionData, ttl time.Duration) error {
	if s.saveSession.Load() {
		return errInjected
	}
	return s.RedisSessionStore.SaveSession(ctx, token, session, ttl)
}

func (s *storeFaults) SaveRefreshTokenSession(ctx context.Context, token string, session *store.SessionData, ttl time.Duration) error {
	if s.saveRefreshSession.Load() {
		return errInjected
	}
	return s.RedisSessionStore.SaveRefreshTokenSession(ctx, token, session, ttl)
}

func newFaultyEnv(t *testing.T, mutate ...func(*oauth.Config)) (*tokenEnv, *storeFaults) {
	var faults *storeFaults
	e := newTokenEnvOver(t, func(st *store.RedisSessionStore) store.SessionStore {
		faults = &storeFaults{RedisSessionStore: st}
		return faults
	}, mutate...)
	return e, faults
}

func TestMaxRefreshTokenLifetime_AStoreFailureWhileEndingTheLoginAsksForARetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fault      func(*storeFaults) *atomic.Bool
		nothingEnd bool // the failing call comes before anything is deleted
	}{
		{"the token family cannot be taken", func(f *storeFaults) *atomic.Bool { return &f.takeFamily }, true},
		{"the refresh session cannot be deleted", func(f *storeFaults) *atomic.Bool { return &f.getAndDeleteRefresh }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, faults := newFaultyEnv(t, func(c *oauth.Config) { c.MaxRefreshTokenLifetime = 2 * time.Hour })
			first := e.login(t, false)
			e.setFamilyStart(t, first.RefreshToken, time.Now().Add(-3*time.Hour))
			fault := tc.fault(faults)
			fault.Store(true)

			res := e.refresh(first.RefreshToken, "cli")

			// A final invalid_grant would make the client give up while the login is still alive
			assert.Equal(t, http.StatusServiceUnavailable, res.status)
			assert.Equal(t, "temporarily_unavailable", res.Error)
			if tc.nothingEnd {
				assert.True(t, e.usable(first.AccessToken), "nothing was ended")
				assert.Zero(t, e.grafana.logouts.Load())
			}
			_, err := e.st.GetRefreshSession(context.Background(), first.RefreshToken)
			assert.NoError(t, err, "the refresh record is intact")

			// The records are intact, so the cap is checked again once the store works
			fault.Store(false)
			res = e.refresh(first.RefreshToken, "cli")
			assert.Equal(t, http.StatusBadRequest, res.status)
			assert.Equal(t, "invalid_grant", res.Error)
			assert.False(t, e.usable(first.AccessToken))
			assert.Positive(t, e.grafana.logouts.Load())
		})
	}
}

func TestMaxRefreshTokenLifetime_TheStoredLifetimeNeverOverflows(t *testing.T) {
	// A cap near the largest duration must not wrap the arithmetic into a negative TTL, which Redis
	// would read as no expiry
	e := newTokenEnv(t, func(c *oauth.Config) { c.MaxRefreshTokenLifetime = 2562040 * time.Hour })
	for _, start := range []time.Time{time.Now(), time.Now().Add(-1000 * time.Hour), {}} {
		ttl := oauth.RefreshTokenTTLForTest(e.h, start, time.Now())
		assert.Positive(t, ttl, start)
		assert.LessOrEqual(t, ttl, 24*time.Hour)
	}
	e.login(t, false)
	for _, key := range e.mr.Keys() {
		assert.Positive(t, e.mr.TTL(key), key)
	}
}

func TestCodeExchange_AllOrNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(*storeFaults) *atomic.Bool
	}{
		{"the access session cannot be written", func(f *storeFaults) *atomic.Bool { return &f.saveSession }},
		{"the refresh session cannot be written", func(f *storeFaults) *atomic.Bool { return &f.saveRefreshSession }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, faults := newFaultyEnv(t)
			tc.fault(faults).Store(true)

			res := e.exchangeCode(t, false)

			assert.Equal(t, http.StatusInternalServerError, res.status)
			assert.Equal(t, "server_error", res.Error)
			assert.Empty(t, res.AccessToken)
			assert.Empty(t, res.RefreshToken)
			// Whatever was written before the failure is gone again: no family, no session, no code
			for _, key := range e.mr.Keys() {
				assert.True(t, strings.HasPrefix(key, "mcp:ratelimit:"), "left behind: %s", key[:min(len(key), 20)])
			}
		})
	}
}
