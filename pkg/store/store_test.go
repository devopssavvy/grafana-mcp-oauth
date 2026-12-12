package store_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"grafana-mcp-oauth/pkg/store"
)

func setupTestStore(t *testing.T) (*store.RedisSessionStore, *miniredis.Miniredis) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	secret := []byte("master-secret-key-at-least-32-bytes-long!")
	st, err := store.NewRedisSessionStore(rdb, secret)
	require.NoError(t, err)
	return st, mr
}

func TestStore_SaveAndGetSession(t *testing.T) {
	ctx := context.Background()
	st, mr := setupTestStore(t)

	token := "mcp_at_1234567890abcdef"
	sessionData := &store.SessionData{
		UserID:         "user_01",
		Username:       "alice",
		Email:          "alice@example.com",
		GrafanaSession: "grafana_sess_xyz987654321",
		RefreshToken:   "idp_rt_0001",
		UserClaims: map[string]interface{}{
			"role":   "admin",
			"org_id": float64(1),
		},
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(1 * time.Hour),
	}

	err := st.SaveSession(ctx, token, sessionData, 1*time.Hour)
	require.NoError(t, err)

	// Verify Zero-Knowledge in raw Redis
	keys := mr.Keys()
	require.Len(t, keys, 1)
	redisKey := keys[0]

	// Key should be prefixed with "mcp:session:" followed by 128-char hex (HMAC-SHA3-512)
	assert.True(t, strings.HasPrefix(redisKey, "mcp:session:"))
	assert.False(t, strings.Contains(redisKey, token), "Raw token must not appear in Redis key")

	// Raw value in Redis must be ciphertext (not containing plaintext session)
	rawBytes, err := mr.Get(redisKey)
	require.NoError(t, err)
	assert.False(t, strings.Contains(rawBytes, "grafana_sess_xyz987654321"), "Raw session must be encrypted in Redis")
	assert.False(t, strings.Contains(rawBytes, "alice@example.com"), "User PII must be encrypted in Redis")

	// Decrypt and retrieve via store
	retrieved, err := st.GetSession(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, sessionData.UserID, retrieved.UserID)
	assert.Equal(t, sessionData.Username, retrieved.Username)
	assert.Equal(t, sessionData.GrafanaSession, retrieved.GrafanaSession)
	assert.Equal(t, sessionData.RefreshToken, retrieved.RefreshToken)
	assert.Equal(t, "admin", retrieved.UserClaims["role"])
}

func TestStore_SessionExpired(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	token := "mcp_at_expired_token"
	sessionData := &store.SessionData{
		UserID:         "user_02",
		GrafanaSession: "sess_expired",
		ExpiresAt:      time.Now().Add(-10 * time.Minute), // Already expired
	}

	err := st.SaveSession(ctx, token, sessionData, 1*time.Hour)
	require.NoError(t, err)

	_, err = st.GetSession(ctx, token)
	assert.ErrorIs(t, err, store.ErrSessionExpired)
}

func TestStore_SessionNotFoundAndDelete(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	token := "mcp_at_nonexistent"
	_, err := st.GetSession(ctx, token)
	assert.ErrorIs(t, err, store.ErrSessionNotFound)

	// Save and then delete
	sessionData := &store.SessionData{
		UserID:         "user_03",
		GrafanaSession: "sess_to_delete",
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	err = st.SaveSession(ctx, token, sessionData, 1*time.Hour)
	require.NoError(t, err)

	err = st.DeleteSession(ctx, token)
	require.NoError(t, err)

	_, err = st.GetSession(ctx, token)
	assert.ErrorIs(t, err, store.ErrSessionNotFound)
}

func TestStore_UpdateGrafanaSession(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	tok := "tok_updatable"
	refSessionID := "ref_bound_test"
	sessionData := &store.SessionData{
		UserID:         "user_04",
		GrafanaSession: "old_session_1",
		RefreshToken:   refSessionID,
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	err := st.SaveSession(ctx, tok, sessionData, 1*time.Hour)
	require.NoError(t, err)
	err = st.SaveRefreshTokenSession(ctx, refSessionID, sessionData, 30*24*time.Hour)
	require.NoError(t, err)

	// Update Grafana session cookie
	err = st.UpdateGrafanaSession(ctx, tok, "new_session_refreshed_2", 2*time.Hour)
	require.NoError(t, err)

	updated, err := st.GetSession(ctx, tok)
	require.NoError(t, err)
	assert.Equal(t, "new_session_refreshed_2", updated.GrafanaSession)
	assert.False(t, updated.LastRotatedAt.IsZero(), "LastRotatedAt must be populated on update")

	// Verify refresh token session was also updated in Redis
	refSession, err := st.GetAndDeleteRefreshSession(ctx, refSessionID)
	require.NoError(t, err)
	assert.Equal(t, "new_session_refreshed_2", refSession.GrafanaSession, "Refresh token session must receive updated Grafana session")

	// Verify that if refresh token does not exist in Redis, it is NOT resurrected (Single-Use invariant)
	tokNoResurrect := "tok_no_resurrect"
	sessionData2 := &store.SessionData{
		UserID:         "user_05",
		GrafanaSession: "old_session",
		RefreshToken:   "ref_consumed_test",
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, tokNoResurrect, sessionData2, 1*time.Hour))
	// Do NOT save refresh token session (simulates already consumed)

	require.NoError(t, st.UpdateGrafanaSession(ctx, tokNoResurrect, "new_rotated_session", 1*time.Hour))
	_, err = st.GetAndDeleteRefreshSession(ctx, "ref_consumed_test")
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken, "Consumed refresh token must NOT be resurrected")
}

func TestStore_RotationLock(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	lockKey := "key_for_lock"
	// 1. First acquisition succeeds
	acquired, err := st.AcquireRotationLock(ctx, lockKey, "owner-1", 5*time.Second)
	require.NoError(t, err)
	assert.True(t, acquired)

	// 2. Second concurrent acquisition fails (already locked)
	acquired2, err := st.AcquireRotationLock(ctx, lockKey, "owner-2", 5*time.Second)
	require.NoError(t, err)
	assert.False(t, acquired2)

	// 3. Releasing with wrong owner ID does not release lock
	err = st.ReleaseRotationLock(ctx, lockKey, "owner-wrong")
	require.NoError(t, err)

	// Still locked by owner-1
	acquired3, err := st.AcquireRotationLock(ctx, lockKey, "owner-2", 5*time.Second)
	require.NoError(t, err)
	assert.False(t, acquired3)

	// 4. Release lock with correct owner ID
	err = st.ReleaseRotationLock(ctx, lockKey, "owner-1")
	require.NoError(t, err)

	// 5. Acquisition succeeds again after release
	acquired4, err := st.AcquireRotationLock(ctx, lockKey, "owner-2", 5*time.Second)
	require.NoError(t, err)
	assert.True(t, acquired4)
}

func TestStore_RefreshTokenMapping(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	refreshToken := "mcp_rt_refresh_token_123"
	accessToken := "mcp_at_access_token_456"

	err := st.SaveRefreshToken(ctx, refreshToken, accessToken, 30*24*time.Hour)
	require.NoError(t, err)

	retrievedAccessToken, err := st.GetTokenByRefreshToken(ctx, refreshToken)
	require.NoError(t, err)
	assert.Equal(t, accessToken, retrievedAccessToken)

	// Delete refresh token
	err = st.DeleteRefreshToken(ctx, refreshToken)
	require.NoError(t, err)

	_, err = st.GetTokenByRefreshToken(ctx, refreshToken)
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken)
}

func TestStore_PendingAuthFlow(t *testing.T) {
	ctx := context.Background()
	st, mr := setupTestStore(t)

	state := "mcp_st_sample_oauth_state_12345"
	req := &store.PendingAuthRequest{
		ClientID:                     "cursor-client-1",
		RedirectURI:                  "http://127.0.0.1:54321/callback",
		ClientState:                  "client_custom_state_abc",
		CodeChallenge:                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod:          "S256",
		OriginalBrowserSession:       "orig_web_session_cookie_123",
		OriginalBrowserSessionExpiry: "1795317550",
		CreatedAt:                    time.Now(),
	}

	err := st.SavePendingAuth(ctx, state, req, 15*time.Minute)
	require.NoError(t, err)

	// Verify key has prefix and raw state is not leaked
	keys := mr.Keys()
	var foundKey string
	for _, k := range keys {
		if strings.HasPrefix(k, "mcp:pending_auth:") {
			foundKey = k
			break
		}
	}
	require.NotEmpty(t, foundKey)
	assert.False(t, strings.Contains(foundKey, state))

	// Get pending auth
	retrieved, err := st.GetPendingAuth(ctx, state)
	require.NoError(t, err)
	assert.Equal(t, req.ClientID, retrieved.ClientID)
	assert.Equal(t, req.RedirectURI, retrieved.RedirectURI)
	assert.Equal(t, req.CodeChallenge, retrieved.CodeChallenge)
	assert.Equal(t, req.OriginalBrowserSession, retrieved.OriginalBrowserSession)
	assert.Equal(t, req.OriginalBrowserSessionExpiry, retrieved.OriginalBrowserSessionExpiry)
	assert.Equal(t, req.CodeChallengeMethod, retrieved.CodeChallengeMethod)

	// Delete pending auth
	err = st.DeletePendingAuth(ctx, state)
	require.NoError(t, err)

	_, err = st.GetPendingAuth(ctx, state)
	assert.ErrorIs(t, err, store.ErrPendingAuthNotFound)
}

func TestStore_AuthCodeFlow(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	code := "mcp_code_authorization_code_abcdef"
	authCtx := &store.AuthCodeContext{
		GrafanaSession: "grafana_session_verified_cookie",
		UserInfo: &store.GrafanaUser{
			ID:    99,
			Email: "admin@company.com",
			Name:  "Admin User",
			Login: "admin",
			OrgID: 1,
		},
		ClientID:            "claude-desktop",
		RedirectURI:         "http://127.0.0.1:4321/callback",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}

	err := st.SaveAuthCode(ctx, code, authCtx, 5*time.Minute)
	require.NoError(t, err)

	retrieved, err := st.GetAuthCode(ctx, code)
	require.NoError(t, err)
	assert.Equal(t, authCtx.GrafanaSession, retrieved.GrafanaSession)
	assert.Equal(t, authCtx.UserInfo.Login, retrieved.UserInfo.Login)
	assert.Equal(t, authCtx.RedirectURI, retrieved.RedirectURI)
	assert.Equal(t, authCtx.CodeChallenge, retrieved.CodeChallenge)

	err = st.DeleteAuthCode(ctx, code)
	require.NoError(t, err)

	_, err = st.GetAuthCode(ctx, code)
	assert.ErrorIs(t, err, store.ErrAuthCodeNotFound)
}

func TestStore_RefreshTokenSessionFlow(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	refreshToken := "mcp_rt_session_holder_999"
	sess := &store.SessionData{
		UserID:         "user_999",
		Username:       "dave",
		Email:          "dave@example.com",
		GrafanaSession: "grafana_sess_dave_secret",
		ExpiresAt:      time.Now().Add(2 * time.Hour),
	}

	err := st.SaveRefreshTokenSession(ctx, refreshToken, sess, 30*24*time.Hour)
	require.NoError(t, err)

	// Atomic Get and Delete
	retrieved, err := st.GetAndDeleteRefreshSession(ctx, refreshToken)
	require.NoError(t, err)
	assert.Equal(t, sess.Username, retrieved.Username)
	assert.Equal(t, sess.GrafanaSession, retrieved.GrafanaSession)

	// Second attempt must fail (single-use rotation)
	_, err = st.GetAndDeleteRefreshSession(ctx, refreshToken)
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken)
}

func TestStore_GetRefreshSession_NonDestructive(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	refreshToken := "mcp_rt_session_peek_111"
	sess := &store.SessionData{
		UserID:         "user_111",
		Username:       "alice",
		Email:          "alice@example.com",
		GrafanaSession: "grafana_sess_alice_secret",
		ExpiresAt:      time.Now().Add(2 * time.Hour),
	}

	err := st.SaveRefreshTokenSession(ctx, refreshToken, sess, 30*24*time.Hour)
	require.NoError(t, err)

	// Non-destructive read
	retrieved1, err := st.GetRefreshSession(ctx, refreshToken)
	require.NoError(t, err)
	assert.Equal(t, sess.Username, retrieved1.Username)
	assert.Equal(t, sess.GrafanaSession, retrieved1.GrafanaSession)

	// Second non-destructive read must still succeed
	retrieved2, err := st.GetRefreshSession(ctx, refreshToken)
	require.NoError(t, err)
	assert.Equal(t, sess.Username, retrieved2.Username)

	// Explicit deletion removes it
	err = st.DeleteRefreshToken(ctx, refreshToken)
	require.NoError(t, err)

	// Subsequent read must return ErrInvalidRefreshToken
	_, err = st.GetRefreshSession(ctx, refreshToken)
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken)
}

func TestStore_AtomicAuthCodeSingleUse_And_RaceProtection(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	code := "mcp_code_atomic_test_single_use"
	authCtx := &store.AuthCodeContext{
		GrafanaSession:      "grafana_session_secret_atomic",
		ClientID:            "cursor-ide",
		RedirectURI:         "http://127.0.0.1:54321/callback",
		CodeChallenge:       "challenge_abc",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}

	err := st.SaveAuthCode(ctx, code, authCtx, 5*time.Minute)
	require.NoError(t, err)

	// Atomic retrieval: first call succeeds
	res, err := st.GetAndDeleteAuthCode(ctx, code)
	require.NoError(t, err)
	assert.Equal(t, authCtx.GrafanaSession, res.GrafanaSession)

	// Second call must fail immediately (ErrAuthCodeNotFound)
	_, err = st.GetAndDeleteAuthCode(ctx, code)
	assert.ErrorIs(t, err, store.ErrAuthCodeNotFound)

	// Test concurrent race condition: save another code and execute 10 concurrent calls
	raceCode := "mcp_code_race_test"
	err = st.SaveAuthCode(ctx, raceCode, authCtx, 5*time.Minute)
	require.NoError(t, err)

	successCount := 0
	var mu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := st.GetAndDeleteAuthCode(ctx, raceCode)
			if err == nil {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, 1, successCount, "Exactly ONE concurrent request must succeed in consuming the authorization code")
}

func TestStore_GetAndDeletePendingAuth(t *testing.T) {
	ctx := context.Background()
	st, _ := setupTestStore(t)

	state := "mcp_st_pending_atomic_test"
	req := &store.PendingAuthRequest{
		ClientID:    "agent-x",
		RedirectURI: "http://127.0.0.1:9090/cb",
		ClientState: "state123",
	}

	err := st.SavePendingAuth(ctx, state, req, 10*time.Minute)
	require.NoError(t, err)

	retrieved, err := st.GetAndDeletePendingAuth(ctx, state)
	require.NoError(t, err)
	assert.Equal(t, req.ClientID, retrieved.ClientID)

	// Second attempt fails
	_, err = st.GetAndDeletePendingAuth(ctx, state)
	assert.ErrorIs(t, err, store.ErrPendingAuthNotFound)
}

func TestStore_ZeroConfig_MultiPodSync(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	// Simulate Pod 1 (no MCP_MASTER_SECRET configured)
	pod1Store, err := store.NewRedisSessionStore(rdb, nil)
	require.NoError(t, err)

	// Simulate Pod 2 (no MCP_MASTER_SECRET configured)
	pod2Store, err := store.NewRedisSessionStore(rdb, nil)
	require.NoError(t, err)

	token := "mcp_at_zero_config_test_token_123456"
	sessionData := &store.SessionData{
		UserID:         "user_sync",
		Username:       "multipod_user",
		GrafanaSession: "grafana_sess_synced",
		ExpiresAt:      time.Now().Add(1 * time.Hour),
	}

	// Pod 1 saves session
	err = pod1Store.SaveSession(ctx, token, sessionData, 1*time.Hour)
	require.NoError(t, err)

	// Pod 2 reads and decrypts session seamlessly
	retrieved, err := pod2Store.GetSession(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, sessionData.Username, retrieved.Username)
	assert.Equal(t, sessionData.GrafanaSession, retrieved.GrafanaSession)

	// Zero-Knowledge check in Redis
	keys := mr.Keys()
	require.Len(t, keys, 1)
	rawBytes, err := mr.Get(keys[0])
	require.NoError(t, err)
	assert.False(t, strings.Contains(rawBytes, "grafana_sess_synced"))
}

func TestStore_MCPSessionRegistry(t *testing.T) {
	ctx := context.Background()
	st, mr := setupTestStore(t)

	sessionID := "sess_01932f7a-8b9c-7def-8012-3456789abcde"
	instanceURL := "http://mcp-proxy-1:8080"

	// 1. Register MCP session
	err := st.RegisterMCPSession(ctx, sessionID, instanceURL, 2*time.Minute)
	require.NoError(t, err)

	// 2. Verify Zero-Knowledge in raw Redis
	keys := mr.Keys()
	require.Len(t, keys, 1)
	redisKey := keys[0]
	assert.True(t, strings.HasPrefix(redisKey, "mcp:mcp_session:"))
	assert.False(t, strings.Contains(redisKey, sessionID), "Raw sessionID must not appear in Redis key")

	rawBytes, err := mr.Get(redisKey)
	require.NoError(t, err)
	assert.False(t, strings.Contains(rawBytes, instanceURL), "Instance URL must be encrypted in Redis")

	// 3. Retrieve and decrypt
	retrievedURL, err := st.GetMCPSession(ctx, sessionID)
	require.NoError(t, err)
	assert.Equal(t, instanceURL, retrievedURL)

	// 4. Test Multi-Pod Sync across two instances with no master secret
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	pod1Store, err := store.NewRedisSessionStore(rdb, nil)
	require.NoError(t, err)
	pod2Store, err := store.NewRedisSessionStore(rdb, nil)
	require.NoError(t, err)

	multiPodSession := "sess_cross_pod_999"
	multiPodURL := "http://mcp-proxy-2:8080"
	err = pod1Store.RegisterMCPSession(ctx, multiPodSession, multiPodURL, 1*time.Minute)
	require.NoError(t, err)

	syncedURL, err := pod2Store.GetMCPSession(ctx, multiPodSession)
	require.NoError(t, err)
	assert.Equal(t, multiPodURL, syncedURL)

	// 5. Test Expiration / Not Found
	mr.FastForward(3 * time.Minute)
	_, err = st.GetMCPSession(ctx, sessionID)
	assert.ErrorIs(t, err, store.ErrSessionNotFound)

	// 6. Test Delete
	err = pod1Store.RegisterMCPSession(ctx, "to_delete", "http://pod1:8080", 1*time.Minute)
	require.NoError(t, err)
	err = pod2Store.DeleteMCPSession(ctx, "to_delete")
	require.NoError(t, err)
	_, err = pod1Store.GetMCPSession(ctx, "to_delete")
	assert.ErrorIs(t, err, store.ErrSessionNotFound)
}

func TestStore_MaxAccessTokenLifetime(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	st, err := store.NewRedisSessionStore(redis.NewClient(&redis.Options{Addr: mr.Addr()}), nil)
	require.NoError(t, err)
	st.SetMaxAccessTokenLifetime(time.Hour)

	save := func(token string, session store.SessionData) {
		session.ExpiresAt = time.Now().Add(time.Hour)
		require.NoError(t, st.SaveSession(ctx, token, &session, time.Hour))
	}

	t.Run("rotation never slides past the deadline", func(t *testing.T) {
		issued := time.Now().Add(-50 * time.Minute)
		save("near", store.SessionData{IssuedAt: issued, CreatedAt: issued.Add(-48 * time.Hour)})
		require.NoError(t, st.UpdateGrafanaSession(ctx, "near", "gs2", 2*time.Hour))

		got, err := st.GetSession(ctx, "near")
		require.NoError(t, err, "the maximum is measured from the issue time, not from the login")
		assert.WithinDuration(t, issued.Add(time.Hour), got.ExpiresAt, time.Second)
		assert.True(t, got.IssuedAt.Equal(issued), "the issue time survives rotation")
	})

	t.Run("past the deadline the session is expired", func(t *testing.T) {
		save("old", store.SessionData{IssuedAt: time.Now().Add(-61 * time.Minute)})
		_, err := st.GetSession(ctx, "old")
		assert.ErrorIs(t, err, store.ErrSessionExpired)
		assert.ErrorIs(t, st.UpdateGrafanaSession(ctx, "old", "gs2", time.Hour), store.ErrSessionExpired)
	})

	t.Run("sessions without an issue time keep the expiry they were written with", func(t *testing.T) {
		// Written before issue times existed: a 72 hour old login whose access token was issued
		// 10 minutes ago. It must not die at the upgrade just because the login is old.
		save("legacy", store.SessionData{CreatedAt: time.Now().Add(-72 * time.Hour)})
		got, err := st.GetSession(ctx, "legacy")
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now().Add(time.Hour), got.ExpiresAt, 5*time.Second)

		// Rotation cannot slide it past that expiry either
		require.NoError(t, st.UpdateGrafanaSession(ctx, "legacy", "gs2", 24*time.Hour))
		got, err = st.GetSession(ctx, "legacy")
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now().Add(time.Hour), got.ExpiresAt, 5*time.Second)
		assert.Equal(t, "gs2", got.GrafanaSession)
	})

	t.Run("a legacy session ends at its own expiry", func(t *testing.T) {
		require.NoError(t, st.SaveSession(ctx, "legacy-ending", &store.SessionData{
			CreatedAt: time.Now().Add(-72 * time.Hour), ExpiresAt: time.Now().Add(150 * time.Millisecond),
		}, time.Hour))
		_, err := st.GetSession(ctx, "legacy-ending")
		require.NoError(t, err)
		time.Sleep(200 * time.Millisecond)
		_, err = st.GetSession(ctx, "legacy-ending")
		assert.ErrorIs(t, err, store.ErrSessionExpired)
	})

	t.Run("a session with no times at all is measured from its creation", func(t *testing.T) {
		require.NoError(t, st.SaveSession(ctx, "no-expiry", &store.SessionData{CreatedAt: time.Now().Add(-2 * time.Hour)}, time.Hour))
		_, err := st.GetSession(ctx, "no-expiry")
		assert.ErrorIs(t, err, store.ErrSessionExpired)
	})

	t.Run("the refresh session is not bounded by the access token lifetime", func(t *testing.T) {
		require.NoError(t, st.SaveRefreshTokenSession(ctx, "rt", &store.SessionData{IssuedAt: time.Now().Add(-48 * time.Hour), FamilyID: "fam"}, time.Hour))
		got, err := st.GetRefreshSession(ctx, "rt")
		require.NoError(t, err)
		assert.Equal(t, "fam", got.FamilyID)
	})

	t.Run("the start of the login survives storage and a cookie update", func(t *testing.T) {
		start := time.Now().Add(-5 * 24 * time.Hour).Truncate(time.Second)
		require.NoError(t, st.SaveRefreshTokenSession(ctx, "rt-start", &store.SessionData{FamilyStartedAt: start, GrafanaSession: "a"}, time.Hour))
		require.NoError(t, st.UpdateRefreshGrafanaSession(ctx, "rt-start", "b"))
		got, err := st.GetRefreshSession(ctx, "rt-start")
		require.NoError(t, err)
		assert.True(t, start.Equal(got.FamilyStartedAt))

		require.NoError(t, st.SaveRefreshTokenSession(ctx, "rt-legacy", &store.SessionData{GrafanaSession: "a"}, time.Hour))
		got, err = st.GetRefreshSession(ctx, "rt-legacy")
		require.NoError(t, err)
		assert.True(t, got.FamilyStartedAt.IsZero(), "a login without a start time stays without one")
	})
}

func TestStore_RefreshTokenRotationAndFamily(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	st, err := store.NewRedisSessionStore(redis.NewClient(&redis.Options{Addr: mr.Addr()}), nil)
	require.NoError(t, err)

	require.NoError(t, st.SaveRefreshTokenSession(ctx, "refresh-plain-1", &store.SessionData{GrafanaSession: "cookie-plain-1", FamilyID: "family-id-plain"}, time.Hour))
	require.NoError(t, st.SaveTokenFamily(ctx, "family-id-plain", store.TokenFamily{AccessToken: "access-plain-1", RefreshToken: "refresh-plain-1"}, time.Hour))

	require.NoError(t, st.UpdateRefreshGrafanaSession(ctx, "refresh-plain-1", "cookie-plain-2"))
	got, err := st.GetRefreshSession(ctx, "refresh-plain-1")
	require.NoError(t, err)
	assert.Equal(t, "cookie-plain-2", got.GrafanaSession)

	next := store.TokenFamily{AccessToken: "access-plain-2", RefreshToken: "refresh-plain-2"}
	require.NoError(t, st.RotateRefreshToken(ctx, "refresh-plain-1", "family-id-plain", next, false, time.Hour))
	assert.ErrorIs(t, st.RotateRefreshToken(ctx, "refresh-plain-1", "family-id-plain", next, false, time.Hour), store.ErrInvalidRefreshToken, "single use")
	assert.ErrorIs(t, st.UpdateRefreshGrafanaSession(ctx, "refresh-plain-1", "gs3"), store.ErrInvalidRefreshToken, "never recreated")

	used, err := st.GetUsedRefreshToken(ctx, "refresh-plain-1")
	require.NoError(t, err)
	assert.Equal(t, "family-id-plain", used.FamilyID)

	for _, key := range mr.Keys() {
		value, err := mr.Get(key)
		require.NoError(t, err)
		for _, secret := range []string{"family-id-plain", "refresh-plain", "access-plain", "cookie-plain"} {
			assert.NotContains(t, key+value, secret, "stored records must be hashed and encrypted")
		}
	}

	taken, err := st.TakeTokenFamily(ctx, "family-id-plain")
	require.NoError(t, err)
	assert.Equal(t, next, *taken)
	_, err = st.TakeTokenFamily(ctx, "family-id-plain")
	assert.ErrorIs(t, err, store.ErrTokenFamilyNotFound)

	require.NoError(t, st.SaveRefreshTokenSession(ctx, "refresh-plain-2", &store.SessionData{FamilyID: "family-id-plain"}, time.Hour))
	assert.ErrorIs(t, st.RotateRefreshToken(ctx, "refresh-plain-2", "family-id-plain", next, false, time.Hour), store.ErrTokenFamilyNotFound, "a revoked family is never revived")
}
