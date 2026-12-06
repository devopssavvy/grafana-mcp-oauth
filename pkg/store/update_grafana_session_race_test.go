package store_test

import (
	"context"
	"net"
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

// deleteAfterHook deletes every key with keyPrefix from miniredis once, right after the first
// command named cmdName on such a key returns, simulating a concurrent revocation that lands
// between the steps of a non-atomic update.
type deleteAfterHook struct {
	mr        *miniredis.Miniredis
	cmdName   string
	keyPrefix string
	once      sync.Once
}

func (h *deleteAfterHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *deleteAfterHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		args := cmd.Args()
		if strings.EqualFold(cmd.Name(), h.cmdName) && len(args) > 1 {
			if key, ok := args[1].(string); ok && strings.HasPrefix(key, h.keyPrefix) {
				h.once.Do(func() { h.mr.Del(key) })
			}
		}
		return err
	}
}

func (h *deleteAfterHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func setupHookedStore(t *testing.T, hook *deleteAfterHook) (*store.RedisSessionStore, *miniredis.Miniredis) {
	mr := miniredis.RunT(t)
	hook.mr = mr
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	rdb.AddHook(hook)
	st, err := store.NewRedisSessionStore(rdb, []byte("master-secret-key-at-least-32-bytes-long!"))
	require.NoError(t, err)
	return st, mr
}

func TestStore_UpdateGrafanaSession_DoesNotRecreateSessionDeletedMidUpdate(t *testing.T) {
	ctx := context.Background()
	hook := &deleteAfterHook{cmdName: "get", keyPrefix: "mcp:session:"}
	st, mr := setupHookedStore(t, hook)

	tok := "tok_revoked_mid_rotation"
	require.NoError(t, st.SaveSession(ctx, tok, &store.SessionData{
		UserID:         "user_race",
		GrafanaSession: "cookie_before_rotation",
		ExpiresAt:      time.Now().Add(time.Hour),
	}, time.Hour))

	err := st.UpdateGrafanaSession(ctx, tok, "cookie_after_rotation", 2*time.Hour)
	assert.ErrorIs(t, err, store.ErrSessionNotFound, "an update racing a deletion must report the session as gone")

	_, err = st.GetSession(ctx, tok)
	assert.ErrorIs(t, err, store.ErrSessionNotFound, "a session deleted during the update must stay deleted")
	for _, key := range mr.Keys() {
		assert.False(t, strings.HasPrefix(key, "mcp:session:"), "session key %q was written back", key)
	}
}

func TestStore_UpdateGrafanaSession_DoesNotRecreateRefreshSessionDeletedMidUpdate(t *testing.T) {
	ctx := context.Background()
	hook := &deleteAfterHook{cmdName: "pttl", keyPrefix: "mcp:refresh:"}
	st, _ := setupHookedStore(t, hook)

	tok := "tok_refresh_revoked_mid_rotation"
	refreshToken := "rt_revoked_mid_rotation"
	session := &store.SessionData{
		UserID:         "user_race",
		GrafanaSession: "cookie_before_rotation",
		RefreshToken:   refreshToken,
		ExpiresAt:      time.Now().Add(time.Hour),
	}
	require.NoError(t, st.SaveSession(ctx, tok, session, time.Hour))
	require.NoError(t, st.SaveRefreshTokenSession(ctx, refreshToken, session, 24*time.Hour))

	require.NoError(t, st.UpdateGrafanaSession(ctx, tok, "cookie_after_rotation", 2*time.Hour))

	_, err := st.GetRefreshSession(ctx, refreshToken)
	assert.ErrorIs(t, err, store.ErrInvalidRefreshToken, "a refresh session deleted during the update must stay deleted")
}
