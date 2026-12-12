package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"grafana-mcp-oauth/pkg/crypto"
)

var (
	// ErrSessionNotFound is returned when a session does not exist in the store.
	ErrSessionNotFound = errors.New("session not found")
	// ErrSessionExpired is returned when a session has expired.
	ErrSessionExpired = errors.New("session has expired")
	// ErrInvalidRefreshToken is returned when a refresh token is invalid or expired.
	ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")
	// ErrPendingAuthNotFound is returned when a pending auth request is missing or expired.
	ErrPendingAuthNotFound = errors.New("pending auth request not found or expired")
	// ErrAuthCodeNotFound is returned when an authorization code is invalid or expired.
	ErrAuthCodeNotFound = errors.New("authorization code not found or expired")
	// ErrTokenFamilyNotFound is returned when a refresh token family was revoked or has expired.
	ErrTokenFamilyNotFound = errors.New("token family not found")
)

// DefaultMaxAccessTokenLifetime bounds how long an access token stays usable after it was issued,
// however often its Grafana session is rotated.
const DefaultMaxAccessTokenLifetime = 24 * time.Hour

// DefaultMaxRefreshTokenLifetime is how long a login can keep refreshing, measured from the login.
const DefaultMaxRefreshTokenLifetime = 30 * 24 * time.Hour

const (
	sessionKeyPrefix       = "mcp:session:"
	refreshKeyPrefix       = "mcp:refresh:"
	legacyRefreshKeyPrefix = "mcp:legacy_refresh:"
	pendingAuthKeyPrefix   = "mcp:pending_auth:"
	authCodeKeyPrefix      = "mcp:auth_code:"
	mcpSessionKeyPrefix    = "mcp:mcp_session:"
	rotationLockKeyPrefix  = "mcp:rotating:"
	usedRefreshKeyPrefix   = "mcp:used_refresh:"
	tokenFamilyKeyPrefix   = "mcp:token_family:"

	hkdfInfoSession     = "mcp-session-encryption"
	hkdfInfoRefresh     = "mcp-refresh-encryption"
	hkdfInfoPendingAuth = "mcp-pending-auth-encryption"
	hkdfInfoAuthCode    = "mcp-auth-code-encryption"
	hkdfInfoMCPSession  = "mcp-mcp-session-encryption"
	hkdfInfoUsedRefresh = "mcp-used-refresh-encryption"
	hkdfInfoTokenFamily = "mcp-token-family-encryption"
)

// SessionData represents the user identity and Grafana session credentials.
type SessionData struct {
	UserID               string                 `json:"user_id"`
	Username             string                 `json:"username"`
	Email                string                 `json:"email"`
	ClientID             string                 `json:"client_id,omitempty"`
	GrafanaSession       string                 `json:"grafana_session"`
	AccessToken          string                 `json:"access_token,omitempty"`
	RefreshToken         string                 `json:"refresh_token,omitempty"`
	IDToken              string                 `json:"id_token,omitempty"`
	UserClaims           map[string]interface{} `json:"user_claims,omitempty"`
	CreatedAt            time.Time              `json:"created_at"`
	ExpiresAt            time.Time              `json:"expires_at"`
	LastRotatedAt        time.Time              `json:"last_rotated_at,omitempty"`
	SharedBrowserSession bool                   `json:"shared_browser_session,omitempty"`
	// IssuedAt is when the current access token was issued. CreatedAt keeps the login time across
	// refreshes, so the maximum access token lifetime is measured from IssuedAt.
	IssuedAt time.Time `json:"issued_at,omitempty"`
	// FamilyID links every token issued from one login, so they can be ended together.
	FamilyID string `json:"family_id,omitempty"`
	// FamilyStartedAt is when the login that started the token family began. The maximum refresh token
	// lifetime is measured from it. It is zero for logins from before the setting existed.
	FamilyStartedAt time.Time `json:"family_started_at,omitempty"`
}

// GrafanaUser represents user info returned by Grafana /api/user.
type GrafanaUser struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Login string `json:"login"`
	OrgID int64  `json:"orgId"`
}

// PendingAuthRequest tracks an ongoing OAuth login authorization flow.
type PendingAuthRequest struct {
	ClientID                     string    `json:"client_id"`
	RedirectURI                  string    `json:"redirect_uri"`
	ClientState                  string    `json:"client_state"`
	CodeChallenge                string    `json:"code_challenge"`
	CodeChallengeMethod          string    `json:"code_challenge_method"`
	OriginalBrowserSession       string    `json:"original_browser_session,omitempty"`
	OriginalBrowserSessionExpiry string    `json:"original_browser_session_expiry,omitempty"`
	CreatedAt                    time.Time `json:"created_at"`
	// AwaitingConsent marks a request the user has not approved yet; it is not usable by the callback.
	AwaitingConsent bool `json:"awaiting_consent,omitempty"`
	// Prompt is the prompt parameter of the authorization request, applied after approval.
	Prompt string `json:"prompt,omitempty"`
}

// AuthCodeContext holds state associated with an issued authorization code.
type AuthCodeContext struct {
	GrafanaSession       string       `json:"grafana_session"`
	UserInfo             *GrafanaUser `json:"user_info"`
	ClientID             string       `json:"client_id"`
	RedirectURI          string       `json:"redirect_uri"`
	CodeChallenge        string       `json:"code_challenge"`
	CodeChallengeMethod  string       `json:"code_challenge_method"`
	ExpiresAt            time.Time    `json:"expires_at"`
	SharedBrowserSession bool         `json:"shared_browser_session,omitempty"`
}

// TokenFamily names the live tokens of one login.
type TokenFamily struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// UsedRefreshToken records that a refresh token was already exchanged.
type UsedRefreshToken struct {
	FamilyID string    `json:"family_id"`
	UsedAt   time.Time `json:"used_at"`
}

// SessionStore defines the interface for secure distributed session and OAuth state storage.
type SessionStore interface {
	SaveSession(ctx context.Context, token string, session *SessionData, ttl time.Duration) error
	GetSession(ctx context.Context, token string) (*SessionData, error)
	DeleteSession(ctx context.Context, token string) error
	UpdateGrafanaSession(ctx context.Context, token string, newGrafanaSession string, ttl time.Duration) error
	SaveRefreshTokenSession(ctx context.Context, refreshToken string, session *SessionData, ttl time.Duration) error
	GetRefreshSession(ctx context.Context, refreshToken string) (*SessionData, error)
	GetAndDeleteRefreshSession(ctx context.Context, refreshToken string) (*SessionData, error)
	SaveRefreshToken(ctx context.Context, refreshToken string, token string, ttl time.Duration) error
	GetTokenByRefreshToken(ctx context.Context, refreshToken string) (string, error)
	DeleteRefreshToken(ctx context.Context, refreshToken string) error
	UpdateRefreshGrafanaSession(ctx context.Context, refreshToken string, newGrafanaSession string) error

	// Refresh token families (single-use rotation with reuse detection)
	RotateRefreshToken(ctx context.Context, oldRefreshToken, familyID string, family TokenFamily, newFamily bool, ttl time.Duration) error
	GetUsedRefreshToken(ctx context.Context, refreshToken string) (*UsedRefreshToken, error)
	SaveTokenFamily(ctx context.Context, familyID string, family TokenFamily, ttl time.Duration) error
	GetTokenFamily(ctx context.Context, familyID string) (*TokenFamily, error)
	TakeTokenFamily(ctx context.Context, familyID string) (*TokenFamily, error)

	// Distributed pending auth flows (login -> callback)
	SavePendingAuth(ctx context.Context, state string, req *PendingAuthRequest, ttl time.Duration) error
	GetPendingAuth(ctx context.Context, state string) (*PendingAuthRequest, error)
	GetAndDeletePendingAuth(ctx context.Context, state string) (*PendingAuthRequest, error)
	DeletePendingAuth(ctx context.Context, state string) error

	// Distributed authorization codes (callback -> token exchange)
	SaveAuthCode(ctx context.Context, code string, authCode *AuthCodeContext, ttl time.Duration) error
	GetAuthCode(ctx context.Context, code string) (*AuthCodeContext, error)
	GetAndDeleteAuthCode(ctx context.Context, code string) (*AuthCodeContext, error)
	DeleteAuthCode(ctx context.Context, code string) error

	// Distributed active MCP SSE sessions (session_id -> instance_url)
	RegisterMCPSession(ctx context.Context, sessionID string, instanceURL string, ttl time.Duration) error
	GetMCPSession(ctx context.Context, sessionID string) (string, error)
	DeleteMCPSession(ctx context.Context, sessionID string) error

	// Distributed session rotation locking
	AcquireRotationLock(ctx context.Context, token string, lockID string, ttl time.Duration) (bool, error)
	ReleaseRotationLock(ctx context.Context, token string, lockID string) error
}

// RedisSessionStore implements SessionStore with Zero-Knowledge encryption in Redis.
type RedisSessionStore struct {
	client            redis.UniversalClient
	masterSecret      []byte
	maxAccessLifetime time.Duration
}

// NewRedisSessionStore creates a new RedisSessionStore.
// If masterSecret is nil or empty, it operates in Pure Client-Derived Key mode (zero-config, RFC 5869),
// deriving deterministic Redis keys and encryption keys from the client token and domain separation salt.
// If masterSecret is provided, it must be at least 16 bytes.
func NewRedisSessionStore(client redis.UniversalClient, masterSecret []byte) (*RedisSessionStore, error) {
	if len(masterSecret) > 0 && len(masterSecret) < 16 {
		return nil, errors.New("master secret must be at least 16 bytes when provided")
	}
	return &RedisSessionStore{
		client:            client,
		masterSecret:      masterSecret,
		maxAccessLifetime: DefaultMaxAccessTokenLifetime,
	}, nil
}

// SetMaxAccessTokenLifetime changes the maximum access token lifetime. It must be called before the
// store is used; a non-positive value keeps the current one.
func (s *RedisSessionStore) SetMaxAccessTokenLifetime(d time.Duration) {
	if d > 0 {
		s.maxAccessLifetime = d
	}
}

// accessDeadline returns the time after which the access token of session is no longer usable, or the
// zero time when the session records no time at all.
//
// A session written before issue times existed has no IssuedAt, and its CreatedAt is the original
// login, not the issue of the current token (refreshes kept it). It keeps the expiry it was written
// with instead, so existing tokens do not all end at the upgrade; rotation cannot extend it, and the
// refresh that follows records an issue time.
func (s *RedisSessionStore) accessDeadline(session *SessionData) time.Time {
	switch {
	case !session.IssuedAt.IsZero():
		return session.IssuedAt.Add(s.maxAccessLifetime)
	case !session.ExpiresAt.IsZero():
		return session.ExpiresAt
	case !session.CreatedAt.IsZero():
		return session.CreatedAt.Add(s.maxAccessLifetime)
	}
	return time.Time{}
}

// Client returns the underlying Redis UniversalClient.
func (s *RedisSessionStore) Client() redis.UniversalClient {
	return s.client
}

// SaveSession encrypts and stores the session in Redis under an HMAC-SHA3-512 hashed key.
func (s *RedisSessionStore) SaveSession(ctx context.Context, token string, session *SessionData, ttl time.Duration) error {
	encrypted, err := s.sealSession(token, session)
	if err != nil {
		return err
	}
	if err := s.client.Set(ctx, s.sessionKey(token), encrypted, ttl).Err(); err != nil {
		return fmt.Errorf("redis set failed: %w", err)
	}
	return nil
}

// GetSession retrieves and decrypts the session from Redis.
func (s *RedisSessionStore) GetSession(ctx context.Context, token string) (*SessionData, error) {
	encrypted, err := s.client.Get(ctx, s.sessionKey(token)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrSessionNotFound
	} else if err != nil {
		return nil, fmt.Errorf("redis get failed: %w", err)
	}
	return s.openSession(token, encrypted)
}

// DeleteSession removes a session from Redis.
func (s *RedisSessionStore) DeleteSession(ctx context.Context, token string) error {
	return s.client.Del(ctx, s.sessionKey(token)).Err()
}

func (s *RedisSessionStore) sessionKey(token string) string {
	return sessionKeyPrefix + crypto.HashTokenKey(token, s.masterSecret)
}

// sealSession serializes and encrypts a session under a key derived from its access token.
func (s *RedisSessionStore) sealSession(token string, session *SessionData) ([]byte, error) {
	encKey, err := crypto.DeriveKeyHKDF(token, s.masterSecret, []byte(hkdfInfoSession))
	if err != nil {
		return nil, fmt.Errorf("failed to derive encryption key: %w", err)
	}
	payload, err := json.Marshal(sessionToMap(session))
	if err != nil {
		return nil, fmt.Errorf("failed to marshal session: %w", err)
	}
	encrypted, err := crypto.Encrypt(payload, encKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt session: %w", err)
	}
	return encrypted, nil
}

// openSession decrypts a stored session and rejects it once it has expired.
func (s *RedisSessionStore) openSession(token string, encrypted []byte) (*SessionData, error) {
	encKey, err := crypto.DeriveKeyHKDF(token, s.masterSecret, []byte(hkdfInfoSession))
	if err != nil {
		return nil, fmt.Errorf("failed to derive encryption key: %w", err)
	}
	decrypted, err := crypto.Decrypt(encrypted, encKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt session: %w", err)
	}
	var session SessionData
	if err := json.Unmarshal(decrypted, &session); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session: %w", err)
	}
	if !session.ExpiresAt.IsZero() && time.Now().After(session.ExpiresAt) {
		return nil, ErrSessionExpired
	}
	if deadline := s.accessDeadline(&session); !deadline.IsZero() && time.Now().After(deadline) {
		return nil, ErrSessionExpired
	}
	return &session, nil
}

// compareAndSetSessionScript replaces the value of KEYS[1] with ARGV[2] (TTL ARGV[3] in ms) only
// while it still holds ARGV[1]. It returns 1 on success, 0 when the key no longer exists and -1
// when another writer changed it.
var compareAndSetSessionScript = redis.NewScript(`
	local current = redis.call('GET', KEYS[1])
	if not current then
		return 0
	end
	if current ~= ARGV[1] then
		return -1
	end
	redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
	return 1
`)

// maxUpdateGrafanaSessionAttempts bounds the retries of UpdateGrafanaSession when another writer
// changes the session between its read and its conditional write.
const maxUpdateGrafanaSessionAttempts = 3

// errSessionChanged reports that the session was rewritten between the read and the
// conditional write of UpdateGrafanaSession.
var errSessionChanged = errors.New("session changed concurrently")

// UpdateGrafanaSession updates the Grafana session cookie inside an existing encrypted session.
// The write is a compare-and-set against the value that was read, so a session deleted while a
// rotation is in flight (revocation, client cut-off) is never written back: ErrSessionNotFound is
// returned instead. A bound refresh session is updated only while its key still exists.
func (s *RedisSessionStore) UpdateGrafanaSession(ctx context.Context, token string, newGrafanaSession string, ttl time.Duration) error {
	var session *SessionData
	err := errSessionChanged
	for attempt := 0; attempt < maxUpdateGrafanaSessionAttempts && errors.Is(err, errSessionChanged); attempt++ {
		session, err = s.compareAndSetGrafanaSession(ctx, token, newGrafanaSession, ttl)
	}
	if err != nil {
		return err
	}

	// Keep refresh token session in sync if bound and still active in Redis. SET XX never
	// recreates a refresh session that was consumed or revoked after its TTL was read.
	if session.RefreshToken != "" {
		refKey := refreshKeyPrefix + crypto.HashTokenKey(session.RefreshToken, s.masterSecret)
		refTTL := s.client.PTTL(ctx, refKey).Val()
		if refTTL > 0 {
			refSession := *session
			refSession.ExpiresAt = time.Now().Add(refTTL)
			_ = s.saveRefreshTokenSession(ctx, session.RefreshToken, &refSession, refTTL, true)
		}
	}

	return nil
}

// compareAndSetGrafanaSession performs one read and conditional write of UpdateGrafanaSession and
// returns the session as written.
func (s *RedisSessionStore) compareAndSetGrafanaSession(ctx context.Context, token string, newGrafanaSession string, ttl time.Duration) (*SessionData, error) {
	redisKey := s.sessionKey(token)
	current, err := s.client.Get(ctx, redisKey).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrSessionNotFound
	} else if err != nil {
		return nil, fmt.Errorf("redis get failed: %w", err)
	}
	session, err := s.openSession(token, current)
	if err != nil {
		return nil, err
	}

	session.GrafanaSession = newGrafanaSession
	session.LastRotatedAt = time.Now()
	if ttl <= 0 {
		ttl = s.client.PTTL(ctx, redisKey).Val()
		if ttl <= 0 {
			ttl = 2 * time.Hour
		}
	}
	// Rotation slides the expiry, but never past the maximum access token lifetime.
	if deadline := s.accessDeadline(session); !deadline.IsZero() {
		ttl = min(ttl, time.Until(deadline))
		if ttl <= 0 {
			return nil, ErrSessionExpired
		}
	}
	session.ExpiresAt = time.Now().Add(ttl)

	updated, err := s.sealSession(token, session)
	if err != nil {
		return nil, err
	}
	ttlMillis := ttl.Milliseconds()
	if ttlMillis < 1 {
		ttlMillis = 1
	}
	res, err := compareAndSetSessionScript.Run(ctx, s.client, []string{redisKey}, current, updated, ttlMillis).Int()
	if err != nil {
		return nil, fmt.Errorf("redis compare-and-set session failed: %w", err)
	}
	switch res {
	case 1:
		return session, nil
	case 0:
		return nil, ErrSessionNotFound
	default:
		return nil, errSessionChanged
	}
}

// SaveRefreshTokenSession stores the full session encrypted under the refresh token with RefreshTTL (e.g. 30 days).
// This completely decouples the refresh token lifecycle from ephemeral access token expiration.
func (s *RedisSessionStore) SaveRefreshTokenSession(ctx context.Context, refreshToken string, session *SessionData, ttl time.Duration) error {
	return s.saveRefreshTokenSession(ctx, refreshToken, session, ttl, false)
}

// saveRefreshTokenSession encrypts and stores a refresh session. With onlyIfExists it writes only
// over an existing key (SET XX), so a consumed or revoked refresh token is never recreated.
func (s *RedisSessionStore) saveRefreshTokenSession(ctx context.Context, refreshToken string, session *SessionData, ttl time.Duration, onlyIfExists bool) error {
	redisKey := refreshKeyPrefix + crypto.HashTokenKey(refreshToken, s.masterSecret)

	encKey, err := crypto.DeriveKeyHKDF(refreshToken, s.masterSecret, []byte(hkdfInfoRefresh))
	if err != nil {
		return fmt.Errorf("failed to derive refresh encryption key: %w", err)
	}

	payload, err := json.Marshal(sessionToMap(session))
	if err != nil {
		return fmt.Errorf("failed to marshal refresh session: %w", err)
	}

	encrypted, err := crypto.Encrypt(payload, encKey)
	if err != nil {
		return fmt.Errorf("failed to encrypt refresh session: %w", err)
	}

	if onlyIfExists {
		if err := s.client.SetXX(ctx, redisKey, encrypted, ttl).Err(); err != nil {
			return fmt.Errorf("redis set refresh session failed: %w", err)
		}
		return nil
	}
	if err := s.client.Set(ctx, redisKey, encrypted, ttl).Err(); err != nil {
		return fmt.Errorf("redis set refresh session failed: %w", err)
	}

	return nil
}

// UpdateRefreshGrafanaSession replaces the Grafana session cookie held by a refresh session, keeping
// its remaining TTL. It is used when the access session ended while a rotation was in flight, so the
// refresh token keeps the live cookie. A consumed or revoked refresh token is never recreated.
func (s *RedisSessionStore) UpdateRefreshGrafanaSession(ctx context.Context, refreshToken string, newGrafanaSession string) error {
	redisKey := refreshKeyPrefix + crypto.HashTokenKey(refreshToken, s.masterSecret)
	for attempt := 0; attempt < maxUpdateGrafanaSessionAttempts; attempt++ {
		current, err := s.client.Get(ctx, redisKey).Bytes()
		if errors.Is(err, redis.Nil) {
			return ErrInvalidRefreshToken
		} else if err != nil {
			return fmt.Errorf("redis get refresh session failed: %w", err)
		}
		var session SessionData
		if err := s.open(refreshToken, hkdfInfoRefresh, current, &session); err != nil {
			return err
		}
		session.GrafanaSession = newGrafanaSession
		session.LastRotatedAt = time.Now()
		updated, err := s.seal(refreshToken, hkdfInfoRefresh, sessionToMap(&session))
		if err != nil {
			return err
		}
		ttlMillis := s.client.PTTL(ctx, redisKey).Val().Milliseconds()
		if ttlMillis < 1 {
			return ErrInvalidRefreshToken
		}
		res, err := compareAndSetSessionScript.Run(ctx, s.client, []string{redisKey}, current, updated, ttlMillis).Int()
		if err != nil {
			return fmt.Errorf("redis compare-and-set refresh session failed: %w", err)
		}
		switch res {
		case 1:
			return nil
		case 0:
			return ErrInvalidRefreshToken
		}
	}
	return errSessionChanged
}

// rotateRefreshTokenScript consumes the refresh session KEYS[1], records it as used under KEYS[2]
// (value ARGV[1]) and writes the family KEYS[3] (value ARGV[2]), all with TTL ARGV[3] in ms. It
// returns 0 when the refresh session is gone and -1 when the family was revoked and ARGV[4] does not
// ask for a new one.
var rotateRefreshTokenScript = redis.NewScript(`
	if redis.call('EXISTS', KEYS[1]) == 0 then
		return 0
	end
	if ARGV[4] ~= '1' and redis.call('EXISTS', KEYS[3]) == 0 then
		return -1
	end
	redis.call('DEL', KEYS[1])
	redis.call('SET', KEYS[2], ARGV[1], 'PX', ARGV[3])
	redis.call('SET', KEYS[3], ARGV[2], 'PX', ARGV[3])
	return 1
`)

// RotateRefreshToken atomically consumes oldRefreshToken, remembers it as used for ttl and points its
// family at the new tokens. It returns ErrInvalidRefreshToken when the old token was already consumed
// or revoked, and ErrTokenFamilyNotFound when the family was revoked and newFamily is false.
func (s *RedisSessionStore) RotateRefreshToken(ctx context.Context, oldRefreshToken, familyID string, family TokenFamily, newFamily bool, ttl time.Duration) error {
	used, err := s.seal(oldRefreshToken, hkdfInfoUsedRefresh, UsedRefreshToken{FamilyID: familyID, UsedAt: time.Now()})
	if err != nil {
		return err
	}
	sealedFamily, err := s.seal(familyID, hkdfInfoTokenFamily, family)
	if err != nil {
		return err
	}
	create := "0"
	if newFamily {
		create = "1"
	}
	keys := []string{
		refreshKeyPrefix + crypto.HashTokenKey(oldRefreshToken, s.masterSecret),
		usedRefreshKeyPrefix + crypto.HashTokenKey(oldRefreshToken, s.masterSecret),
		s.familyKey(familyID),
	}
	res, err := rotateRefreshTokenScript.Run(ctx, s.client, keys, used, sealedFamily, max(ttl.Milliseconds(), 1), create).Int()
	if err != nil {
		return fmt.Errorf("redis rotate refresh token failed: %w", err)
	}
	switch res {
	case 1:
		return nil
	case 0:
		return ErrInvalidRefreshToken
	default:
		return ErrTokenFamilyNotFound
	}
}

// GetUsedRefreshToken reports a refresh token that was already exchanged, or ErrInvalidRefreshToken.
func (s *RedisSessionStore) GetUsedRefreshToken(ctx context.Context, refreshToken string) (*UsedRefreshToken, error) {
	data, err := s.client.Get(ctx, usedRefreshKeyPrefix+crypto.HashTokenKey(refreshToken, s.masterSecret)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrInvalidRefreshToken
	} else if err != nil {
		return nil, fmt.Errorf("redis get used refresh token failed: %w", err)
	}
	var used UsedRefreshToken
	if err := s.open(refreshToken, hkdfInfoUsedRefresh, data, &used); err != nil {
		return nil, err
	}
	return &used, nil
}

func (s *RedisSessionStore) familyKey(familyID string) string {
	return tokenFamilyKeyPrefix + crypto.HashTokenKey(familyID, s.masterSecret)
}

// SaveTokenFamily records the live tokens of a new login.
func (s *RedisSessionStore) SaveTokenFamily(ctx context.Context, familyID string, family TokenFamily, ttl time.Duration) error {
	sealed, err := s.seal(familyID, hkdfInfoTokenFamily, family)
	if err != nil {
		return err
	}
	if err := s.client.Set(ctx, s.familyKey(familyID), sealed, ttl).Err(); err != nil {
		return fmt.Errorf("redis set token family failed: %w", err)
	}
	return nil
}

// GetTokenFamily returns the live tokens of a family, or ErrTokenFamilyNotFound.
func (s *RedisSessionStore) GetTokenFamily(ctx context.Context, familyID string) (*TokenFamily, error) {
	data, err := s.client.Get(ctx, s.familyKey(familyID)).Bytes()
	return s.openFamily(familyID, data, err)
}

// TakeTokenFamily atomically removes and returns a family, so no later rotation can extend it.
func (s *RedisSessionStore) TakeTokenFamily(ctx context.Context, familyID string) (*TokenFamily, error) {
	res, err := getAndDeleteScript.Run(ctx, s.client, []string{s.familyKey(familyID)}).Text()
	return s.openFamily(familyID, []byte(res), err)
}

func (s *RedisSessionStore) openFamily(familyID string, data []byte, err error) (*TokenFamily, error) {
	if errors.Is(err, redis.Nil) {
		return nil, ErrTokenFamilyNotFound
	} else if err != nil {
		return nil, fmt.Errorf("redis get token family failed: %w", err)
	}
	var family TokenFamily
	if err := s.open(familyID, hkdfInfoTokenFamily, data, &family); err != nil {
		return nil, err
	}
	return &family, nil
}

// getAndDeleteScript is an atomic GETDEL compatible with all Redis and Miniredis versions.
var getAndDeleteScript = redis.NewScript(`
	local val = redis.call('GET', KEYS[1])
	if val then
		redis.call('DEL', KEYS[1])
	end
	return val
`)

// seal encrypts the JSON form of v under a key derived from secretToken for the given purpose.
func (s *RedisSessionStore) seal(secretToken, purpose string, v any) ([]byte, error) {
	encKey, err := crypto.DeriveKeyHKDF(secretToken, s.masterSecret, []byte(purpose))
	if err != nil {
		return nil, fmt.Errorf("failed to derive encryption key: %w", err)
	}
	payload, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal record: %w", err)
	}
	encrypted, err := crypto.Encrypt(payload, encKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt record: %w", err)
	}
	return encrypted, nil
}

// open reverses seal into v.
func (s *RedisSessionStore) open(secretToken, purpose string, data []byte, v any) error {
	encKey, err := crypto.DeriveKeyHKDF(secretToken, s.masterSecret, []byte(purpose))
	if err != nil {
		return fmt.Errorf("failed to derive encryption key: %w", err)
	}
	decrypted, err := crypto.Decrypt(data, encKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt record: %w", err)
	}
	if err := json.Unmarshal(decrypted, v); err != nil {
		return fmt.Errorf("failed to unmarshal record: %w", err)
	}
	return nil
}

// GetRefreshSession retrieves a refresh token session without deleting it.
func (s *RedisSessionStore) GetRefreshSession(ctx context.Context, refreshToken string) (*SessionData, error) {
	redisKey := refreshKeyPrefix + crypto.HashTokenKey(refreshToken, s.masterSecret)

	res, err := s.client.Get(ctx, redisKey).Result()
	if errors.Is(err, redis.Nil) || res == "" {
		return nil, ErrInvalidRefreshToken
	} else if err != nil {
		return nil, fmt.Errorf("redis get refresh session failed: %w", err)
	}

	encKey, err := crypto.DeriveKeyHKDF(refreshToken, s.masterSecret, []byte(hkdfInfoRefresh))
	if err != nil {
		return nil, fmt.Errorf("failed to derive refresh encryption key: %w", err)
	}

	decrypted, err := crypto.Decrypt([]byte(res), encKey)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	var session SessionData
	if err := json.Unmarshal(decrypted, &session); err != nil {
		return nil, fmt.Errorf("failed to unmarshal refresh session: %w", err)
	}

	return &session, nil
}

// GetAndDeleteRefreshSession atomically retrieves and deletes a refresh token session using a Lua script.
// This enforces single-use refresh token rotation and eliminates race conditions.
func (s *RedisSessionStore) GetAndDeleteRefreshSession(ctx context.Context, refreshToken string) (*SessionData, error) {
	redisKey := refreshKeyPrefix + crypto.HashTokenKey(refreshToken, s.masterSecret)

	// Atomic GETDEL Lua script compatible with all Redis & Miniredis versions
	luaScript := redis.NewScript(`
		local val = redis.call('GET', KEYS[1])
		if val then
			redis.call('DEL', KEYS[1])
		end
		return val
	`)

	res, err := luaScript.Run(ctx, s.client, []string{redisKey}).Text()
	if errors.Is(err, redis.Nil) || res == "" {
		return nil, ErrInvalidRefreshToken
	} else if err != nil {
		return nil, fmt.Errorf("redis getdel refresh session failed: %w", err)
	}

	encKey, err := crypto.DeriveKeyHKDF(refreshToken, s.masterSecret, []byte(hkdfInfoRefresh))
	if err != nil {
		return nil, fmt.Errorf("failed to derive refresh encryption key: %w", err)
	}

	decrypted, err := crypto.Decrypt([]byte(res), encKey)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	var session SessionData
	if err := json.Unmarshal(decrypted, &session); err != nil {
		return nil, fmt.Errorf("failed to unmarshal refresh session: %w", err)
	}

	return &session, nil
}

// SaveRefreshToken stores a mapping from refresh_token to access_token.
func (s *RedisSessionStore) SaveRefreshToken(ctx context.Context, refreshToken string, token string, ttl time.Duration) error {
	redisKey := legacyRefreshKeyPrefix + crypto.HashTokenKey(refreshToken, s.masterSecret)

	encKey, err := crypto.DeriveKeyHKDF(refreshToken, s.masterSecret, []byte(hkdfInfoRefresh))
	if err != nil {
		return fmt.Errorf("failed to derive refresh encryption key: %w", err)
	}

	encrypted, err := crypto.Encrypt([]byte(token), encKey)
	if err != nil {
		return fmt.Errorf("failed to encrypt refresh token payload: %w", err)
	}

	if err := s.client.Set(ctx, redisKey, encrypted, ttl).Err(); err != nil {
		return fmt.Errorf("redis set refresh failed: %w", err)
	}

	return nil
}

// GetTokenByRefreshToken retrieves the access token associated with a refresh token.
func (s *RedisSessionStore) GetTokenByRefreshToken(ctx context.Context, refreshToken string) (string, error) {
	redisKey := legacyRefreshKeyPrefix + crypto.HashTokenKey(refreshToken, s.masterSecret)

	encrypted, err := s.client.Get(ctx, redisKey).Bytes()
	if errors.Is(err, redis.Nil) {
		return "", ErrInvalidRefreshToken
	} else if err != nil {
		return "", fmt.Errorf("redis get refresh failed: %w", err)
	}

	encKey, err := crypto.DeriveKeyHKDF(refreshToken, s.masterSecret, []byte(hkdfInfoRefresh))
	if err != nil {
		return "", fmt.Errorf("failed to derive refresh encryption key: %w", err)
	}

	token, err := crypto.Decrypt(encrypted, encKey)
	if err != nil {
		return "", ErrInvalidRefreshToken
	}

	return string(token), nil
}

// DeleteRefreshToken removes a refresh token mapping and session from Redis.
func (s *RedisSessionStore) DeleteRefreshToken(ctx context.Context, refreshToken string) error {
	redisKey := refreshKeyPrefix + crypto.HashTokenKey(refreshToken, s.masterSecret)
	legacyKey := legacyRefreshKeyPrefix + crypto.HashTokenKey(refreshToken, s.masterSecret)
	return s.client.Del(ctx, redisKey, legacyKey).Err()
}

// SavePendingAuth encrypts and stores an ongoing OAuth authorization flow state with TTL.
func (s *RedisSessionStore) SavePendingAuth(ctx context.Context, state string, req *PendingAuthRequest, ttl time.Duration) error {
	redisKey := pendingAuthKeyPrefix + crypto.HashTokenKey(state, s.masterSecret)

	encKey, err := crypto.DeriveKeyHKDF(state, s.masterSecret, []byte(hkdfInfoPendingAuth))
	if err != nil {
		return fmt.Errorf("failed to derive pending auth encryption key: %w", err)
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal pending auth: %w", err)
	}

	encrypted, err := crypto.Encrypt(payload, encKey)
	if err != nil {
		return fmt.Errorf("failed to encrypt pending auth payload: %w", err)
	}

	if err := s.client.Set(ctx, redisKey, encrypted, ttl).Err(); err != nil {
		return fmt.Errorf("redis set pending auth failed: %w", err)
	}

	return nil
}

// GetPendingAuth retrieves and decrypts a pending auth request.
func (s *RedisSessionStore) GetPendingAuth(ctx context.Context, state string) (*PendingAuthRequest, error) {
	redisKey := pendingAuthKeyPrefix + crypto.HashTokenKey(state, s.masterSecret)

	encrypted, err := s.client.Get(ctx, redisKey).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrPendingAuthNotFound
	} else if err != nil {
		return nil, fmt.Errorf("redis get pending auth failed: %w", err)
	}

	encKey, err := crypto.DeriveKeyHKDF(state, s.masterSecret, []byte(hkdfInfoPendingAuth))
	if err != nil {
		return nil, fmt.Errorf("failed to derive pending auth encryption key: %w", err)
	}

	decrypted, err := crypto.Decrypt(encrypted, encKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt pending auth: %w", err)
	}

	var req PendingAuthRequest
	if err := json.Unmarshal(decrypted, &req); err != nil {
		return nil, fmt.Errorf("failed to unmarshal pending auth: %w", err)
	}

	return &req, nil
}

// GetAndDeletePendingAuth atomically retrieves and deletes a pending auth request using a Lua script.
// This enforces single-use state consumption and eliminates race conditions.
func (s *RedisSessionStore) GetAndDeletePendingAuth(ctx context.Context, state string) (*PendingAuthRequest, error) {
	redisKey := pendingAuthKeyPrefix + crypto.HashTokenKey(state, s.masterSecret)

	luaScript := redis.NewScript(`
		local val = redis.call('GET', KEYS[1])
		if val then
			redis.call('DEL', KEYS[1])
		end
		return val
	`)

	res, err := luaScript.Run(ctx, s.client, []string{redisKey}).Text()
	if errors.Is(err, redis.Nil) || res == "" {
		return nil, ErrPendingAuthNotFound
	} else if err != nil {
		return nil, fmt.Errorf("redis getdel pending auth failed: %w", err)
	}

	encKey, err := crypto.DeriveKeyHKDF(state, s.masterSecret, []byte(hkdfInfoPendingAuth))
	if err != nil {
		return nil, fmt.Errorf("failed to derive pending auth encryption key: %w", err)
	}

	decrypted, err := crypto.Decrypt([]byte(res), encKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt pending auth: %w", err)
	}

	var req PendingAuthRequest
	if err := json.Unmarshal(decrypted, &req); err != nil {
		return nil, fmt.Errorf("failed to unmarshal pending auth: %w", err)
	}

	return &req, nil
}

// DeletePendingAuth removes a pending auth flow from Redis.
func (s *RedisSessionStore) DeletePendingAuth(ctx context.Context, state string) error {
	redisKey := pendingAuthKeyPrefix + crypto.HashTokenKey(state, s.masterSecret)
	return s.client.Del(ctx, redisKey).Err()
}

// SaveAuthCode encrypts and stores an issued authorization code with TTL.
func (s *RedisSessionStore) SaveAuthCode(ctx context.Context, code string, authCode *AuthCodeContext, ttl time.Duration) error {
	redisKey := authCodeKeyPrefix + crypto.HashTokenKey(code, s.masterSecret)

	encKey, err := crypto.DeriveKeyHKDF(code, s.masterSecret, []byte(hkdfInfoAuthCode))
	if err != nil {
		return fmt.Errorf("failed to derive auth code encryption key: %w", err)
	}

	payload, err := json.Marshal(authCode)
	if err != nil {
		return fmt.Errorf("failed to marshal auth code context: %w", err)
	}

	encrypted, err := crypto.Encrypt(payload, encKey)
	if err != nil {
		return fmt.Errorf("failed to encrypt auth code context: %w", err)
	}

	if err := s.client.Set(ctx, redisKey, encrypted, ttl).Err(); err != nil {
		return fmt.Errorf("redis set auth code failed: %w", err)
	}

	return nil
}

// GetAuthCode retrieves and decrypts an authorization code context.
func (s *RedisSessionStore) GetAuthCode(ctx context.Context, code string) (*AuthCodeContext, error) {
	redisKey := authCodeKeyPrefix + crypto.HashTokenKey(code, s.masterSecret)

	encrypted, err := s.client.Get(ctx, redisKey).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrAuthCodeNotFound
	} else if err != nil {
		return nil, fmt.Errorf("redis get auth code failed: %w", err)
	}

	encKey, err := crypto.DeriveKeyHKDF(code, s.masterSecret, []byte(hkdfInfoAuthCode))
	if err != nil {
		return nil, fmt.Errorf("failed to derive auth code encryption key: %w", err)
	}

	decrypted, err := crypto.Decrypt(encrypted, encKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt auth code context: %w", err)
	}

	var authCtx AuthCodeContext
	if err := json.Unmarshal(decrypted, &authCtx); err != nil {
		return nil, fmt.Errorf("failed to unmarshal auth code context: %w", err)
	}

	return &authCtx, nil
}

// GetAndDeleteAuthCode atomically retrieves and deletes an authorization code using a Lua script.
// This enforces single-use authorization code consumption per RFC 6749 Section 4.1.2 and eliminates race conditions.
func (s *RedisSessionStore) GetAndDeleteAuthCode(ctx context.Context, code string) (*AuthCodeContext, error) {
	redisKey := authCodeKeyPrefix + crypto.HashTokenKey(code, s.masterSecret)

	luaScript := redis.NewScript(`
		local val = redis.call('GET', KEYS[1])
		if val then
			redis.call('DEL', KEYS[1])
		end
		return val
	`)

	res, err := luaScript.Run(ctx, s.client, []string{redisKey}).Text()
	if errors.Is(err, redis.Nil) || res == "" {
		return nil, ErrAuthCodeNotFound
	} else if err != nil {
		return nil, fmt.Errorf("redis getdel auth code failed: %w", err)
	}

	encKey, err := crypto.DeriveKeyHKDF(code, s.masterSecret, []byte(hkdfInfoAuthCode))
	if err != nil {
		return nil, fmt.Errorf("failed to derive auth code encryption key: %w", err)
	}

	decrypted, err := crypto.Decrypt([]byte(res), encKey)
	if err != nil {
		return nil, ErrAuthCodeNotFound
	}

	var authCtx AuthCodeContext
	if err := json.Unmarshal(decrypted, &authCtx); err != nil {
		return nil, fmt.Errorf("failed to unmarshal auth code context: %w", err)
	}

	return &authCtx, nil
}

// DeleteAuthCode removes an authorization code from Redis.
func (s *RedisSessionStore) DeleteAuthCode(ctx context.Context, code string) error {
	redisKey := authCodeKeyPrefix + crypto.HashTokenKey(code, s.masterSecret)
	return s.client.Del(ctx, redisKey).Err()
}

// RegisterMCPSession encrypts and stores an active MCP SSE session instance location in Redis with TTL.
func (s *RedisSessionStore) RegisterMCPSession(ctx context.Context, sessionID string, instanceURL string, ttl time.Duration) error {
	redisKey := mcpSessionKeyPrefix + crypto.HashTokenKey(sessionID, s.masterSecret)
	encKey, err := crypto.DeriveKeyHKDF(sessionID, s.masterSecret, []byte(hkdfInfoMCPSession))
	if err != nil {
		return fmt.Errorf("failed to derive encryption key for mcp session: %w", err)
	}

	encrypted, err := crypto.Encrypt([]byte(instanceURL), encKey)
	if err != nil {
		return fmt.Errorf("failed to encrypt mcp session instance url: %w", err)
	}

	return s.client.Set(ctx, redisKey, encrypted, ttl).Err()
}

// GetMCPSession retrieves and decrypts the owning instance URL for an active MCP SSE session.
func (s *RedisSessionStore) GetMCPSession(ctx context.Context, sessionID string) (string, error) {
	redisKey := mcpSessionKeyPrefix + crypto.HashTokenKey(sessionID, s.masterSecret)
	encrypted, err := s.client.Get(ctx, redisKey).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return "", ErrSessionNotFound
		}
		return "", err
	}

	encKey, err := crypto.DeriveKeyHKDF(sessionID, s.masterSecret, []byte(hkdfInfoMCPSession))
	if err != nil {
		return "", fmt.Errorf("failed to derive encryption key for mcp session: %w", err)
	}

	decrypted, err := crypto.Decrypt(encrypted, encKey)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt mcp session instance url: %w", err)
	}

	return string(decrypted), nil
}

// DeleteMCPSession removes an active MCP SSE session registration from Redis.
func (s *RedisSessionStore) DeleteMCPSession(ctx context.Context, sessionID string) error {
	redisKey := mcpSessionKeyPrefix + crypto.HashTokenKey(sessionID, s.masterSecret)
	return s.client.Del(ctx, redisKey).Err()
}

// AcquireRotationLock attempts to atomically acquire a distributed rotation lease for the given token in Redis.
func (s *RedisSessionStore) AcquireRotationLock(ctx context.Context, token string, lockID string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	if lockID == "" {
		lockID = "1"
	}
	redisKey := rotationLockKeyPrefix + crypto.HashTokenKey(token, s.masterSecret)
	return s.client.SetNX(ctx, redisKey, lockID, ttl).Result()
}

// ReleaseRotationLock removes the distributed rotation lease for the given token from Redis if owned by lockID.
func (s *RedisSessionStore) ReleaseRotationLock(ctx context.Context, token string, lockID string) error {
	redisKey := rotationLockKeyPrefix + crypto.HashTokenKey(token, s.masterSecret)
	if lockID == "" {
		return s.client.Del(ctx, redisKey).Err()
	}
	luaScript := redis.NewScript(`
		if redis.call('GET', KEYS[1]) == ARGV[1] then
			return redis.call('DEL', KEYS[1])
		else
			return 0
		end
	`)
	return luaScript.Run(ctx, s.client, []string{redisKey}, lockID).Err()
}

func sessionToMap(s *SessionData) map[string]any {
	m := map[string]any{
		"user_id":                s.UserID,
		"username":               s.Username,
		"email":                  s.Email,
		"client_id":              s.ClientID,
		"grafana_session":        s.GrafanaSession,
		"access_token":           s.AccessToken,
		"refresh_token":          s.RefreshToken,
		"id_token":               s.IDToken,
		"user_claims":            s.UserClaims,
		"created_at":             s.CreatedAt,
		"expires_at":             s.ExpiresAt,
		"shared_browser_session": s.SharedBrowserSession,
	}
	if !s.LastRotatedAt.IsZero() {
		m["last_rotated_at"] = s.LastRotatedAt
	}
	if !s.IssuedAt.IsZero() {
		m["issued_at"] = s.IssuedAt
	}
	if s.FamilyID != "" {
		m["family_id"] = s.FamilyID
	}
	if !s.FamilyStartedAt.IsZero() {
		m["family_started_at"] = s.FamilyStartedAt
	}
	return m
}
