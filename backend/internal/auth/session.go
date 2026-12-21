package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"gorm.io/gorm"

	"step-ca-webui/internal/db"
)

const SessionDuration = db.DefaultSessionHours * time.Hour

// Hard upper bound between verified OIDC authorization decisions.
const MaxOIDCCheckInterval = 5 * time.Minute

var ErrInvalidSession = errors.New("invalid or expired session")

func validSessionToken(token string) bool {
	if len(token) != 43 {
		return false
	}

	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return false
	}

	return base64.RawURLEncoding.EncodeToString(decoded) == token
}

func sessionTokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// CreateSession generates an opaque token and stores only its SHA-256 hash.
// The raw token must be delivered to the client through a secure cookie.
func CreateSession(database *gorm.DB, adminID uint) (string, error) {
	return CreateSessionWithDuration(database, adminID, SessionDuration)
}
func CreateSessionWithDuration(database *gorm.DB, adminID uint, duration time.Duration) (string, error) {
	session, token, err := NewSession(adminID, time.Now().UTC().Add(duration))
	if err != nil {
		return "", err
	}
	if err := database.Create(&session).Error; err != nil {
		return "", err
	}
	return token, nil
}

// NewSession lets an OIDC login bind its encrypted grant to the session before insert.
func NewSession(adminID uint, expiry time.Time) (db.AdminSession, string, error) {
	token, err := GenerateSessionToken()
	if err != nil {
		return db.AdminSession{}, "", err
	}
	return db.AdminSession{AdminID: adminID, TokenHash: sessionTokenHash(token),
		CreatedAt: time.Now().UTC(), ExpiresAt: expiry.UTC()}, token, nil
}

// SessionState carries no credentials. An overdue session is only eligible
// for a provider check or explicit logout, never for authorization.
type SessionState struct {
	User      db.AdminUser `gorm:"embedded"`
	SessionID uint
	ExpiresAt time.Time
	CheckedAt *time.Time
	DueAt     *time.Time
	Policy    string
	Renewable bool
}

func (s *SessionState) Current() bool {
	return s.User.IsLocal() || s.DueAt != nil && time.Now().Before(*s.DueAt)
}

// Look up the session and current owner in one snapshot, including sessions
// which cannot yet be used until the server has revalidated them.
func LookupSession(database *gorm.DB, token string) (*SessionState, error) {
	if !validSessionToken(token) {
		return nil, ErrInvalidSession
	}
	var state SessionState
	err := database.Model(&db.AdminUser{}).Select(`admin_users.*, s.id AS session_id, s.expires_at,
		s.oidc_checked_at AS checked_at, s.oidc_due_at AS due_at,
		s.oidc_policy AS policy, COALESCE(s.oidc_refresh,'') <> '' AS renewable`).
		Joins("JOIN admin_sessions AS s ON s.admin_id = admin_users.id").
		Where("s.token_hash = ?", sessionTokenHash(token)).
		Where(`auth_source = ? OR (auth_source = ? AND role IN ?
			AND s.oidc_checked_at >= oidc_not_before)`,
			db.AuthSourceLocal, db.AuthSourceOIDC, []db.Role{db.RoleAdmin, db.RoleViewer}).
		Take(&state).Error
	// SQLite can wait for a concurrent refresh to commit. Compare against
	// the clock after the read so its new check time never appears future-dated.
	now := time.Now().UTC()
	if err != nil || !state.ExpiresAt.After(now) {
		return nil, ErrInvalidSession
	}
	if !state.User.IsLocal() && (!state.Renewable || state.CheckedAt == nil || state.CheckedAt.After(now) ||
		state.DueAt == nil || state.DueAt.After(state.CheckedAt.Add(MaxOIDCCheckInterval))) {
		return nil, ErrInvalidSession
	}
	return &state, nil
}

func ValidateSession(database *gorm.DB, token string) (*db.AdminUser, error) {
	state, err := LookupSession(database, token)
	if err != nil || !state.Current() {
		return nil, ErrInvalidSession
	}
	return &state.User, nil
}

// RevokeSession deletes the stored token hash, invalidating the session.
func RevokeSession(database *gorm.DB, token string) error {
	_, err := RevokeSessionCount(database, token)
	return err
}

// RevokeSessionCount distinguishes a logout from an already-ended session.
func RevokeSessionCount(database *gorm.DB, token string) (int64, error) {
	if !validSessionToken(token) {
		return 0, ErrInvalidSession
	}
	removed := database.Where("token_hash = ?", sessionTokenHash(token)).Delete(&db.AdminSession{})
	return removed.RowsAffected, removed.Error
}

func GenerateSessionToken() (string, error) {
	tokenBytes := make([]byte, 32)

	if _, err := rand.Read(tokenBytes); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(tokenBytes), nil
}
