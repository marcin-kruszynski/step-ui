package auth

import (
	"errors"
	"time"

	"gorm.io/gorm"

	"step-ca-webui/internal/db"
)

var (
	ErrExternalAccount = errors.New("this account signs in through its identity provider")
	ErrPasswordReuse   = errors.New("choose a password different from your current password")
)

// ChangeOwnPassword uses the account resolved from the caller's session.
// Expensive password operations run outside the write transaction.
func ChangeOwnPassword(database *gorm.DB, user *db.AdminUser, token, current, replacement string) error {
	if !user.IsLocal() {
		return ErrExternalAccount
	}
	if !validSessionToken(token) {
		return ErrInvalidSession
	}
	if !VerifyPassword(current, user.PasswordHash) {
		return ErrInvalidCredentials
	}
	if current == replacement {
		return ErrPasswordReuse
	}
	hash, err := HashPassword(replacement)
	if err != nil {
		return err
	}
	tokenHash := sessionTokenHash(token)
	return database.Transaction(func(tx *gorm.DB) error {
		activeSession := tx.Model(&db.AdminSession{}).Select("1").
			Where("admin_id = ? AND token_hash = ? AND expires_at > ?", user.ID, tokenHash, time.Now().UTC())
		// A logout, reset or competing password change can happen after authentication.
		result := tx.Model(&db.AdminUser{}).
			Where("id = ? AND auth_source = ? AND password_hash = ?", user.ID, db.AuthSourceLocal, user.PasswordHash).
			Where("EXISTS (?)", activeSession).
			Update("password_hash", hash)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrInvalidSession
		}
		if err := tx.Where("admin_id = ? AND token_hash <> ?", user.ID, tokenHash).Delete(&db.AdminSession{}).Error; err != nil {
			return err
		}
		return tx.Create(&db.AuditEvent{
			Who: user.Username, Action: "account.password_change",
			Details: "Changed own password and revoked other sessions", Timestamp: time.Now().UTC(),
		}).Error
	})
}
