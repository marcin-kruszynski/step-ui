package auth

import (
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"

	"step-ca-webui/internal/db"
)

var ErrInvalidCredentials = errors.New("invalid username or password")

var dummyPasswordHash = func() string {
	hash, err := HashPassword("not-a-real-administrator-password")
	if err != nil {
		panic("failed to initialize authentication dummy hash")
	}
	return hash
}()

// Login verifies credentials and creates an audited session.
// Both session creation and its audit event are committed atomically.
func Login(database *gorm.DB, username, password string) (string, error) {
	return LoginWithDuration(database, username, password, SessionDuration)
}

func LoginWithDuration(database *gorm.DB, username, password string, duration time.Duration) (string, error) {
	var admin db.AdminUser

	err := database.
		Where("username = ?", username).
		First(&admin).Error

	if errors.Is(err, gorm.ErrRecordNotFound) {
		// Perform an equivalent Argon2id verification for unknown users.
		// This reduces username-enumeration timing differences.
		VerifyPassword(password, dummyPasswordHash)
		return "", ErrInvalidCredentials
	}

	if err != nil {
		return "", err
	}

	if !admin.IsLocal() {
		VerifyPassword(password, dummyPasswordHash)
		return "", ErrInvalidCredentials
	}
	if !VerifyPassword(password, admin.PasswordHash) {
		return "", ErrInvalidCredentials
	}

	var upgradedHash string
	if strings.HasPrefix(admin.PasswordHash, "$2") {
		// Password policy applies to new choices. A valid older password can
		// be rehashed without changing it or asking the user to reset it.
		upgradedHash, err = hashPassword(password)
		if err != nil {
			return "", err
		}
	}
	var token string

	err = database.Transaction(func(tx *gorm.DB) error {
		var current db.AdminUser
		if err := tx.Where("id = ? AND password_hash = ? AND auth_source = ?", admin.ID, admin.PasswordHash, db.AuthSourceLocal).First(&current).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrInvalidCredentials
			}
			return err
		}
		if upgradedHash != "" {
			if err := tx.Model(&current).Update("password_hash", upgradedHash).Error; err != nil {
				return err
			}
		}
		var err error
		token, err = CreateSessionWithDuration(tx, admin.ID, duration)
		if err != nil {
			return err
		}

		return tx.Create(&db.AuditEvent{
			Who:       admin.Username,
			Action:    "admin.login",
			Details:   "Administrator authenticated successfully",
			Timestamp: time.Now().UTC(),
		}).Error
	})

	if err != nil {
		return "", err
	}

	return token, nil
}
