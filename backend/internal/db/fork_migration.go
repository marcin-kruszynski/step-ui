package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gorm.io/gorm"
)

const DefaultSessionHours = 12

// Session lifetime used by this installation before the projects converged.
type sessionPolicy struct {
	ID    uint `gorm:"primaryKey"`
	Hours int  `gorm:"not null"`
}

// The two projects used different account tables but shared the certificate,
// audit and settings tables. All schema and data changes commit together.
func migrate(tx *gorm.DB) error {
	m := tx.Migrator()
	legacySSO := m.HasTable(&AdminSession{}) && !m.HasColumn(&AdminSession{}, "oidc_due_at")
	forkUsers := m.HasTable("users") && m.HasColumn("users", "role") && m.HasColumn("users", "password_hash")
	// v1 predates accounts. Only the operator can identify an unmarked database
	// with certainty. Other forks stored hex digits in the same serial column.
	forkSerials := (forkUsers || os.Getenv("STEP_UI_MIGRATE_FROM") == "kyle") &&
		m.HasColumn("certificates", "serial") && !m.HasColumn("certificates", "serial_format")

	if err := tx.AutoMigrate(&Certificate{}, &InventoryMetadata{}, &AuditEvent{}, &CASettings{}, &AdminUser{}, &AdminSession{}, &CertificateArtifact{}, &sessionPolicy{}, &SSOHealth{}, &Operation{}, &OperationKey{}, &OperationAuthority{}); err != nil {
		return err
	}
	if err := tx.Exec("CREATE UNIQUE INDEX IF NOT EXISTS unique_pending_intent ON operations(scope,intent) WHERE " + pending).Error; err != nil {
		return err
	}
	// Pre-upgrade SSO sessions have no refresh state. Local sessions
	// retain their original expiry, including on subsequent restarts.
	if legacySSO {
		ids := tx.Model(&AdminUser{}).Select("id").Where("auth_source = ?", AuthSourceOIDC)
		if err := tx.Where("admin_id IN (?)", ids).Delete(&AdminSession{}).Error; err != nil {
			return err
		}
	}
	hours := DefaultSessionHours
	if forkUsers {
		hours = 72
	}
	policy := sessionPolicy{ID: 1}
	if err := tx.Attrs(sessionPolicy{Hours: hours}).FirstOrCreate(&policy).Error; err != nil {
		return err
	}
	if forkUsers {
		if err := importForkUsers(tx); err != nil {
			return err
		}
	}
	if forkSerials {
		if err := tx.Exec("UPDATE certificates SET serial_format = 'decimal' WHERE COALESCE(serial_format, '') = '' AND serial <> '' AND serial NOT GLOB '*[^0-9]*'").Error; err != nil {
			return err
		}
		// The fork used step ca certificate's default P-256 key for server issuance.
		if err := tx.Exec("UPDATE certificates SET key_type = 'ec-p256' WHERE key_strategy = 'server' AND COALESCE(key_type, '') = ''").Error; err != nil {
			return err
		}
	}
	return tx.Model(&Certificate{}).Where("status = ? AND (serial IS NULL OR serial = '')", "revoked").UpdateColumn("status", "unverified").Error
}

func importForkUsers(tx *gorm.DB) error {
	var users []AdminUser
	if err := tx.Table("users").Order("id").Find(&users).Error; err != nil {
		return err
	}
	issuer := os.Getenv("OIDC_ISSUER_URL")
	if tx.Migrator().HasTable("app_settings") {
		var values []string
		if err := tx.Table("app_settings").Where("key = ?", "sso").Pluck("value", &values).Error; err != nil {
			return err
		}
		if len(values) > 0 {
			var s struct {
				Issuer string `json:"issuer_url"`
			}
			if err := json.Unmarshal([]byte(values[0]), &s); err != nil {
				return fmt.Errorf("read saved SSO issuer: %w", err)
			}
			if s.Issuer != "" {
				issuer = s.Issuer
			}
		}
	}
	for i := range users {
		u := &users[i]
		if u.AuthSource == "" {
			u.AuthSource = AuthSourceLocal
		}
		if u.Role != RoleAdmin && u.Role != RoleViewer {
			return fmt.Errorf("unrecognized role for fork account %q", u.Username)
		}
		if u.AuthSource != AuthSourceLocal && u.AuthSource != AuthSourceOIDC {
			return fmt.Errorf("unrecognized sign-in method for fork account %q", u.Username)
		}
		if u.AuthSource == AuthSourceOIDC {
			if issuer == "" || u.OIDCSubject == nil {
				return fmt.Errorf("missing original provider for OIDC account %q; set OIDC_ISSUER_URL to its original issuer before migration", u.Username)
			}
			u.OIDCIssuer = issuer
		}
		var inUse int64
		if err := tx.Model(&AdminUser{}).Where("id = ?", u.ID).Count(&inUse).Error; err != nil {
			return err
		}
		if inUse > 0 {
			u.ID = 0
		}
		if err := tx.Create(u).Error; err != nil {
			return fmt.Errorf("import fork account %q (check for a duplicate upstream username): %w", u.Username, err)
		}
	}
	// Old fork sessions were plaintext bearer credentials. Keep accounts and
	// passwords, and require a fresh authenticated, host-only session.
	if tx.Migrator().HasTable("sessions") {
		if err := tx.Migrator().DropTable("sessions"); err != nil {
			return err
		}
	}
	return tx.Migrator().DropTable("users")
}

// VACUUM INTO includes committed WAL pages. Link a completed private snapshot
// into place so a failed copy can never be mistaken for a usable rollback.
func backupBeforeMigration(database *gorm.DB, path string) error {
	m := database.Migrator()
	if !m.HasTable("certificates") && !m.HasTable("users") && !m.HasTable("admin_users") {
		return nil
	}
	if m.HasColumn("admin_users", "role") && !m.HasTable("users") {
		return nil
	}
	target := path + ".before-kyle-upgrade.bak"
	if info, err := os.Stat(target); err == nil {
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("invalid existing backup %s", target)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".step-ui-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := temp.Close(); err != nil {
		return err
	}
	if err := database.Exec("VACUUM INTO ?", temp.Name()).Error; err != nil {
		return err
	}
	if err := os.Link(temp.Name(), target); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}
