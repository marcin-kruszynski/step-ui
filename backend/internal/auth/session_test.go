package auth

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"step-ca-webui/internal/db"
)

func TestSessionLifecycle(t *testing.T) {
	database, err := db.NewDatabase(filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}

	admin := db.AdminUser{
		Username:     "sessionadmin",
		PasswordHash: "test-hash",
	}
	if err := database.DB.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}

	token, err := CreateSession(database.DB, admin.ID)
	if err != nil {
		t.Fatal(err)
	}

	if len(token) != 43 {
		t.Fatalf("expected 43-character token, got %d", len(token))
	}

	hash := sha256.Sum256([]byte(token))
	expectedHash := hex.EncodeToString(hash[:])

	var session db.AdminSession
	if err := database.DB.First(&session).Error; err != nil {
		t.Fatal(err)
	}

	if session.TokenHash != expectedHash {
		t.Fatal("database does not contain expected token hash")
	}

	if session.TokenHash == token {
		t.Fatal("raw session token was stored")
	}

	if session.ExpiresAt.Before(time.Now()) {
		t.Fatal("new session is already expired")
	}

	foundAdmin, err := ValidateSession(database.DB, token)
	if err != nil {
		t.Fatal(err)
	}

	if foundAdmin.ID != admin.ID {
		t.Fatal("session resolved to incorrect administrator")
	}

	if err := RevokeSession(database.DB, token); err != nil {
		t.Fatal(err)
	}

	if _, err := ValidateSession(database.DB, token); err == nil {
		t.Fatal("revoked session remained valid")
	}
}

func TestSessionTokensAreUnique(t *testing.T) {
	database, err := db.NewDatabase(filepath.Join(t.TempDir(), "unique.db"))
	if err != nil {
		t.Fatal(err)
	}

	admin := db.AdminUser{
		Username:     "uniqueadmin",
		PasswordHash: "test-hash",
	}
	if err := database.DB.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}

	first, err := CreateSession(database.DB, admin.ID)
	if err != nil {
		t.Fatal(err)
	}

	second, err := CreateSession(database.DB, admin.ID)
	if err != nil {
		t.Fatal(err)
	}

	if first == second {
		t.Fatal("two sessions received identical tokens")
	}
}

func TestExpiredSessionRejected(t *testing.T) {
	database, err := db.NewDatabase(filepath.Join(t.TempDir(), "expired.db"))
	if err != nil {
		t.Fatal(err)
	}

	admin := db.AdminUser{
		Username:     "expiredadmin",
		PasswordHash: "test-hash",
	}
	if err := database.DB.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}

	token, err := CreateSession(database.DB, admin.ID)
	if err != nil {
		t.Fatal(err)
	}

	if err := database.DB.Model(&db.AdminSession{}).
		Where("admin_id = ?", admin.ID).
		Update("expires_at", time.Now().Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}

	if _, err := ValidateSession(database.DB, token); err == nil {
		t.Fatal("expired session was accepted")
	}
}

func TestInvalidSessionRejected(t *testing.T) {
	database, err := db.NewDatabase(filepath.Join(t.TempDir(), "invalid.db"))
	if err != nil {
		t.Fatal(err)
	}

	for _, token := range []string{
		"",
		"invalid",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
		"___________________________________________",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
	} {
		if _, err := ValidateSession(database.DB, token); err == nil {
			t.Fatalf("invalid token %q was accepted", token)
		}
	}
}

// Older Step UI sessions could last 12 or 72 hours. Reopening must neither
// resurrect them nor revoke the local recovery account's sessions.
func TestUpgradeExpiresOnlyLegacySSO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	_, err = old.Exec(`
		CREATE TABLE admin_users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT NOT NULL, role TEXT, auth_source TEXT, oidc_issuer TEXT, oidc_subject TEXT);
		INSERT INTO admin_users VALUES (1,'local','test','admin','local','',NULL), (2,'sso','','admin','oidc','https://id.example.test','alice');
		CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, token_hash TEXT NOT NULL, expires_at DATETIME NOT NULL, created_at DATETIME);
		CREATE TABLE session_policies (id INTEGER PRIMARY KEY, hours INTEGER NOT NULL);
		INSERT INTO session_policies VALUES (1,72);`)
	if err != nil {
		t.Fatal(err)
	}
	makeSession := func(id int) string {
		t.Helper()
		token, err := GenerateSessionToken()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		if _, err := old.Exec("INSERT INTO admin_sessions (admin_id,token_hash,expires_at,created_at) VALUES (?,?,?,?)", id, sessionTokenHash(token), now.Add(72*time.Hour), now); err != nil {
			t.Fatal(err)
		}
		return token
	}
	local, first, second := makeSession(1), makeSession(2), makeSession(2)
	old.Close()
	for range 2 {
		d, err := db.NewDatabase(path)
		if err != nil {
			t.Fatal(err)
		}
		conn, _ := d.DB.DB()
		if _, err := ValidateSession(d.DB, local); err != nil || d.SessionLifetime != 72*time.Hour {
			t.Fatal("local session or policy changed")
		}
		for _, token := range []string{first, second} {
			if _, err := ValidateSession(d.DB, token); err != ErrInvalidSession {
				t.Fatal("legacy SSO still accepted")
			}
		}
		var user db.AdminUser
		var active int64
		if d.DB.First(&user, 2).Error != nil || user.OIDCSubject == nil || *user.OIDCSubject != "alice" || user.Role != db.RoleAdmin ||
			d.DB.Model(&db.AdminSession{}).Where("admin_id = ?", 2).Count(&active).Error != nil || active != 0 {
			t.Fatal("expected preserved identity without sessions")
		}
		conn.Close()
	}
}
