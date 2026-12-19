package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpgradeForkKeepsIdentitiesSerialsAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certs.db")
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT, auth_source TEXT, oidc_subject TEXT);
		INSERT INTO users VALUES (5,'reader','existing-hash','viewer','local',NULL),(7,'sso-reader','','viewer','oidc','abc');
		CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id INTEGER);
		INSERT INTO sessions VALUES ('old-test-session',5);
		CREATE TABLE certificates (id TEXT PRIMARY KEY, serial TEXT, status TEXT, key_strategy TEXT);
		INSERT INTO certificates VALUES ('server','1234','active','server');
		CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT);
		INSERT INTO app_settings VALUES ('sso','{"issuer_url":"https://id.example.test"}');`); err != nil {
		t.Fatal(err)
	}
	old.Close()
	for run := 0; run < 2; run++ {
		d, err := NewDatabase(path)
		if err != nil {
			t.Fatal(err)
		}
		if d.SessionLifetime != 72*time.Hour {
			t.Fatal("fork session policy changed")
		}
		var users []AdminUser
		if err := d.DB.Order("id").Find(&users).Error; err != nil {
			t.Fatal(err)
		}
		if len(users) != 2 || users[0].ID != 5 || users[0].Role != RoleViewer || users[0].PasswordHash != "existing-hash" ||
			users[1].OIDCIssuer != "https://id.example.test" || users[1].OIDCSubject == nil || *users[1].OIDCSubject != "abc" {
			t.Fatal("fork identities changed")
		}
		cert, err := d.GetCertificate("server")
		if err != nil {
			t.Fatal(err)
		}
		serial, err := d.RevocationSerial(cert)
		if err != nil || serial != "1234" || cert.KeyType != "ec-p256" || cert.KeyDelivery != "" {
			t.Fatalf("certificate: %+v, %v", cert, err)
		}
		if d.DB.Migrator().HasTable("sessions") {
			t.Fatal("old plaintext sessions retained")
		}
		conn, _ := d.DB.DB()
		conn.Close()
	}
	backup := path + ".before-kyle-upgrade.bak"
	fi, err := os.Stat(backup)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("missing private rollback copy", err)
	}
	b, err := sql.Open("sqlite3", backup)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var n int
	if err := b.QueryRow("SELECT count(*) FROM users").Scan(&n); err != nil || n != 2 {
		t.Fatal("backup does not contain original tables", err)
	}
}

func TestMigrationConflictRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hybrid.db")
	d, err := NewDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DB.Create(&AdminUser{Username: "owner", PasswordHash: "original"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := d.DB.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT);
		INSERT INTO users VALUES (1,'other','one','viewer'),(2,'owner','two','admin')`).Error; err != nil {
		t.Fatal(err)
	}
	conn, _ := d.DB.DB()
	conn.Close()
	if _, err := NewDatabase(path); err == nil {
		t.Fatal("conflicting accounts silently combined")
	}
	b, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for table, want := range map[string]int{"users": 2, "admin_users": 1} {
		var n int
		if err := b.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != want {
			t.Fatalf("%s: count %d, %v", table, n, err)
		}
	}
}

func TestUpstreamUpgradeKeepsExistingAdminAndHashedSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upstream.db")
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = old.Exec(`CREATE TABLE admin_users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, password_hash TEXT NOT NULL, created_at DATETIME, updated_at DATETIME);
		INSERT INTO admin_users (id,username,password_hash) VALUES (9,'original','argon-hash');
		CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, token_hash TEXT NOT NULL, expires_at DATETIME NOT NULL,created_at DATETIME);
		INSERT INTO admin_sessions (id,admin_id,token_hash,expires_at) VALUES (7,9,'original-session-hash','2030-01-01 00:00:00+00:00');`)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	d, err := NewDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := d.DB.DB()
	defer connection.Close()
	var user AdminUser
	var session AdminSession
	if err := d.DB.First(&user, 9).Error; err != nil {
		t.Fatal(err)
	}
	if err := d.DB.First(&session, 7).Error; err != nil {
		t.Fatal(err)
	}
	if user.Role != RoleAdmin || !user.IsLocal() || user.PasswordHash != "argon-hash" || session.AdminID != user.ID || session.TokenHash != "original-session-hash" || d.SessionLifetime != 12*time.Hour {
		t.Fatal("upstream account or session changed")
	}
}
