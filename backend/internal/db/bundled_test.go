package db

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundledInventoryKeepsItsIssuer(t *testing.T) {
	d, err := NewDatabase(filepath.Join(t.TempDir(), "certs.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := d.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	for i := 0; i < 2; i++ {
		if err := d.BindBundledCA("first"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.BindBundledCA("different"); err == nil {
		t.Fatal("accepted another issuer")
	}
	settings, err := d.GetCASettings()
	if err != nil || settings.RootFingerprint != "first" {
		t.Fatalf("lost original issuer: %v", err)
	}
	if err := d.CreateCertificate(&Certificate{ID: "existing", CN: "leaf"}); err != nil {
		t.Fatal(err)
	}
	settings.RootFingerprint = ""
	if err := d.SaveCASettings(settings); err != nil {
		t.Fatal(err)
	}
	if err := d.BindBundledCA("new"); err == nil {
		t.Fatal("bound a populated inventory of unknown origin")
	}
}

func TestBundledUpgradeRollsBackOnWrongIssuer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	_, err = old.Exec(`
		CREATE TABLE ca_settings (id INTEGER PRIMARY KEY, root_fingerprint TEXT);
		INSERT INTO ca_settings VALUES (1,'original');
		CREATE TABLE admin_users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT NOT NULL, role TEXT, auth_source TEXT, oidc_issuer TEXT, oidc_subject TEXT);
		INSERT INTO admin_users VALUES (1,'local','test','admin','local','',NULL), (2,'sso','','viewer','oidc','https://id.example.test','alice');
		CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, token_hash TEXT NOT NULL, expires_at DATETIME NOT NULL, created_at DATETIME);
		INSERT INTO admin_sessions VALUES (1,1,'local-hash','2035-01-01',NULL), (2,2,'oidc-hash','2035-01-01',NULL);`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewBundledDatabase(path, "wrong"); err == nil || !strings.Contains(err.Error(), "different CA") {
		t.Fatalf("expected issuer mismatch, got %v", err)
	}
	var sessions, columns int
	if err := old.QueryRow("SELECT count(*) FROM admin_sessions").Scan(&sessions); err != nil || sessions != 2 {
		t.Fatal("failed upgrade changed sessions")
	}
	if err := old.QueryRow("SELECT count(*) FROM pragma_table_info('admin_sessions') WHERE name='oidc_due_at'").Scan(&columns); err != nil || columns != 0 {
		t.Fatal("failed upgrade changed session schema")
	}
	d, err := NewBundledDatabase(path, "original")
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := d.DB.DB()
	defer conn.Close()
	var remaining []AdminSession
	if err := d.DB.Find(&remaining).Error; err != nil || len(remaining) != 1 || remaining[0].AdminID != 1 {
		t.Fatal("expected only the local session after retry")
	}
}
