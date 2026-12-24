package db

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// Recreate the relevant pre-S02 tables without running the new migration.
func TestS02ClosedCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "before.db")
	open := func(path string) *gorm.DB {
		t.Helper()
		g, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	closeDB := func(g *gorm.DB) {
		t.Helper()
		conn, err := g.DB()
		if err != nil {
			t.Fatal(err)
		}
		if err = conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	old := open(path)
	if err := old.AutoMigrate(&Certificate{}, &AuditEvent{}, &CertificateArtifact{}, &AdminUser{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, v := range []any{
		&Certificate{ID: "a", OwnerUser: "operator", Status: "active", Serial: "10", SerialFormat: "hex", NotAfter: now.Add(time.Hour)},
		&Certificate{ID: "b", OwnerUser: "operator", Status: "revoked", Serial: "10", ArchivedAt: &now},
		&CertificateArtifact{CertificateID: "a", CertPEM: "dummy"},
		&AuditEvent{CertID: "a", Action: "issued", Who: "operator", Timestamp: now},
		&AdminUser{Username: "viewer", Role: RoleViewer},
		&AdminUser{Username: "operator", Role: RoleAdmin},
	} {
		if err := old.Create(v).Error; err != nil {
			t.Fatal(err)
		}
	}
	closeDB(old)
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	check := func(g *gorm.DB) {
		t.Helper()
		for _, query := range []string{
			"SELECT count(*) FROM certificates WHERE id='a' AND owner_user='operator' AND serial_format='hex' AND status='active'",
			"SELECT count(*) FROM certificates WHERE id='b' AND archived_at IS NOT NULL AND status='revoked'",
			"SELECT count(*) FROM audit_events WHERE cert_id='a' AND action='issued'",
			"SELECT count(*) FROM certificate_artifacts WHERE certificate_id='a'",
			"SELECT count(*) FROM admin_users WHERE username='viewer' AND role='viewer'",
			"SELECT count(*) FROM admin_users WHERE username='operator' AND role='admin'",
		} {
			var n int
			if err := g.Raw(query).Scan(&n).Error; err != nil || n != 1 {
				t.Fatal(query, n, err)
			}
		}
	}
	restored := filepath.Join(t.TempDir(), "restored.db")
	if err := os.WriteFile(restored, backup, 0600); err != nil {
		t.Fatal(err)
	}
	g := open(restored)
	check(g)
	if g.Migrator().HasTable(&InventoryMetadata{}) {
		t.Fatal("restore included S02 changes")
	}
	closeDB(g)

	d, err := NewDatabase(restored)
	if err != nil {
		t.Fatal(err)
	}
	r, err := d.InventoryDetail(t.Context(), "a")
	if err != nil || r.Version != 0 || !r.HasCertificate || r.HasChain || r.InventoryOwner != "" {
		t.Fatal(r, err)
	}
	if _, conflict, err := d.SaveMetadata(t.Context(), InventoryMetadata{CertificateID: "a", InventoryOwner: "team"}, "operator"); err != nil || conflict {
		t.Fatal(conflict, err)
	}
	check(d.DB)
	closeDB(d.DB)
}
