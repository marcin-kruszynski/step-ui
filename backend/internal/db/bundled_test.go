package db

import (
	"path/filepath"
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
