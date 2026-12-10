package db

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

func TestRevocationSerial(t *testing.T) {
	for _, tc := range []struct{ raw, format, want string }{
		{"1234", "decimal", "1234"},
		{"1234", "hex", "4660"},
		{"1A", "", "26"},
		{"1234", "", ""},
		{"", "", ""},
		{"junk", "decimal", ""},
		{"-1", "decimal", ""},
	} {
		cert := Certificate{Serial: tc.raw, SerialFormat: tc.format}
		got, err := cert.RevocationSerial()
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("serial %q (%q): got %q, %v", tc.raw, tc.format, got, err)
		}
	}
}

func TestConfirmRevocationCanBeRetried(t *testing.T) {
	d, err := NewDatabase(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := d.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	cert := &Certificate{ID: "original", Serial: "10", Status: "active"}
	if err := d.CreateCertificate(cert); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := d.ConfirmRevocation(cert, "tester"); err != nil {
			t.Fatal(err)
		}
	}
	events, err := d.GetAuditEvents(cert.ID, 10)
	if err != nil || len(events) != 1 || events[0].Who != "tester" {
		t.Fatalf("unexpected audit events: %v, %v", events, err)
	}
	stored, err := d.GetCertificate(cert.ID)
	if err != nil || stored.Status != "revoked" {
		t.Fatalf("unexpected record: %v, %v", stored, err)
	}
	cert.Serial = "11"
	if err := d.ConfirmRevocation(cert, "tester"); err == nil {
		t.Fatal("confirmed a serial different from the one in inventory")
	}
}

func TestRetainedLeafDisambiguatesLegacySerial(t *testing.T) {
	d, err := NewDatabase(filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := d.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(0x1234), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert := &Certificate{ID: "legacy", Serial: "1234", Status: "active"}
	artifact := &CertificateArtifact{CertificateID: cert.ID, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	err = d.CreateCertificateWithArtifact(cert, artifact, &AuditEvent{CertID: cert.ID, Action: "issued", Who: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ raw, want string }{{"1234", "4660"}, {"4660", "4660"}, {"1235", ""}} {
		cert.Serial = tc.raw
		got, err := d.RevocationSerial(cert)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Fatalf("legacy serial %q: %q, %v", tc.raw, got, err)
		}
	}
}

func TestUpgradeMarksLocalOnlyRevocationsUnverified(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.db")
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = old.Exec("CREATE TABLE certificates (id text PRIMARY KEY, cn text, status text); INSERT INTO certificates VALUES ('historical', 'example.test', 'revoked')")
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := NewDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := upgraded.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	cert, err := upgraded.GetCertificate("historical")
	if err != nil {
		t.Fatal(err)
	}
	if cert.Status != "unverified" || cert.Serial != "" {
		t.Fatalf("unexpected migrated certificate: %#v", cert)
	}
}
