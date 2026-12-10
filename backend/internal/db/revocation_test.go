package db

import (
	"path/filepath"
	"testing"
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
