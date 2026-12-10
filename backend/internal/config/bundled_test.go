package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadBundledCA(t *testing.T) {
	cfg := Config{CARootFingerprint: "previous", ProvisionerPassword: "previous"}
	path := filepath.Join(t.TempDir(), "connection.json")
	if err := cfg.LoadBundledCA(path); err == nil {
		t.Fatal("missing connection accepted")
	}
	fp := strings.Repeat("AB", 32)
	for _, invalid := range []string{"{", `{"password":"secret"}`, `{"fingerprint":"` + fp + `"}`} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if err := cfg.LoadBundledCA(path); err == nil {
			t.Fatal("incomplete connection accepted")
		}
		if cfg.CARootFingerprint != "previous" || cfg.ProvisionerPassword != "previous" {
			t.Fatal("credentials partially replaced after failed validation")
		}
	}
	if err := os.WriteFile(path, []byte(`{"fingerprint":"`+fp+`","password":"bundled-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.LoadBundledCA(path); err != nil {
		t.Fatal(err)
	}
	if cfg.CARootFingerprint != strings.ToLower(fp) || cfg.ProvisionerPassword != "bundled-secret" {
		t.Fatal("bundled credentials not loaded")
	}
}
