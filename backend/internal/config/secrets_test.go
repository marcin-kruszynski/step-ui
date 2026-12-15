package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretFiles(t *testing.T) {
	t.Setenv("BUNDLED_CA_CONNECTION", "")
	dir := t.TempDir()
	const secret = "  test\nvalue "
	for name, contents := range map[string]string{
		"PROVISIONER_PASSWORD":   "provisioner",
		"API_AUTH_TOKEN":         secret + "\r\n\n",
		"INITIAL_ADMIN_PASSWORD": "admin",
		"OIDC_CLIENT_SECRET":     "oidc",
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, "")
		t.Setenv(name+"_FILE", path)
	}
	t.Setenv("SETTINGS_KEY_FILE", "key-path")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProvisionerPassword != "provisioner" || cfg.APIAuthToken != secret ||
		cfg.InitialAdminPassword != "admin" || cfg.OIDCClientSecret != "oidc" ||
		cfg.SettingsKeyFile != "key-path" {
		t.Fatal("incorrect file configuration")
	}

	path := filepath.Join(dir, "private-path")
	t.Setenv("PROVISIONER_PASSWORD_FILE", path)
	t.Setenv("BUNDLED_CA_CONNECTION", "connection.json")
	t.Setenv("API_AUTH_TOKEN_FILE", path)
	t.Setenv("API_AUTH_TOKEN", "direct")
	cfg, err = Load()
	if err != nil || cfg.APIAuthToken != "direct" {
		t.Fatal("direct and bundled credentials must bypass files")
	}
	t.Setenv("API_AUTH_TOKEN", "")
	for _, contents := range []string{"missing", "", "\r\n"} {
		if contents != "missing" {
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if cfg, err := Load(); cfg != nil || err == nil || !strings.Contains(err.Error(), "API_AUTH_TOKEN_FILE") || strings.Contains(err.Error(), path) || strings.Contains(err.Error(), secret) {
			t.Fatal("expected a redacted file error")
		}
	}
}
