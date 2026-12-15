package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretFiles(t *testing.T) {
	t.Setenv("BUNDLED_CA_CONNECTION", "")
	path := filepath.Join(t.TempDir(), "private-path")
	const secret = "  test\nvalue "
	if err := os.WriteFile(path, []byte(secret+"\r\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"PROVISIONER_PASSWORD", "API_AUTH_TOKEN", "INITIAL_ADMIN_PASSWORD", "OIDC_CLIENT_SECRET"} {
		t.Setenv(name, "")
		t.Setenv(name+"_FILE", path)
	}
	t.Setenv("SETTINGS_KEY_FILE", "key-path")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProvisionerPassword != secret || cfg.APIAuthToken != secret || cfg.InitialAdminPassword != secret || cfg.OIDCClientSecret != secret || cfg.SettingsKeyFile != "key-path" {
		t.Fatal("incorrect file configuration")
	}

	t.Setenv("PROVISIONER_PASSWORD_FILE", path+".missing")
	t.Setenv("BUNDLED_CA_CONNECTION", "connection.json")
	t.Setenv("API_AUTH_TOKEN_FILE", path+".missing")
	t.Setenv("API_AUTH_TOKEN", "direct")
	cfg, err = Load()
	if err != nil || cfg.APIAuthToken != "direct" {
		t.Fatal("direct and bundled credentials must bypass files")
	}
	t.Setenv("API_AUTH_TOKEN", "")
	for _, contents := range []string{"missing", "", "\r\n"} {
		if contents != "missing" {
			if err := os.WriteFile(path+".missing", []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if cfg, err := Load(); cfg != nil || err == nil || !strings.Contains(err.Error(), "API_AUTH_TOKEN_FILE") || strings.Contains(err.Error(), path) || strings.Contains(err.Error(), secret) {
			t.Fatal("expected a redacted file error")
		}
	}
}
