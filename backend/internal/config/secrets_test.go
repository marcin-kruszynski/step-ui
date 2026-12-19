package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var retiredTokenOptions = []string{
	"STEP_UI_RETIRED_API_TOKEN", "API_AUTH_TOKEN", "API_AUTH_TOKEN_FILE",
	"NEXT_PUBLIC_API_AUTH_TOKEN", "NEXT_PUBLIC_API_AUTH_TOKEN_FILE",
}

func clearRetiredTokenOptions(t *testing.T) {
	for _, name := range retiredTokenOptions {
		t.Setenv(name, "")
	}
}

func TestRetiredTokenBlocksStartup(t *testing.T) {
	clearRetiredTokenOptions(t)
	// Migration errors must take precedence over secret file errors.
	t.Setenv("INITIAL_ADMIN_PASSWORD", "")
	t.Setenv("INITIAL_ADMIN_PASSWORD_FILE", filepath.Join(t.TempDir(), "missing"))
	for _, name := range retiredTokenOptions {
		t.Run(name, func(t *testing.T) {
			const private = "/private/test-value"
			t.Setenv(name, private)
			cfg, err := Load()
			if cfg != nil || err == nil || !strings.Contains(err.Error(), "docs/migration.md#api-auth-token") ||
				strings.Contains(err.Error(), private) {
				t.Fatal("expected a redacted migration error")
			}
		})
	}
}

func TestSecretFiles(t *testing.T) {
	clearRetiredTokenOptions(t)
	t.Setenv("BUNDLED_CA_CONNECTION", "")
	dir := t.TempDir()
	const secret = "  test\nvalue "
	for name, contents := range map[string]string{
		"PROVISIONER_PASSWORD":   secret + "\r\n\n",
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
	if cfg.ProvisionerPassword != secret ||
		cfg.InitialAdminPassword != "admin" || cfg.OIDCClientSecret != "oidc" ||
		cfg.SettingsKeyFile != "key-path" {
		t.Fatal("incorrect file configuration")
	}

	path := filepath.Join(dir, "private-path")
	t.Setenv("PROVISIONER_PASSWORD_FILE", path)
	t.Setenv("BUNDLED_CA_CONNECTION", "connection.json")
	t.Setenv("INITIAL_ADMIN_PASSWORD_FILE", path)
	t.Setenv("INITIAL_ADMIN_PASSWORD", "direct")
	cfg, err = Load()
	if err != nil || cfg.InitialAdminPassword != "direct" {
		t.Fatal("direct and bundled credentials must bypass files")
	}
	t.Setenv("INITIAL_ADMIN_PASSWORD", "")
	for _, contents := range []string{"missing", "", "\r\n"} {
		if contents != "missing" {
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if cfg, err := Load(); cfg != nil || err == nil || !strings.Contains(err.Error(), "INITIAL_ADMIN_PASSWORD_FILE") || strings.Contains(err.Error(), path) || strings.Contains(err.Error(), secret) {
			t.Fatal("expected a redacted file error")
		}
	}
}
