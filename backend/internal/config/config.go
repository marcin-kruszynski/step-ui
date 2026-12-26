package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	MaxCertDuration     string
	CAURL               string
	CARootFingerprint   string
	ProvisionerName     string
	ProvisionerPassword string
	DBPath              string
	Port                int

	// CORSAllowedOrigin is the single origin allowed to call this API from
	// a browser. Defaults to the frontend's own default address rather
	// than "*", which previously let any website's JS make authenticated
	// (from the browser's perspective) requests to this API from a
	// visitor's browser.
	CORSAllowedOrigin string

	// These credentials optionally bootstrap an empty installation instead of the interactive CLI.
	InitialAdminUsername string
	InitialAdminPassword string

	// SettingsKeyFile optionally names the file holding the key that
	// encrypts secrets in the settings store (e.g. a Docker secret at
	// /run/secrets/step_ui_settings_key). Empty = a key file created
	// automatically next to the database. See internal/settings.
	SettingsKeyFile string

	// Legacy OIDC_* settings. SSO is now managed on the Settings page and
	// stored in the database; these are read only so an existing setup can
	// be imported once, on the first start of a version with the settings
	// store (see api.ImportSSOFromEnv). After that they're ignored.
	OIDCIssuerURL    string
	OIDCClientID     string
	OIDCClientSecret string
	// OIDCRedirectURL is the backend's own callback, as the BROWSER reaches
	// it (through any reverse proxy) -- e.g.
	// https://step-ui-api.example.com/api/auth/oidc/callback. Must match the
	// redirect URI registered at the identity provider exactly.
	OIDCRedirectURL string
	// Groups claim values that grant each role. Admin wins if a user is in
	// both. Someone in neither group is refused, even if the identity
	// provider let them through.
	OIDCAdminGroup  string
	OIDCViewerGroup string
	OIDCGroupsClaim string
	// OIDCUsernameClaim picks the claim used as the step-ui username
	// (falls back to email, then sub, if the claim is missing).
	OIDCUsernameClaim string
	OIDCScopes        []string
	// OIDCProviderName is only a label, for the login button.
	OIDCProviderName string
	// OIDCCAFile optionally names a PEM file of extra CA certificates to
	// trust when the backend talks to the identity provider -- only needed
	// if the provider's certificate isn't publicly trusted (e.g. issued by
	// your own step-ca). The container's normal trust store is still used.
	OIDCCAFile string
}

// OIDCEnabled reports whether enough OIDC settings are present to offer SSO.
func (c *Config) OIDCEnabled() bool {
	return c.OIDCIssuerURL != "" && c.OIDCClientID != "" && c.OIDCClientSecret != "" && c.OIDCRedirectURL != ""
}

func Port() int {
	port, _ := strconv.Atoi(getEnv("PORT", "8080"))

	return port
}

func DBPath() string { return getEnv("DB_PATH", "./data/certs.db") }

func Load() (*Config, error) {
	for _, key := range []string{"STEP_UI_LEGACY", "STEP_UI_API_PORT", "STEP_UI_BACKEND_IMAGE", "STEP_UI_FRONTEND_IMAGE", "INTERNAL_BACKEND_URL", "NEXT_PUBLIC_API_URL", "API_URL"} {
		if os.Getenv(key) != "" {
			return nil, fmt.Errorf("obsolete %s: check old API clients and use STEP_UI_ORIGIN and STEP_UI_IMAGE", key)
		}
	}
	// Compose signals presence only. Also check native installs and old overlays
	// before opening any secret files or starting the API.
	for _, name := range []string{
		"STEP_UI_RETIRED_API_TOKEN", "API_AUTH_TOKEN", "API_AUTH_TOKEN_FILE",
		"NEXT_PUBLIC_API_AUTH_TOKEN", "NEXT_PUBLIC_API_AUTH_TOKEN_FILE",
	} {
		if os.Getenv(name) != "" {
			return nil, fmt.Errorf("shared API token support was removed. Restrict backend access before removing " +
				"API_AUTH_TOKEN, API_AUTH_TOKEN_FILE, NEXT_PUBLIC_API_AUTH_TOKEN or NEXT_PUBLIC_API_AUTH_TOKEN_FILE. " +
				"See docs/migration.md#api-auth-token")
		}
	}

	cfg := &Config{
		CAURL:                getEnv("CA_URL", ""),
		CARootFingerprint:    getEnv("CA_ROOT_FINGERPRINT", ""),
		ProvisionerName:      getEnv("PROVISIONER_NAME", "ui-admin"),
		DBPath:               DBPath(),
		Port:                 Port(),
		CORSAllowedOrigin:    getEnv("STEP_UI_ORIGIN", getEnv("CORS_ALLOWED_ORIGIN", "http://localhost:3000")),
		InitialAdminUsername: getEnv("INITIAL_ADMIN_USERNAME", ""),
		SettingsKeyFile:      getEnv("SETTINGS_KEY_FILE", ""),

		OIDCIssuerURL:     getEnv("OIDC_ISSUER_URL", ""),
		OIDCClientID:      getEnv("OIDC_CLIENT_ID", ""),
		OIDCRedirectURL:   getEnv("OIDC_REDIRECT_URL", ""),
		OIDCAdminGroup:    getEnv("OIDC_ADMIN_GROUP", ""),
		OIDCViewerGroup:   getEnv("OIDC_VIEWER_GROUP", ""),
		OIDCGroupsClaim:   getEnv("OIDC_GROUPS_CLAIM", "groups"),
		OIDCUsernameClaim: getEnv("OIDC_USERNAME_CLAIM", "preferred_username"),
		OIDCScopes:        strings.Fields(strings.ReplaceAll(getEnv("OIDC_SCOPES", "openid profile email"), ",", " ")),
		OIDCProviderName:  getEnv("OIDC_PROVIDER_NAME", "SSO"),
		OIDCCAFile:        getEnv("OIDC_CA_FILE", ""),
	}
	// Compose supplies empty strings for unset variables. Only nonempty
	// direct values take precedence over a mounted secret.
	for _, secret := range []struct {
		name  string
		value *string
	}{
		{"PROVISIONER_PASSWORD", &cfg.ProvisionerPassword},
		{"INITIAL_ADMIN_PASSWORD", &cfg.InitialAdminPassword},
		{"OIDC_CLIENT_SECRET", &cfg.OIDCClientSecret},
	} {
		if secret.name == "PROVISIONER_PASSWORD" && os.Getenv("BUNDLED_CA_CONNECTION") != "" {
			continue // LoadBundledCA supplies this credential.
		}
		if err := loadSecret(secret.name, secret.value); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func loadSecret(name string, value *string) error {
	*value = os.Getenv(name)
	fileVar := name + "_FILE"
	path := os.Getenv(fileVar)
	if *value != "" || path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read %s", fileVar)
	}
	*value = strings.TrimRight(string(data), "\r\n")
	if *value == "" {
		return fmt.Errorf("%s is empty", fileVar)
	}
	return nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
