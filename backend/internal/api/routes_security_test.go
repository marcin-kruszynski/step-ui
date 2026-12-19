package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestProtectedRoutesRejectAnonymousRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const trustedOrigin = "https://step-ui.mjm.internal"

	// These requests must be rejected by authentication middleware
	// before reaching any handler or database operation.
	router := gin.New()

	if err := router.SetTrustedProxies(nil); err != nil {
		t.Fatal(err)
	}

	handlers := &Handlers{}
	SetupRoutes(router, handlers, trustedOrigin)

	tests := []struct {
		name   string
		method string
		path   string
	}{
		{"list certificates", http.MethodGet, "/api/certs"},
		{"archived certificates", http.MethodGet, "/api/certs/archived"},
		{"certificate details", http.MethodGet, "/api/certs/example"},
		{"CA settings", http.MethodGet, "/api/settings/ca"},
		{"issue certificate", http.MethodPost, "/api/certs/issue"},
		{"sign CSR", http.MethodPost, "/api/certs/sign-csr"},
		{"renew certificate", http.MethodPost, "/api/certs/example/renew"},
		{"revoke certificate", http.MethodPost, "/api/certs/example/revoke"},
		{"archive certificate", http.MethodPost, "/api/certs/example/archive"},
		{"restore certificate", http.MethodPost, "/api/certs/example/restore"},
		{"update CA settings", http.MethodPut, "/api/settings/ca"},
		{"current administrator", http.MethodGet, "/api/auth/me"},
		{"logout", http.MethodPost, "/api/auth/logout"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)

			if tt.method != http.MethodGet {
				req.Header.Set("Origin", trustedOrigin)
			}

			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			if recorder.Code != http.StatusUnauthorized {
				t.Fatalf(
					"%s %s returned %d, want 401",
					tt.method,
					tt.path,
					recorder.Code,
				)
			}
		})
	}
}

func TestPublicAuthConfigOnlyExposesSSODisplaySettings(t *testing.T) {
	const origin = "https://ui.example.test"
	h := &Handlers{}
	sso := &SSOManager{}
	sso.set(NewOIDCAuth(OIDCOptions{ProviderName: "Example", ClientSecret: "private"}, origin, nil))
	h.SetSSO(sso)
	router := gin.New()
	SetupRoutes(router, h, origin)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/config", nil))
	var body map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
		len(body) != 2 || body["oidc_enabled"] != true || body["oidc_provider_name"] != "Example" {
		t.Fatal("expected only public SSO metadata without a session")
	}
}

func TestPublicAuthConfigWithSSODisabled(t *testing.T) {
	h := &Handlers{}
	h.SetSSO(&SSOManager{})
	router := gin.New()
	SetupRoutes(router, h, "https://ui.example.test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/config", nil))
	var body map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
		len(body) != 2 || body["oidc_enabled"] != false || body["oidc_provider_name"] != "" {
		t.Fatal("expected only disabled SSO metadata without a session")
	}
}

func TestLegacyBearerCannotReplaceSession(t *testing.T) {
	for _, origin := range []string{"http://localhost:3000", "https://ui.example.test"} {
		router := gin.New()
		SetupRoutes(router, &Handlers{}, origin)
		for _, path := range []string{"/api/auth/me", "/api/certs", "/api/users"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Origin", origin)
			req.Header.Set("Authorization", "Bearer old-operator-token")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s: got %d, want 401", origin, path, w.Code)
			}
		}
	}
}

func TestProtectedRoutesRejectCrossOriginMutations(t *testing.T) {
	gin.SetMode(gin.TestMode)

	router := gin.New()
	SetupRoutes(
		router,
		&Handlers{},
		"https://step-ui.mjm.internal",
	)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/certs/issue",
		nil,
	)
	req.Header.Set("Origin", "https://attacker.example")
	req.Header.Set("Authorization", "Bearer old-operator-token")

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf(
			"cross-origin mutation returned %d, want 403",
			recorder.Code,
		)
	}
}
