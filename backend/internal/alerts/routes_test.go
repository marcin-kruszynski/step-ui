package alerts

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"step-ca-webui/internal/api"
	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

func TestAlertAccess(t *testing.T) {
	h := newHarness(t)
	const origin = "https://step-ui.test"
	router := gin.New()
	api.SetupRoutes(router, api.NewHandlers(h.db, nil), origin, h.svc.Routes())

	session := func(role db.Role) string {
		t.Helper()
		user := db.AdminUser{Username: string(role), Role: role}
		if err := h.db.DB.Create(&user).Error; err != nil {
			t.Fatal(err)
		}
		token, err := auth.CreateSession(h.db.DB, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	viewer, admin := session(db.RoleViewer), session(db.RoleAdmin)
	request := func(token, method, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/api/alerts/"+path, strings.NewReader(body))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.AddCookie(&http.Cookie{Name: "__Host-step_ui_session", Value: token})
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		if method == "GET" && want == 200 && w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s may be cached across sessions", path)
		}
		return w.Body.String()
	}
	checkSummary := func(enabled bool, lastCheck any) {
		t.Helper()
		body := request(viewer, "GET", "status", "", 200)
		var got map[string]any
		want := map[string]any{"enabled": enabled, "last_check": lastCheck, "check_interval_minutes": float64(60)}
		if err := json.Unmarshal([]byte(body), &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected viewer status: %s", body)
		}
	}
	checkSummary(false, nil)

	const update = `{"enabled":true,"thresholds":[7],"step_ui_url":"https://private.test","destinations":[
		{"name":"Private broker","type":"mqtt","settings":{"broker":"tcp://broker.test:1883","username":"broker-user"},"secrets":{"password":"broker-secret"}},
		{"name":"Private mail","type":"email","settings":{"host":"mail.test","username":"mail-user","from":"sender@test.invalid","to":"recipient@test.invalid"},"secrets":{"password":"mail-secret"}}
	]}`
	checkConfig := func(body string) {
		t.Helper()
		for _, value := range []string{"broker.test", "broker-user", "mail.test", "mail-user", "recipient@test.invalid"} {
			if !strings.Contains(body, value) {
				t.Errorf("missing admin setting %q", value)
			}
		}
		if strings.Count(body, `"password":"set"`) != 2 || strings.Contains(body, "-secret") || strings.Contains(body, "enc:v1:") {
			t.Error("admin password masking failed")
		}
	}
	checkConfig(request(admin, "PUT", "config", update, 200))
	checkConfig(request(admin, "GET", "config", "", 200))
	if schema := request(admin, "GET", "schema", "", 200); !strings.Contains(schema, "broker") || !strings.Contains(schema, "SMTP") {
		t.Error("missing administrator schema")
	}
	request(admin, "POST", "check", "", 200)
	request(admin, "POST", "destinations/missing/test", "", 502)

	// Seed pre-existing URL credentials directly, independently of save validation.
	cfg, err := h.svc.loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Destinations[0].Settings["broker"] = "tcp://legacy:legacy-secret@broker.test:1883"
	if err := h.store.Put(settingsKey, cfg, "test"); err != nil {
		t.Fatal(err)
	}
	h.svc.lastResult = "Private mail failed"
	h.svc.recordDest(cfg.Destinations[1].ID, errors.New("mail.test rejected recipient@test.invalid"))
	// The harness has no CA URL or fingerprint. This records a local error.
	_, _ = h.svc.trust.Root(t.Context())
	h.addCert("private-id", "upcoming.test", h.clock.Add(time.Hour), "active")
	if err := h.db.DB.Create(&SentAlert{CN: "history.test", Results: "Private broker: failed"}).Error; err != nil {
		t.Fatal(err)
	}
	status := request(admin, "GET", "status", "", 200)
	for _, detail := range []string{"Private mail failed", "mail.test rejected", "CA_ROOT_FINGERPRINT", "upcoming.test", "history.test", "Private broker: failed"} {
		if !strings.Contains(status, detail) {
			t.Errorf("admin status missing %q", detail)
		}
	}
	request("", "GET", "status", "", 401)
	for _, route := range []struct{ method, path string }{
		{"GET", "config"}, {"GET", "schema"}, {"PUT", "config"}, {"POST", "check"}, {"POST", "destinations/missing/test"},
	} {
		if body := request("", route.method, route.path, "", 401); body != `{"error":"Authentication required"}` {
			t.Errorf("unexpected anonymous response for %s %s: %s", route.method, route.path, body)
		}
		if body := request(viewer, route.method, route.path, "", 403); body != `{"error":"Administrator access required"}` {
			t.Errorf("unexpected viewer response for %s %s: %s", route.method, route.path, body)
		}
	}
	checkSummary(true, h.clock.Format(time.RFC3339))

	if err := h.store.Put(settingsKey, "invalid config with private.test", "test"); err != nil {
		t.Fatal(err)
	}
	if body := request(viewer, "GET", "status", "", 500); body != `{"error":"failed to load alert status"}` {
		t.Errorf("unexpected status error: %s", body)
	}
}
