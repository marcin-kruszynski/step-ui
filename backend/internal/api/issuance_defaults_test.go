package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/step"
)

func TestSavedIssuanceDefaults(t *testing.T) {
	database, err := db.NewDatabase(filepath.Join(t.TempDir(), "certs.db"))
	if err != nil {
		t.Fatal(err)
	}
	sql, err := database.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sql.Close() })
	client := &step.StepClient{MaxDuration: 90 * 24 * time.Hour}
	h := NewHandlers(database, client)
	router := gin.New()
	router.GET("/settings", h.GetCASettings)
	router.PUT("/settings", h.UpdateCASettings)

	check := func(body string, status int, key string, days int) {
		t.Helper()
		method := "PUT"
		if body == "" {
			method = "GET"
		}
		req := httptest.NewRequest(method, "/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, body, w.Code, w.Body)
		}
		if status == 200 {
			var result db.CASettings
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.DefaultKeyType != key || result.DefaultValidityDays != days {
				t.Fatalf("unexpected defaults: %s", w.Body)
			}
		}
	}
	check("", 200, "ec-p384", 0)
	check(`{"default_key_type":"ml-dsa-65","default_validity_days":47}`, 200, "ml-dsa-65", 47)
	check(`{"retain_certificates":true}`, 200, "ml-dsa-65", 47)
	for _, invalid := range []string{
		`{"default_key_type":"unknown"}`,
		`{"default_key_type":"rsa-3072","default_validity_days":91}`,
		`{"default_validity_days":-1}`,
		`{"default_validity_days":1.5}`,
	} {
		check(invalid, 400, "", 0)
	}
	check("", 200, "ml-dsa-65", 47)
	client.MaxDuration = 12 * time.Hour
	check("", 200, "ml-dsa-65", 0)
	client.MaxDuration = 0
	check(`{"default_validity_days":0}`, 200, "ml-dsa-65", 0)
	check("", 200, "ml-dsa-65", 0)
}
