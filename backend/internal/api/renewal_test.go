package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"step-ca-webui/internal/db"
	"step-ca-webui/internal/step"
)

func TestRenewalValidatesEditedParameters(t *testing.T) {
	_, database := setupAuthHTTPTest(t)
	source := db.Certificate{
		ID: "source", CN: "host.test", SANs: "[]", Status: "active",
		KeyStrategy: "server", KeyType: "ec-p256", NotAfter: time.Now().Add(24 * time.Hour),
	}
	if err := database.CreateCertificate(&source); err != nil {
		t.Fatal(err)
	}
	h := NewHandlers(database, &step.StepClient{MaxDuration: 30 * 24 * time.Hour})
	router := gin.New()
	router.POST("/certs/:id/renew", h.RenewCertificate)
	for _, tc := range []struct{ body, message string }{
		{`{"not_after_days":31}`, "The CA allows up to"},
		{`{"key_type":"invalid"}`, "Unsupported certificate key type"},
		{`{"format":"pfx"}`, "PFX requires"},
		{`{"not_after_days":-1}`, "NotAfterDays"},
		{`{"cn":""}`, "Enter a common name"},
		{`{"cn":"   "}`, "Enter a common name"},
		{`{"cn":"-new"}`, "can't start with a hyphen"},
		{`{"cn":`, "unexpected EOF"},
		{`null`, "Expected renewal parameters"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/certs/source/renew", strings.NewReader(tc.body))
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.message) {
			t.Errorf("renew %s: got %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}
}
