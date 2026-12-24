package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/step"
)

const auditOrigin = "https://ui.example.test"

func auditServer(t *testing.T) (*db.Database, *gin.Engine, string) {
	t.Helper()
	_, database := setupAuthHTTPTest(t)
	token, err := auth.CreateSession(database.DB, 1)
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Next()
		if c.Request.Method == "POST" && c.Writer.Status() == http.StatusOK && !c.GetBool("certificateAuditRecorded") {
			t.Error("committed certificate operation was not marked as audited")
		}
	})
	SetupRoutes(router, NewHandlers(database, &step.StepClient{CARootFingerprint: strings.Repeat("ab", 32), MaxDuration: 24 * time.Hour}), auditOrigin)
	return database, router, token
}

func auditRequest(t *testing.T, router *gin.Engine, token, method, path, body string, status int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
	req.Header.Set("Origin", auditOrigin)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != status || strings.Contains(w.Body.String(), "SECRET-CLI") {
		t.Fatalf("%s returned %d (want %d) or leaked CLI output", path, w.Code, status)
	}
	return w
}

func TestAuditAccessAndHistory(t *testing.T) {
	database, router, admin := auditServer(t)
	viewer := db.AdminUser{Username: "viewer", Role: db.RoleViewer}
	if err := database.DB.Create(&viewer).Error; err != nil {
		t.Fatal(err)
	}
	token, err := auth.CreateSession(database.DB, viewer.ID)
	if err != nil {
		t.Fatal(err)
	}
	for session, code := range map[string]int{"": 401, token: 403} {
		auditRequest(t, router, session, "GET", "audit", "", code)
		auditRequest(t, router, session, "POST", "certs/issue", "{}", code)
	}
	check := func(params string, more bool, ids ...uint) {
		t.Helper()
		w := auditRequest(t, router, admin, "GET", "audit"+params, "", 200)
		if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "SECRET") || strings.Contains(w.Body.String(), "details") {
			t.Fatal("unsafe history response")
		}
		var page struct {
			Events  []auditEntry
			HasMore bool `json:"has_more"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || page.Events == nil || len(page.Events) != len(ids) || page.HasMore != more {
			t.Fatalf("%s: unexpected page size, pagination or encoding", params)
		}
		for i, entry := range page.Events {
			if entry.ID != ids[i] || entry.Result == "" || entry.Action == "" {
				t.Fatalf("%s: unexpected audit entry", params)
			}
			if entry.ID == 3 && (entry.Reason != "CA operation failed" || entry.CertID != "cert-2" || entry.Who != "Alice") {
				t.Fatal("missing audit context")
			}
		}
	}
	check("", false)
	now := time.Now().UTC().Truncate(time.Second)
	events := []db.AuditEvent{
		{Who: "Alice", Action: "issued", Details: "CN: SECRET", Timestamp: now},
		{Who: "system", Action: "expiry_alert", Details: "https://SECRET@host", Timestamp: now.Add(-time.Hour).In(time.FixedZone("test", 7200))},
		{Who: "Alice", Action: "revoke_failed", CertID: "cert-2", Details: "ca_error", Timestamp: now},
		{Who: "Bob", Action: "delivery_failed", CertID: "cert-2", Details: "SECRET packaging output", Timestamp: now},
		{Who: "Bob", Action: "sign_failed", Details: "SECRET-CLI", Timestamp: now},
		{Action: "SECRET unknown action", Details: "SECRET"},
	}
	if err := database.DB.Create(&events).Error; err != nil {
		t.Fatal(err)
	}
	check("?limit=3", true, 5, 4, 3)
	check("?limit=3&offset=3", false, 1, 2, 6)
	check("?q=aLiCe", false, 3, 1)
	check("?q=cert-2&result=failure&action=revoke", false, 3)
	check("?q=cert-2&result=success", false)
	check("?result=failure", false, 5, 4, 3)
	check("?result=failure&limit=1&offset=1", true, 4)
	check("?result=failure&limit=1&offset=2", false, 3)
	check("?action=alert&result=recorded", false, 2)
	check("?action=issue&result=recorded", false)
	check("?result=success", false, 1)
	check("?result=recorded", false, 2, 6)
	check("?action=delivery_failed&result=failure", false, 4)
	check("?action=delivery&result=success", false)
	check("?q=SECRET", false)
	check("?q=%25", false)
	for _, invalid := range []string{"limit=0", "limit=101", "limit=one", "offset=-1", "offset=2147483648", "action=bogus", "result=bogus", "q=" + strings.Repeat("x", 129)} {
		auditRequest(t, router, admin, "GET", "audit?"+invalid, "", 400)
	}
}

// Supply a disposable CLI and a synthetic certificate. No real CA, config or
// provisioner is involved, including when a command unexpectedly changes.
func auditStep(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(42), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_LEAF", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	script := `#!/bin/sh
case "$2" in
  certificate|sign|revoke) if [ "$TEST_FAIL" = yes ]; then echo SECRET-CLI >&2; exit 1; fi ;;
esac
case "$2" in
  root|revoke) exit 0 ;;
  token) echo eySECRET ;;
  certificate) echo "$TEST_KEY" > "$5"; echo "$TEST_LEAF" > "$4" ;;
  sign) echo "$TEST_LEAF" > "$4" ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "step"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "SECRET.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(SignCSRRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestCertificateAuditOutcomes(t *testing.T) {
	database, router, token := auditServer(t)
	csr := auditStep(t)
	var alerts []string
	database.OnCertificate = func(event db.CertificateEvent) { alerts = append(alerts, event.Action) }
	source := db.Certificate{ID: "source", CN: "SECRET.test", Status: "active", KeyStrategy: "server", SANs: "[]", NotAfter: time.Now().Add(time.Hour), Serial: "123", SerialFormat: "decimal"}
	if err := database.CreateCertificate(&source); err != nil {
		t.Fatal(err)
	}
	const issue = `{"cn":"SECRET.test","sans":["SECRET.test"],"pfx_password":"SECRET-password"}`
	count := 0
	check := func(path, body string, status int, action, reason, id string) {
		t.Helper()
		before := time.Now()
		auditRequest(t, router, token, "POST", "certs/"+path, body, status)
		count++
		var events []db.AuditEvent
		if err := database.DB.Order("id").Find(&events).Error; err != nil || len(events) != count {
			t.Fatalf("%s: %d audit events, want %d (%v)", path, len(events), count, err)
		}
		event := events[count-1]
		if event.Who != "testadmin" || event.Action != action || event.Timestamp.Before(before) || event.Timestamp.After(time.Now()) ||
			(status >= 400 && (event.Details != reason || event.CertID != id)) || (status == 200 && event.CertID == "") {
			t.Fatalf("%s: wrong actor, action, timestamp, target or reason", path)
		}
		for _, secret := range []string{"SECRET", "CERTIFICATE REQUEST", "PRIVATE KEY", token, strings.Split(os.Getenv("TEST_KEY"), "\n")[1]} {
			if strings.Contains(event.Details, secret) {
				t.Fatalf("%s: sensitive audit details", path)
			}
		}
	}
	t.Setenv("TEST_FAIL", "yes")
	check("issue", "{", 400, "issue_failed", "invalid_request", "")
	check("issue", `{"cn":"SECRET","not_after_days":2}`, 400, "issue_failed", "validity", "")
	check("sign-csr", `{"csr_pem":"SECRET"}`, 400, "sign_failed", "invalid_csr", "")
	check("SECRET-path/revoke", "", 404, "revoke_failed", "not_found", "")
	check("source/renew", "null", 400, "renew_failed", "invalid_request", "source")
	if err := database.CreateCertificate(&db.Certificate{ID: "legacy"}); err != nil {
		t.Fatal(err)
	}
	check("legacy/revoke", "", 409, "revoke_failed", "serial", "legacy")
	check("issue", issue, 500, "issue_failed", "ca_issue", "")
	check("sign-csr", csr, 500, "sign_failed", "ca_sign", "")
	check("source/renew", "", 500, "renew_failed", "ca_issue", "source")
	check("source/revoke", "", 502, "revoke_failed", "ca_revoke", "source")

	t.Setenv("TEST_FAIL", "no")
	// Force only the transactional success audit to fail. The inventory insert
	// rolls back before the separate failure event is written.
	if err := database.DB.Exec("CREATE TRIGGER reject_issue BEFORE INSERT ON audit_events WHEN NEW.action='issued' BEGIN SELECT RAISE(FAIL, 'test'); END").Error; err != nil {
		t.Fatal(err)
	}
	check("issue", issue, 500, "issue_failed", "inventory", "")
	var n int64
	if err := database.DB.Model(&db.Certificate{}).Where("id NOT IN ?", []string{"source", "legacy"}).Count(&n).Error; err != nil || n != 0 || len(alerts) != 0 {
		t.Fatal("failed attempt changed inventory or notified observers")
	}
	if err := database.DB.Exec("DROP TRIGGER reject_issue").Error; err != nil {
		t.Fatal(err)
	}
	check("issue", issue, 200, "issued", "", "")
	check("sign-csr", csr, 200, "signed_csr", "", "")
	check("source/renew", "", 200, "renewed", "", "")
	check("source/revoke", "", 200, "revoked", "", "")
	check("source/renew", "", 409, "renew_failed", "ineligible", "source")
	if strings.Join(alerts, ",") != "issued,signed_csr,renewed,revoked" {
		t.Fatal(alerts)
	}
}

func TestAuditSafeFailureReasons(t *testing.T) {
	for _, tc := range []struct{ action, details, want string }{
		{"issue_failed", "ca_issue", "Failed to issue certificate"},
		{"sign_failed", "ca_sign", "Failed to sign CSR"},
		{"revoke_failed", "ca_revoke", "CA revocation failed"},
		{"renew_failed", "ca_error", "CA operation failed"},
		{"sign_failed", "ca_sign SECRET", ""},
		{"delivery_failed", "Private key bundle unavailable for serial 123, stage: zip_pack", "Could not package ZIP"},
		{"delivery_failed", "Private key bundle unavailable for serial 123, stage: SECRET", "Certificate delivery failed"},
	} {
		entry := publicAuditEntry(db.AuditEvent{Action: tc.action, Details: tc.details})
		if entry.Result != "failure" || entry.Reason != tc.want {
			t.Errorf("%s: wrong result or unsafe reason", tc.action)
		}
	}
}

func TestAuditInterruptedOperation(t *testing.T) {
	database, router, token := auditServer(t)
	h := NewHandlers(database, nil)
	for status, reason := range map[int]string{408: "canceled", 504: "timeout"} {
		path := "test-" + reason
		router.POST("/api/"+path, h.RequireAdmin(), func(c *gin.Context) {
			defer h.auditCertificateFailure(c, "sign_failed")
			c.Set("certificateFailureReason", "ca_error")
			c.Status(status)
		})
		auditRequest(t, router, token, "POST", path, "", status)
		var event db.AuditEvent
		if err := database.DB.Last(&event).Error; err != nil || event.Details != reason {
			t.Fatalf("HTTP %d: unexpected reason %q (%v)", status, event.Details, err)
		}
	}
}

func TestAuditUnavailable(t *testing.T) {
	database, router, token := auditServer(t)
	if err := database.DB.Exec("DROP TABLE audit_events").Error; err != nil {
		t.Fatal(err)
	}
	// A secondary audit error must not replace the original client error.
	auditRequest(t, router, token, "POST", "certs/issue", "{}", 400)
	w := auditRequest(t, router, token, "GET", "audit", "", 500)
	if strings.Contains(w.Body.String(), "audit_events") {
		t.Fatal("audit response exposed database diagnostics")
	}
}
