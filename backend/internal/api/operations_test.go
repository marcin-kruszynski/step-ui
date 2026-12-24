//go:build unix

package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

func opRouter(h *Handlers) *gin.Engine {
	r := gin.New()
	r.Use(h.RequireAdmin())
	r.POST("/issue", h.IssueCertificate)
	r.POST("/csr", h.SignCSR)
	r.POST("/:id/renew", h.RenewCertificate)
	r.GET("/status", h.OperationStatus)
	r.GET("/me", h.GetCurrentAdmin)
	return r
}

func opRequest(r http.Handler, cookie *http.Cookie, path, key, body, marker string) *httptest.ResponseRecorder {
	method := "POST"
	if path == "/status" || path == "/me" {
		method = "GET"
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.AddCookie(cookie)
	req.Header.Set(keyHeader, key)
	if marker != "" {
		req.Header.Set(sessionHeader, marker)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestOperationConcurrentReplay(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "example.test"}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := json.Marshal(SignCSRRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
	for _, tc := range []struct{ path, body, command string }{
		{"/issue", `{"cn":"example.test","retain_certificate":true}`, "ca certificate"},
		{"/source/renew", "", "ca certificate"},
		{"/csr", string(csr), "ca sign"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f := setupDelivery(t)
			dir := filepath.Dir(f.calls)
			// Add a CSR branch to the isolated executor.
			path := filepath.Join(dir, "step")
			script, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, []byte(strings.Replace(string(script), `"ca certificate")`, `"ca sign") printf '%s' "$LEAF" > "$4" ;;
 "ca certificate")`, 1)), 0700); err != nil {
				t.Fatal(err)
			}
			if err = f.db.CreateCertificate(&db.Certificate{ID: "source", CN: "example.test", SANs: "[]", Status: "active", KeyStrategy: "server", NotAfter: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			r := opRouter(f.Handlers)
			var wg sync.WaitGroup
			start := make(chan struct{})
			replies := make(chan *httptest.ResponseRecorder, 2)
			for range 2 {
				wg.Add(1)
				go func() { defer wg.Done(); <-start; replies <- opRequest(r, f.cookie, tc.path, "same", tc.body, "") }()
			}
			close(start)
			wg.Wait()
			close(replies)
			originals := 0
			for w := range replies {
				if w.Code != 200 && w.Code != 202 {
					t.Fatalf("HTTP %d", w.Code)
				}
				if !strings.Contains(w.Body.String(), `"operation"`) {
					originals++
				}
			}
			if originals != 1 || len(f.notifications) != 1 {
				t.Fatal("expected one first response and one notification")
			}
			if err = f.db.DB.Model(&db.Certificate{}).Where("id = ?", "source").Update("status", "revoked").Error; err != nil {
				t.Fatal(err)
			}
			reopened, err := db.NewDatabase(filepath.Join(dir, "inventory.db"))
			if err != nil {
				t.Fatal(err)
			}
			pool, _ := reopened.DB.DB()
			defer pool.Close()
			r = opRouter(NewHandlers(reopened, f.stepClient))
			for _, p := range []string{tc.path, "/status"} {
				w := opRequest(r, f.cookie, p, "same", tc.body, "")
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"completed"`) || strings.Contains(w.Body.String(), "download") || strings.Contains(w.Body.String(), "PEM") || strings.Contains(w.Body.String(), "cert_pem") {
					t.Fatalf("bad replay %d", w.Code)
				}
			}
			calls, _ := os.ReadFile(f.calls)
			events, err := reopened.GetAuditEvents("", 10)
			if strings.Count(string(calls), tc.command) != 1 || err != nil || len(events) != 1 {
				t.Fatal("duplicate signing or audit")
			}
		})
	}
}

func TestOperationUnknownAndAccess(t *testing.T) {
	f := setupDelivery(t)
	r := opRouter(f.Handlers)
	t.Setenv("FAIL_AT", "ca")
	const body = `{"cn":"host.test"}`
	post := func(key, body string) *httptest.ResponseRecorder {
		return opRequest(r, f.cookie, "/issue", key, body, "")
	}
	if post("A", body).Code != 500 {
		t.Fatal("expected failed CLI")
	}
	r = opRouter(NewHandlers(f.db, f.stepClient))
	t.Setenv("FAIL_AT", "")
	w := post("B", `{"cn":"host.test","terminal_download":true,"retain_certificate":true}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"unknown"`) || !strings.Contains(w.Body.String(), `"key":"A"`) {
		t.Fatal("lost intent lock")
	}
	if post("A", `{"cn":"host.test","format":"pfx","pfx_password":"test-export"}`).Code != 409 || post("B", body).Code != 409 {
		t.Fatal("changed request accepted")
	}
	if post("bad key", body).Code != 400 || post(strings.Repeat("x", 129), body).Code != 400 || post("ui.stale", body).Code != 403 {
		t.Fatal("unsafe key or session")
	}
	var me map[string]any
	if err := json.Unmarshal(opRequest(r, f.cookie, "/me", "", "", "").Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	marker := me["operation_session"].(string)
	for _, role := range []db.Role{db.RoleAdmin, db.RoleViewer} {
		user := db.AdminUser{Username: string(role), Role: role}
		if err := f.db.DB.Create(&user).Error; err != nil {
			t.Fatal(err)
		}
		token, err := auth.CreateSession(f.db.DB, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		cookie := &http.Cookie{Name: sessionCookieName, Value: token}
		if opRequest(r, cookie, "/status", "A", "", "").Code < 400 || opRequest(r, cookie, "/issue", "ui.fresh", body, marker).Code != 403 {
			t.Fatal("cross-account operation")
		}
	}
	calls, _ := os.ReadFile(f.calls)
	if strings.Count(string(calls), "ca certificate") != 1 {
		t.Fatal("signed twice")
	}
	if post("C", `{"cn":"host.test","sans":["other.test"]}`).Code != 200 || len(f.notifications) != 1 {
		t.Fatal("different intent blocked")
	}
}

func TestOperationFailureBoundaries(t *testing.T) {
	for _, stage := range []string{"reservation", "preparation", "inventory", "delivery"} {
		t.Run(stage, func(t *testing.T) {
			f := setupDelivery(t)
			r := opRouter(f.Handlers)
			const body = `{"cn":"leaf.test","retain_certificate":true}`
			const reject = " BEGIN SELECT RAISE(FAIL,'synthetic'); END"
			trigger := func(query string) {
				t.Helper()
				if err := f.db.DB.Exec(query).Error; err != nil {
					t.Fatal(err)
				}
			}
			// Exercise failures after the first pin has been verified.
			if stage == "reservation" || stage == "preparation" {
				if err := f.db.DB.Create(&db.OperationAuthority{ID: 1, Fingerprint: f.stepClient.CARootFingerprint}).Error; err != nil {
					t.Fatal(err)
				}
			}
			expected := "inventory_failed"
			switch stage {
			case "reservation":
				trigger("CREATE TRIGGER stop BEFORE INSERT ON operations" + reject)
			case "preparation":
				t.Setenv("PATH", t.TempDir())
				expected = "rejected"
			case "inventory":
				trigger("CREATE TRIGGER stop BEFORE INSERT ON audit_events WHEN NEW.action='issued'" + reject)
			case "delivery":
				t.Setenv("FAIL_AT", "missing")
				expected = "delivery_failed"
			}
			first := opRequest(r, f.cookie, "/issue", "key", body, "")
			if first.Code < 400 {
				t.Fatal("expected failure")
			}
			if stage == "reservation" {
				if _, err := os.Stat(f.calls); !os.IsNotExist(err) {
					t.Fatal("executor reached before commit")
				}
				if opRequest(r, f.cookie, "/status", "key", "", "").Code != 404 {
					t.Fatal("partial reservation")
				}
				return
			}
			for _, path := range []string{"/status", "/issue"} {
				res := opRequest(r, f.cookie, path, "key", body, "")
				if res.Code != 200 || !strings.Contains(res.Body.String(), `"state":"`+expected+`"`) || strings.Contains(res.Body.String(), "download") {
					t.Fatal("lost outcome")
				}
			}
			if stage == "inventory" {
				trigger("DROP TRIGGER stop")
				res := opRequest(r, f.cookie, "/issue", "alias", body, "")
				if !strings.Contains(res.Body.String(), `"state":"inventory_failed"`) {
					t.Fatal("lost inventory failure lock")
				}
				for _, model := range []any{&db.Certificate{}, &db.CertificateArtifact{}} {
					var count int64
					if err := f.db.DB.Model(model).Count(&count).Error; err != nil || count != 0 {
						t.Fatal("partial inventory")
					}
				}
			}
			if len(f.notifications) != 0 {
				t.Fatal("unexpected notification")
			}
		})
	}
}

func TestOperationSessionRenewal(t *testing.T) {
	f := setupDelivery(t)
	r := opRouter(f.Handlers)
	marker := func(cookie *http.Cookie) string {
		var result struct {
			Session string `json:"operation_session"`
		}
		if err := json.Unmarshal(opRequest(r, cookie, "/me", "", "", "").Body.Bytes(), &result); err != nil || result.Session == "" {
			t.Fatal("missing session marker")
		}
		return result.Session
	}
	old := marker(f.cookie)
	const body = `{"cn":"leaf.test","terminal_download":true}`
	if opRequest(r, f.cookie, "/issue", "ui.one", body, old).Code != 200 {
		t.Fatal("first operation")
	}
	state, err := auth.LookupSession(f.db.DB, f.cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	token, err := auth.CreateSession(f.db.DB, state.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	next := &http.Cookie{Name: sessionCookieName, Value: token}
	if opRequest(r, next, "/issue", "ui.two", body, old).Code != 403 {
		t.Fatal("stale decision accepted")
	}
	fresh := marker(next)
	status := opRequest(r, next, "/status", "ui.one", "", fresh)
	if status.Code != 200 || strings.Contains(status.Body.String(), "terminal") || !strings.Contains(status.Body.String(), "123456") {
		t.Fatal("bad recovery")
	}
	if opRequest(r, next, "/issue", "ui.two", body, fresh).Code != 200 || len(f.notifications) != 2 {
		t.Fatal("deliberate new operation blocked")
	}
}

func TestOperationAuthorityRestart(t *testing.T) {
	f := setupDelivery(t)
	t.Setenv("FAIL_AT", "ca")
	const body = `{"cn":"leaf.test"}`
	if opRequest(opRouter(f.Handlers), f.cookie, "/issue", "A", body, "").Code != 500 {
		t.Fatal("missing initial unknown")
	}
	t.Setenv("FAIL_AT", "")
	d, err := db.NewDatabase(filepath.Join(filepath.Dir(f.calls), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := d.DB.DB()
	defer pool.Close()
	client := *f.stepClient
	client.CAURL = "https://alias.invalid"
	client.CARootFingerprint = strings.Repeat("AB:", 31) + "AB"
	r := opRouter(NewHandlers(d, &client))
	for _, key := range []string{"A", "B"} {
		if !strings.Contains(opRequest(r, f.cookie, "/issue", key, body, "").Body.String(), `"state":"unknown"`) {
			t.Fatal("alias bypassed lock")
		}
	}
	for _, fp := range []string{"", "invalid", strings.Repeat("cd", 32)} {
		client.CARootFingerprint = fp
		for _, key := range []string{"C", "legacy"} {
			req := httptest.NewRequest("POST", "/issue", strings.NewReader(body))
			req.AddCookie(f.cookie)
			if key != "legacy" {
				req.Header.Set(keyHeader, key)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != 503 || w.Header().Get(outcomeHeader) != "rejected" {
				t.Fatal("untrusted CA accepted")
			}
		}
		if opRequest(r, f.cookie, "/me", "", "", "").Code != 200 {
			t.Fatal("account unavailable")
		}
	}
	calls, _ := os.ReadFile(f.calls)
	if strings.Count(string(calls), "ca certificate") != 1 {
		t.Fatal("unexpected repeat")
	}
}

func TestOperationRenewSANAndLimit(t *testing.T) {
	f := setupDelivery(t)
	if err := f.db.CreateCertificate(&db.Certificate{ID: "source", CN: "leaf.test", SANs: `["extra.test"]`, Status: "active", KeyStrategy: "server", NotAfter: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r := opRouter(f.Handlers)
	for _, tc := range []struct {
		body   string
		status int
	}{{"", 200}, {"{}", 200}, {`{"sans":null}`, 409}, {`{"sans":[]}`, 409}} {
		if opRequest(r, f.cookie, "/source/renew", "same", tc.body, "").Code != tc.status {
			t.Fatal("wrong SAN comparison")
		}
	}
	routes := gin.New()
	SetupRoutes(routes, f.Handlers, auditOrigin)
	w := opRequest(routes, f.cookie, "/api/certs/sign-csr", "large", strings.Repeat("x", int(MaxRequestBodyBytes)+1), "")
	if w.Code != 413 || w.Header().Get(outcomeHeader) != "rejected" {
		t.Fatal("missing definitive refusal")
	}
}

func TestOperationCorrectFirstPin(t *testing.T) {
	f := setupDelivery(t)
	path := filepath.Join(filepath.Dir(f.calls), "step")
	script, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte(strings.Replace(string(script), `"ca root") ;;`, `"ca root") [ "$7" != "$BAD_PIN" ] ;;`, 1)), 0700); err != nil {
		t.Fatal(err)
	}
	good := f.stepClient.CARootFingerprint
	f.stepClient.CARootFingerprint = strings.Repeat("cd", 32)
	t.Setenv("BAD_PIN", f.stepClient.CARootFingerprint)
	r := opRouter(f.Handlers)
	const body = `{"cn":"leaf.test"}`
	w := opRequest(r, f.cookie, "/issue", "bad", body, "")
	if w.Code != 500 || w.Header().Get(outcomeHeader) != "rejected" {
		t.Fatalf("bad root: %d", w.Code)
	}
	for _, model := range []any{&db.OperationAuthority{}, &db.Operation{}, &db.OperationKey{}} {
		var n int64
		if err := f.db.DB.Model(model).Count(&n).Error; err != nil || n != 0 {
			t.Fatal("failed pin persisted")
		}
	}
	f.stepClient.CARootFingerprint = good
	for _, p := range []string{"/issue", "/status", "/issue"} {
		if w := opRequest(r, f.cookie, p, "good", body, ""); w.Code != 200 {
			t.Fatalf("corrected pin: %d", w.Code)
		}
	}
	calls, _ := os.ReadFile(f.calls)
	if string(calls) != "ca root\nca root\nca token\nca certificate\n" {
		t.Fatal("unexpected preparation or repeat")
	}
}
