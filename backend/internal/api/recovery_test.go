//go:build linux

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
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
)

func recoveryFixture(t *testing.T) (*deliveryTest, string) {
	f := setupDelivery(t)
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(9876543210), Subject: pkix.Name{CommonName: "sample.test"}, DNSNames: []string{"sample.test"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(root)
	f.stepClient.CARootFingerprint = hex.EncodeToString(pin[:])
	private, _ := x509.MarshalECPrivateKey(key)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: leaf.Subject, DNSNames: leaf.DNSNames}, key)
	encode := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	t.Setenv("ROOT", encode("CERTIFICATE", root))
	t.Setenv("LEAF", encode("CERTIFICATE", der))
	t.Setenv("KEY", encode("EC PRIVATE KEY", private))
	script := `#!/bin/sh
echo "$2" >> "$CALLS"
case "$2" in
root) printf '%s' "$ROOT" > "$3";;
token) echo eyTest;;
certificate) printf '%s' "$LEAF" > "$4"; printf '%s' "$KEY" > "$5";;
sign) printf '%s' "$LEAF" > "$4";;
revoke) exit 0;;
*) exit 1;;
esac`
	if err = os.WriteFile(filepath.Join(filepath.Dir(f.calls), "step"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(SignCSRRequest{CSRPEM: encode("CERTIFICATE REQUEST", csr)})
	return f, string(body)
}

func exercise(h *Handlers, cookie *http.Cookie, method, path, body, marker string) *httptest.ResponseRecorder {
	r := gin.New()
	SetupRoutes(r, h, auditOrigin)
	return exerciseRouter(r, cookie, method, path, body, marker)
}

func exerciseRouter(r http.Handler, cookie *http.Cookie, method, path, body, marker string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
	req.AddCookie(cookie)
	req.Header.Set("Origin", auditOrigin)
	req.Header.Set(sessionHeader, marker)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func markerFor(t *testing.T, h *Handlers, cookie *http.Cookie) string {
	var me struct {
		Marker string `json:"operation_session"`
	}
	if json.Unmarshal(opRequest(opRouter(h), cookie, "/me", "", "", "").Body.Bytes(), &me) != nil || me.Marker == "" {
		t.Fatal("missing session marker")
	}
	return me.Marker
}

const exampleIssue = `{"cn":"sample.test","key_type":"ec-p256"}`

func TestRecovery(t *testing.T) {
	for _, kind := range []string{"issue", "renew", "csr", "revoke"} {
		t.Run(kind, func(t *testing.T) {
			f, csr := recoveryFixture(t)
			path, body := "/issue", exampleIssue
			if kind == "csr" {
				path, body = "/csr", csr
			}
			if kind == "renew" {
				f.bindFixture(t)
				if err := f.db.CreateCertificate(&db.Certificate{ID: "source", Serial: "77", SerialFormat: "decimal", CN: "sample.test", SANs: "[]", KeyStrategy: "server", KeyType: "ec-p256", Status: "active", NotAfter: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
				path, body = "/source/renew", ""
			}
			router := opRouter(f.Handlers)
			router.POST("/:id/revoke", f.RevokeCertificate)
			if kind == "revoke" {
				if opRequest(router, f.cookie, path, "initial", body, "").Code != 200 {
					t.Fatal("fixture issuance")
				}
				var cert db.Certificate
				f.db.DB.First(&cert)
				path, body = "/"+cert.ID+"/revoke", ""
			}
			sql := func(q string) {
				if err := f.db.DB.Exec(q).Error; err != nil {
					t.Fatal(err)
				}
			}
			sql("CREATE TRIGGER stop_write BEFORE INSERT ON audit_events WHEN NEW.action IN ('issued','renewed','signed_csr','revoked') BEGIN SELECT RAISE(FAIL,'fixture');END")
			res := opRequest(router, f.cookie, path, "attempt", body, "")
			if res.Code != 500 || !strings.Contains(res.Body.String(), "9876543210") {
				t.Fatalf("missing CA result, HTTP %d", res.Code)
			}
			sql("DROP TRIGGER stop_write")
			if kind == "revoke" && opRequest(router, f.cookie, path, "another", "", "").Code != 409 {
				t.Fatal("repeated revocation")
			}
			d, err := db.NewDatabase(filepath.Join(filepath.Dir(f.calls), "inventory.db"))
			if err != nil {
				t.Fatal(err)
			}
			pool, _ := d.DB.DB()
			defer pool.Close()
			h := NewHandlers(d, f.stepClient)
			d.OnCertificate = func(db.CertificateEvent) { t.Error("repair notified") }
			marker := markerFor(t, h, f.cookie)
			read := exercise(h, f.cookie, "GET", "operations", "", marker)
			var result struct {
				Operations []struct {
					ID, Version, Evidence, State string
					Repairable                   bool
				}
			}
			if json.Unmarshal(read.Body.Bytes(), &result) != nil || len(result.Operations) == 0 {
				t.Fatal("list")
			}
			o := result.Operations[0]
			if !o.Repairable || o.State != "inventory_failed" {
				t.Fatalf("unexpected case %s %s", o.State, o.Evidence)
			}
			endpoint := "operations/" + o.ID + "/reconcile"
			recoveryRouter := gin.New()
			SetupRoutes(recoveryRouter, h, auditOrigin)
			post := func(v, e string) int {
				data, _ := json.Marshal(decision{v, e, "audit_failure", true})
				return exerciseRouter(recoveryRouter, f.cookie, "POST", endpoint, string(data), marker).Code
			}
			if post("stale", o.Evidence) != 409 || post(o.Version, "declaration") != 409 {
				t.Fatal("version or evidence")
			}
			t.Setenv("STEP_UI_DISABLE_REPAIR", "1")
			if post(o.Version, o.Evidence) != 403 || exercise(h, f.cookie, "GET", "operations", "", marker).Code != 200 {
				t.Fatal("disabled repair")
			}
			t.Setenv("STEP_UI_DISABLE_REPAIR", "")
			release, err := f.db.WorkLock(false)
			if err != nil {
				t.Fatal(err)
			}
			if post(o.Version, o.Evidence) != 409 {
				t.Fatal("live worker")
			}
			release()
			sql("CREATE TRIGGER no_audit BEFORE INSERT ON audit_events WHEN NEW.action='reconciled' BEGIN SELECT RAISE(FAIL,'fixture');END")
			if post(o.Version, o.Evidence) != 409 {
				t.Fatal("audit rollback")
			}
			sql("DROP TRIGGER no_audit")
			replies := make(chan int, 2)
			for range 2 {
				go func() { replies <- post(o.Version, o.Evidence) }()
			}
			if a, b := <-replies, <-replies; a+b != 204+409 || post(o.Version, o.Evidence) != 409 {
				t.Fatalf("race %d %d", a, b)
			}
			var count, events int64
			d.DB.Model(&db.Certificate{}).Where("serial=?", "9876543210").Count(&count)
			d.DB.Model(&db.AuditEvent{}).Where("action='reconciled'").Count(&events)
			calls, _ := os.ReadFile(f.calls)
			commands := string(calls)
			revokes := strings.Count(commands, "revoke\n")
			signatures := strings.Count(commands, "certificate\n") + strings.Count(commands, "sign\n")
			t.Logf("signatures=%d revocations=%d records=%d reconciliation events=%d", signatures, revokes, count, events)
			var current db.Certificate
			if d.DB.Where("serial=?", "9876543210").Take(&current).Error != nil {
				t.Fatal("missing record")
			}
			detail, err := d.InventoryDetail(t.Context(), current.ID)
			if err != nil || detail.LastObservedAt == nil {
				t.Fatal("missing issuance provenance")
			}
			if kind == "revoke" {
				var issued db.AuditEvent
				if d.DB.Where("action='issued'").Take(&issued).Error != nil || !detail.LastObservedAt.Equal(issued.Timestamp) {
					t.Fatal("revocation counted as issuance")
				}
			}
			if count != 1 || events != 1 || signatures != 1 || revokes != map[bool]int{true: 1}[kind == "revoke"] {
				t.Fatal("side effects")
			}
			if kind == "renew" {
				prev, _ := d.GetCertificate("source")
				if prev.Status != "active" || prev.Serial != "77" {
					t.Fatal("predecessor changed")
				}
			}
			if kind == "revoke" {
				var cert db.Certificate
				d.DB.First(&cert)
				if cert.Status != "revoked" {
					t.Fatal("revocation missing")
				}
			}
		})
	}
}

func TestRecoveryIsolation(t *testing.T) {
	f, _ := recoveryFixture(t)
	h := f.Handlers
	marker := markerFor(t, h, f.cookie)
	other := db.AdminUser{Username: "another", Role: db.RoleAdmin}
	f.db.DB.Create(&other)
	token, _ := auth.CreateSession(f.db.DB, other.ID)
	cookie := &http.Cookie{Name: sessionCookieName, Value: token}
	otherMarker := markerFor(t, h, cookie)
	opRequest(opRouter(h), f.cookie, "/issue", "attempt", exampleIssue, "")
	var o db.Operation
	f.db.DB.First(&o)
	if _, ok := verified(o, h.stepClient.CARootFingerprint); !ok {
		t.Fatal("missing fixture proof")
	}
	for _, field := range []*string{&o.Scope, &o.Intent, &o.Serial, &o.Proof} {
		old := *field
		*field = "changed"
		if _, ok := verified(o, h.stepClient.CARootFingerprint); ok {
			t.Fatal("mixed evidence")
		}
		*field = old
	}
	if _, ok := verified(o, strings.Repeat("cd", 32)); ok {
		t.Fatal("foreign authority")
	}
	path := "operations/" + o.ID
	if exercise(h, cookie, "GET", path, "", otherMarker).Code != 404 || exercise(h, cookie, "GET", path, "", marker).Code != 403 {
		t.Fatal("scope")
	}
	f.db.DB.Model(&other).Update("role", db.RoleViewer)
	if exercise(h, cookie, "GET", "operations", "", otherMarker).Code != 403 || exercise(h, cookie, "POST", path+"/reconcile", "{}", otherMarker).Code != 403 {
		t.Fatal("viewer")
	}
}

func TestRecoveryFullDisk(t *testing.T) {
	f, _ := recoveryFixture(t)
	pool, _ := f.db.DB.DB()
	pool.SetMaxOpenConns(1)
	for _, q := range []string{"CREATE TABLE pressure (value BLOB)", "CREATE TRIGGER full_disk BEFORE UPDATE OF proof ON operations BEGIN INSERT INTO pressure VALUES(zeroblob(10485760));END", "PRAGMA max_page_count=512"} {
		if err := f.db.DB.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	r := opRouter(f.Handlers)
	w := opRequest(r, f.cookie, "/issue", "attempt", exampleIssue, "")
	if w.Code != 500 || !strings.Contains(w.Body.String(), "9876543210") {
		t.Fatalf("expected known serial during SQLITE_FULL, got %d", w.Code)
	}
	var o db.Operation
	if f.db.DB.First(&o).Error != nil || o.State != "started" || o.Proof != "" {
		t.Fatal("unexpected proof")
	}
	if opRequest(r, f.cookie, "/issue", "attempt", exampleIssue, "").Code != 200 {
		t.Fatal("replay")
	}
	calls, _ := os.ReadFile(f.calls)
	if strings.Count(string(calls), "certificate\n") != 1 {
		t.Fatal("signed twice")
	}
}

func TestRecoveryRefusesUnverifiedLeaf(t *testing.T) {
	for _, fault := range []string{"foreign CA", "different key", "wrong intent", "old operation"} {
		t.Run(fault, func(t *testing.T) {
			f, _ := recoveryFixture(t)
			body := exampleIssue
			switch fault {
			case "foreign CA":
				f.stepClient.CARootFingerprint = strings.Repeat("cd", 32)
			case "different key":
				other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				private, _ := x509.MarshalECPrivateKey(other)
				t.Setenv("KEY", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})))
			case "wrong intent":
				body = strings.Replace(exampleIssue, "sample.test", "another.test", 1)
			}
			if fault == "old operation" {
				if err := f.db.DB.Exec("CREATE TRIGGER reject_insert BEFORE INSERT ON certificates BEGIN SELECT RAISE(FAIL,'fixture');END").Error; err != nil {
					t.Fatal(err)
				}
			}
			want := 502
			if fault == "old operation" {
				want = 500
			}
			res := opRequest(opRouter(f.Handlers), f.cookie, "/issue", "key", body, "")
			if res.Code != want || strings.Contains(res.Body.String(), "download") {
				t.Fatal("expected inventory failure")
			}
			if fault == "old operation" {
				if err := f.db.DB.Exec("UPDATE operations SET proof=NULL").Error; err != nil {
					t.Fatal(err)
				}
			}
			var op db.Operation
			f.db.DB.First(&op)
			if fault != "old operation" && (op.State != "unknown" || op.Serial != "9876543210" || op.CertificateID != "" || op.Proof != "" || len(f.notifications) > 0) {
				t.Fatal("unverified result recorded")
			}
			marker := markerFor(t, f.Handlers, f.cookie)
			read := exercise(f.Handlers, f.cookie, "GET", "operations/"+op.ID, "", marker)
			if read.Code != 200 || !strings.Contains(read.Body.String(), `"repairable":false`) {
				t.Fatal("unverified result offered")
			}
			if err := f.db.DB.Exec("DROP TRIGGER IF EXISTS reject_insert").Error; err != nil {
				t.Fatal(err)
			}
			data, _ := json.Marshal(decision{version(op), "verified_leaf", "storage_failure", true})
			if exercise(f.Handlers, f.cookie, "POST", "operations/"+op.ID+"/reconcile", string(data), marker).Code != 409 {
				t.Fatal("unverified repair")
			}
			if opRequest(opRouter(f.Handlers), f.cookie, "/issue", "alias", body, "").Code != 200 {
				t.Fatal("replay")
			}
			calls, _ := os.ReadFile(f.calls)
			if strings.Count(string(calls), "certificate\n") != 1 {
				t.Fatal("duplicate signature")
			}
		})
	}
}

func TestRecoveryLegacySchema(t *testing.T) {
	f, _ := recoveryFixture(t)
	// Recreate the S03 table in this empty disposable database.
	for _, q := range []string{
		"DROP TABLE operations",
		"CREATE TABLE operations (id text PRIMARY KEY,original_key text,scope text NOT NULL,intent text NOT NULL,kind text,state text NOT NULL,serial text,certificate_id text,created_at datetime,updated_at datetime)",
		"INSERT INTO operations(id,original_key,scope,intent,kind,state,serial) VALUES('legacy','old','fixture','pending','issue','signed','9876543210')",
	} {
		if err := f.db.DB.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	d, err := db.NewDatabase(filepath.Join(filepath.Dir(f.calls), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := d.DB.DB()
	defer pool.Close()
	var old db.Operation
	if d.DB.First(&old).Error != nil || old.State != "signed" || old.Serial != "9876543210" || old.Proof != "" {
		t.Fatal("changed legacy record")
	}
	if _, ok := verified(old, f.stepClient.CARootFingerprint); ok {
		t.Fatal("legacy proof invented")
	}
	if d.DB.Create(&db.Operation{ID: "collision", Scope: "fixture", Intent: "pending", State: "started"}).Error == nil {
		t.Fatal("lost S03 pending lock")
	}
}

func TestRecoveryRevocationBoundary(t *testing.T) {
	for _, fault := range []string{"preparation", "launch failure", "failed rejection write", "mixed", "stale session", "external unbound", "bundled mismatch", "collision"} {
		t.Run(fault, func(t *testing.T) {
			f := setupDelivery(t)
			cert := db.Certificate{ID: "source", CN: "leaf.test", SANs: "[]", KeyStrategy: "server", KeyType: "ec-p384", Status: "active", Serial: "17", SerialFormat: "decimal", NotAfter: time.Now().Add(time.Hour)}
			if err := f.db.CreateCertificate(&cert); err != nil {
				t.Fatal(err)
			}
			if fault != "external unbound" {
				f.bindFixture(t)
			}
			router := opRouter(f.Handlers)
			router.POST("/:id/revoke", f.RevokeCertificate)
			marker := markerFor(t, f.Handlers, f.cookie)
			cookie := f.cookie
			expected := 409
			switch fault {
			case "preparation", "launch failure", "failed rejection write", "mixed":
				path := filepath.Join(filepath.Dir(f.calls), "step")
				script, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv("PREP", "fail")
				modified := strings.Replace(string(script), "echo eyTest", `[ "$PREP" != fail ] || exit 1; echo eyTest`, 1)
				if fault == "launch failure" {
					// Remove only the test double after token generation.
					t.Setenv("PREP", "ok")
					modified = strings.Replace(modified, "echo eyTest", `echo eyTest; /bin/mv "$PATH/step" "$PATH/offline"`, 1)
				}
				if fault == "mixed" {
					t.Setenv("PREP", "ok")
					modified = strings.Replace(modified, `[ "$FAIL_AT" != revoke ]`, `echo "certificate with serial number '17' is already revoked"; echo "other error" >&2; exit 1`, 1)
				}
				if err = os.WriteFile(path, []byte(modified), 0700); err != nil {
					t.Fatal(err)
				}
				if fault == "failed rejection write" {
					if err = f.db.DB.Exec("CREATE TRIGGER reject_state BEFORE UPDATE ON operations WHEN NEW.state='rejected' BEGIN SELECT RAISE(FAIL,'fixture');END").Error; err != nil {
						t.Fatal(err)
					}
				}
				expected = 502
			case "bundled mismatch":
				bad := strings.Repeat("cd", 32)
				if _, err := db.NewBundledDatabase(filepath.Join(filepath.Dir(f.calls), "inventory.db"), bad); err == nil {
					t.Fatal("mismatched bundled startup")
				}
				f.stepClient.CARootFingerprint = bad
				marker = markerFor(t, f.Handlers, cookie)
			case "stale session":
				user := db.AdminUser{Username: "another", Role: db.RoleAdmin}
				if err := f.db.DB.Create(&user).Error; err != nil {
					t.Fatal(err)
				}
				token, err := auth.CreateSession(f.db.DB, user.ID)
				if err != nil {
					t.Fatal(err)
				}
				cookie = &http.Cookie{Name: sessionCookieName, Value: token}
				expected = 403
			case "collision":
				dup := cert
				dup.ID = "second"
				dup.Serial = "11"
				dup.SerialFormat = "hex"
				if err := f.db.CreateCertificate(&dup); err != nil {
					t.Fatal(err)
				}
			}
			w := opRequest(router, cookie, "/source/revoke", "ui.revoke", "", marker)
			if w.Code != expected {
				t.Fatalf("HTTP %d", w.Code)
			}
			if stored, err := f.db.GetCertificate(cert.ID); err != nil || stored.Status != "active" {
				t.Fatal("target changed")
			}
			calls, _ := os.ReadFile(f.calls)
			if fault != "mixed" && strings.Contains(string(calls), "ca revoke") {
				t.Fatal("unexpected revocation")
			}
			if fault == "external unbound" || fault == "bundled mismatch" || fault == "collision" {
				if opRequest(router, cookie, "/source/renew", "ui.renew", "", marker).Code != 409 {
					t.Fatal("unsafe reissue")
				}
				if _, err := os.Stat(f.calls); !os.IsNotExist(err) {
					t.Fatal("CLI reached")
				}
			}
			if expected != 502 {
				return
			}
			t.Setenv("PREP", "ok")
			next := 409
			if fault == "launch failure" {
				dir := filepath.Dir(f.calls)
				if err := os.Rename(filepath.Join(dir, "offline"), filepath.Join(dir, "step")); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "launch failure" {
				path := filepath.Join(filepath.Dir(f.calls), "step")
				contents, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, []byte(strings.Replace(string(contents), `; /bin/mv "$PATH/step" "$PATH/offline"`, "", 1)), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "preparation" || fault == "launch failure" {
				if w.Header().Get(outcomeHeader) != "rejected" {
					t.Fatal("lost preparation refusal")
				}
				if repeated := opRequest(router, cookie, "/source/revoke", "ui.revoke", "", marker); !strings.Contains(repeated.Body.String(), `"state":"rejected"`) {
					t.Fatal("old operation was not preserved")
				}
				next = 200
			} else if !strings.Contains(w.Body.String(), `"serial":"17"`) || !strings.Contains(w.Body.String(), "Do not retry") {
				t.Fatal("missing uncertain result")
			}
			if got := opRequest(router, cookie, "/source/revoke", "ui.new", "", marker).Code; got != next {
				t.Fatalf("next request HTTP %d", got)
			}
			calls, _ = os.ReadFile(f.calls)
			want := 1
			if fault == "failed rejection write" {
				want = 0
			}
			if strings.Count(string(calls), "ca revoke") != want {
				t.Fatal("revocation count")
			}
		})
	}
}

func TestRecoveryCSRKeyConflict(t *testing.T) {
	f, csr := recoveryFixture(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	req, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "sample.test"}, DNSNames: []string{"sample.test"}}, other)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(SignCSRRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req})), RetainCertificate: true})
	r := opRouter(f.Handlers)
	w := opRequest(r, f.cookie, "/csr", "wrong", string(body), "")
	if w.Code != 502 || !strings.Contains(w.Body.String(), `"code":"unknown"`) || strings.Contains(w.Body.String(), "cert_pem") {
		t.Fatal("unverified CSR accepted")
	}
	var n int64
	for _, model := range []any{&db.Certificate{}, &db.CertificateArtifact{}} {
		if f.db.DB.Model(model).Count(&n).Error != nil || n != 0 {
			t.Fatal("unverified data saved")
		}
	}
	if len(f.notifications) != 0 || opRequest(r, f.cookie, "/csr", "right", csr, "").Code != 200 {
		t.Fatal("verified CSR did not succeed")
	}
}

func TestRecoveryCollisionAndMissingKeyLink(t *testing.T) {
	for _, fault := range []string{"collision", "missing link"} {
		t.Run(fault, func(t *testing.T) {
			f, _ := recoveryFixture(t)
			r := opRouter(f.Handlers)
			if fault == "collision" {
				if opRequest(r, f.cookie, "/issue", "initial", exampleIssue, "").Code != 200 {
					t.Fatal("initial")
				}
			} else if f.db.DB.Exec("CREATE TRIGGER fail_insert BEFORE INSERT ON certificates BEGIN SELECT RAISE(FAIL,'fixture');END").Error != nil {
				t.Fatal("trigger")
			}
			if opRequest(r, f.cookie, "/issue", "second", exampleIssue, "").Code != 500 {
				t.Fatal("unexpected duplicate")
			}
			if fault == "missing link" {
				if f.db.DB.Exec("DELETE FROM operation_keys WHERE key='second'").Error != nil {
					t.Fatal("fixture link")
				}
			}
			var o db.Operation
			if f.db.DB.Where("original_key='second'").Take(&o).Error != nil {
				t.Fatal("case")
			}
			marker := markerFor(t, f.Handlers, f.cookie)
			endpoint := "operations/" + o.ID
			read := exercise(f.Handlers, f.cookie, "GET", endpoint, "", marker)
			if !strings.Contains(read.Body.String(), `"repairable":false`) {
				t.Fatal("repair offered")
			}
			data, _ := json.Marshal(decision{version(o), "verified_leaf", "storage_failure", true})
			if exercise(f.Handlers, f.cookie, "POST", endpoint+"/reconcile", string(data), marker).Code != 409 {
				t.Fatal("invalid repair")
			}
		})
	}
}
