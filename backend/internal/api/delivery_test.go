package api

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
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

const deliveryRequest = `{"cn":"leaf.test","sans":["alt.test"],"format":"pfx","pfx_password":"test-export","retain_certificate":true,"terminal_download":true}`

type deliveryResponse struct {
	Code         string
	Serial       string
	Certificate  CertResponse
	Certificates []CertResponse
	Download     *struct {
		Data     []byte
		Terminal *terminalTicket
	}
}

type deliveryTest struct {
	ca *fixtureCA
	*Handlers
	router        *gin.Engine
	cookie        *http.Cookie
	recorded      bool
	notifications []string
	calls         string
}

type fixtureCA struct {
	root    *x509.Certificate
	signing *ecdsa.PrivateKey
	pin     string
}

func newFixtureCA(t *testing.T) *fixtureCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROOT", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	pin := sha256.Sum256(der)
	return &fixtureCA{root, key, hex.EncodeToString(pin[:])}
}

func (ca *fixtureCA) pair(t *testing.T, serial int64, cn string, sans ...string) string {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, DNSNames: sans, NotBefore: ca.root.NotBefore, NotAfter: ca.root.NotAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.root, &key.PublicKey, ca.signing)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEAF", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	t.Setenv("KEY", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv})))
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: leaf.Subject, DNSNames: sans}, key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(SignCSRRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))})
	return string(body)
}

func (f *deliveryTest) bindFixture(t *testing.T) {
	if err := f.db.SaveCASettings(&db.CASettings{RootFingerprint: f.stepClient.CARootFingerprint}); err != nil {
		t.Fatal(err)
	}
}

func setupDeliveryHandlers(t *testing.T) *deliveryTest {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "inventory.db")
	database, err := db.NewDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	sql, err := database.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	// Use a real session so the deferred failure audit runs on these routes.
	admin := db.AdminUser{Username: "operator", Role: db.RoleAdmin}
	if err := database.DB.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token, err := auth.CreateSession(database.DB, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = sql.Close()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Error(err)
		}
		for _, marker := range []string{token, "eyTest", "PRIVATE KEY-----", "test-export", "test-provisioner", "test-pfx", "privkey.pem", "cert.p12", "sensitive diagnostic", dir} {
			if bytes.Contains(data, []byte(marker)) {
				t.Error("private material or bundle found in inventory database")
			}
		}
	})

	h := NewHandlers(database, &step.StepClient{CARootFingerprint: strings.Repeat("ab", 32), ProvisionerPassword: "test-provisioner"})
	h.terminal = newTerminalDownloads(time.Minute)
	r := gin.New()
	f := &deliveryTest{Handlers: h, router: r, calls: filepath.Join(dir, "calls"),
		cookie: &http.Cookie{Name: sessionCookieName, Value: token}}
	database.OnCertificate = func(event db.CertificateEvent) { f.notifications = append(f.notifications, event.Action) }
	r.Use(h.RequireAdmin(), func(c *gin.Context) { c.Next(); f.recorded = c.GetBool("certificateAuditRecorded") })
	r.POST("/issue", h.IssueCertificate)
	r.POST("/:id/renew", h.RenewCertificate)
	r.POST("/:id/revoke", h.RevokeCertificate)
	r.GET("/", h.ListCertificates)
	r.GET("/archived", h.ListArchivedCertificates)
	r.GET("/:id", h.GetCertificate)
	return f
}

func setupDelivery(t *testing.T) *deliveryTest {
	t.Helper()
	f := setupDeliveryHandlers(t)
	dir := filepath.Dir(f.calls)
	// Run only our stub, even on a developer machine with a configured step CLI.
	t.Setenv("PATH", dir)
	t.Setenv("TMPDIR", dir)
	t.Setenv("CALLS", f.calls)
	t.Setenv("FAIL_AT", "")
	f.ca = newFixtureCA(t)
	f.stepClient.CARootFingerprint = f.ca.pin
	f.ca.pair(t, 123456, "leaf.test")
	const script = `#!/bin/sh
set -eu
echo "$1 $2" >> "$CALLS"
case "$1 $2" in
  "ca root") printf '%s' "$ROOT" > "$3" ;;
  "ca token") echo eyTest ;;
  "ca certificate")
    if [ "$FAIL_AT" = ca ]; then exit 1; fi
    printf '%s' "$LEAF" > "$4"
    case "$FAIL_AT" in
      missing) ;;
      empty) : > "$5" ;;
      *) printf '%s' "$KEY" > "$5" ;;
    esac ;;
  "certificate p12")
    case "$FAIL_AT" in
      pfx) echo 'test-export / sensitive diagnostic' >&2; exit 1 ;;
      empty-pfx) : > "$3" ;;
      *) printf 'test-pfx' > "$3" ;;
    esac ;;
  "ca revoke")
    echo "serial $3" >> "$CALLS"
    [ "$FAIL_AT" != revoke ] ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "step"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	return f
}

func (f *deliveryTest) request(t *testing.T, method, path, body string, status int) deliveryResponse {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.AddCookie(f.cookie)
	f.router.ServeHTTP(w, req)
	if w.Code != status || strings.Contains(w.Body.String(), "test-export") || strings.Contains(w.Body.String(), "sensitive diagnostic") {
		t.Fatalf("%s %s: unexpected response or leaked diagnostic (HTTP %d)", method, path, w.Code)
	}
	var result deliveryResponse
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if (result.Download != nil || result.Code != "") && w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing no-store")
	}
	return result
}

func (f *deliveryTest) checkFailureAudit(t *testing.T, certID, stage, previousID string) {
	t.Helper()
	if !f.recorded || len(f.notifications) != 0 {
		t.Fatal("missing failure marker or unexpected success notification")
	}
	events, err := f.db.GetAuditEvents("", 10)
	want := "Private key bundle unavailable for serial 123456, stage: " + stage
	if previousID != "" {
		want += ", previous certificate ID: " + previousID
	}
	if err != nil || len(events) != 1 || events[0].Who != "operator" || events[0].CertID != certID || events[0].Action != "delivery_failed" || events[0].Details != want {
		t.Fatal("expected a single delivery failure with only the serial, stage and optional previous ID")
	}
	entry := publicAuditEntry(events[0])
	reasons := map[string]string{"key_read": "Could not read a matching private key", "pfx_create": "Could not create PFX"}
	if entry.Result != "failure" || entry.Reason != reasons[stage] {
		t.Fatal("missing or unsafe delivery failure reason")
	}
}

func TestDeliveryFailureKeepsRevocableCertificate(t *testing.T) {
	for _, tc := range []struct{ path, failure, stage string }{
		{"/issue", "pfx", "pfx_create"},
		{"/original/renew", "pfx", "pfx_create"},
		{"/original/renew", "missing", "key_read"},
	} {
		t.Run(tc.path+"/"+tc.failure, func(t *testing.T) {
			f := setupDelivery(t)
			f.ca.pair(t, 123456, "leaf.test", "alt.test")
			f.bindFixture(t)
			previousID := ""
			if tc.path != "/issue" {
				previousID = "original"
				original := db.Certificate{
					ID: previousID, KeyType: "ec-p384", CN: "old.test", SANs: "[]", KeyStrategy: "server",
					Serial: "11", Status: "active", NotAfter: time.Now().Add(time.Hour),
				}
				if err := f.db.CreateCertificate(&original); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("FAIL_AT", tc.failure)
			result := f.request(t, "POST", tc.path, deliveryRequest, 500)
			cert := result.Certificate
			if result.Code != "delivery_failed" || result.Download != nil || len(f.terminal.pending) != 0 {
				t.Fatal("unexpected response or terminal ticket after failure")
			}
			if cert.ID == "" || cert.ID == "original" || cert.Serial != "123456" || cert.Status != "active" || cert.KeyDelivery != "failed" || !cert.HasRetainedCertificate {
				t.Fatal("unexpected certificate after delivery failure")
			}
			f.checkFailureAudit(t, cert.ID, tc.stage, previousID)
			if previousID != "" {
				original, err := f.db.GetCertificate(previousID)
				if err != nil || original.Serial != "11" || original.Status != "active" || original.KeyDelivery != "" {
					t.Fatal("original changed")
				}
			}
			list := f.request(t, "GET", "/?status=active", "", 200).Certificates
			if len(list) == 0 || list[0].ID != cert.ID || list[0].KeyDelivery != "failed" {
				t.Fatal("missing active inventory entry")
			}
			url := "/" + cert.ID
			t.Setenv("FAIL_AT", "revoke")
			f.request(t, "POST", url+"/revoke", "", 502)
			if current := f.request(t, "GET", url, "", 200).Certificate; current.Status != "active" || current.KeyDelivery != "failed" || current.Serial != cert.Serial {
				t.Fatal("failed revocation changed the record")
			}
			t.Setenv("FAIL_AT", "")
			f.request(t, "POST", url+"/revoke", "", 409)
			calls, err := os.ReadFile(f.calls)
			if err != nil || strings.Count(string(calls), "ca revoke\nserial 123456\n") != 1 || len(f.notifications) != 0 {
				t.Fatal("wrong revocation serial or notification")
			}
			// Independently supply a confirmed result to exercise the legacy database helper.
			row, err := f.db.GetCertificate(cert.ID)
			if err != nil || f.db.ConfirmRevocation(row, "tester") != nil {
				t.Fatal("fixture revocation")
			}
			if err := f.db.ArchiveCertificate(cert.ID, "tester"); err != nil {
				t.Fatal(err)
			}
			archived := f.request(t, "GET", "/archived", "", 200).Certificates
			if len(archived) != 1 || archived[0].Status != "revoked" || archived[0].KeyDelivery != "failed" {
				t.Fatal("archive lost delivery history")
			}
		})
	}
}

func TestDeliveryValidationAndCAFailure(t *testing.T) {
	f := setupDelivery(t)
	for _, input := range []string{
		`{"cn":"host","format":"zip"}`,
		`{"cn":"host","format":"pfx"}`,
		`{"cn":"host","format":"pfx","pfx_password":"bad "}`,
		`{"cn":"host","format":"pfx","pfx_password":"bad🔒"}`,
		`{"cn":"host","format":"pfx","pfx_password":"bad\u0000pass"}`,
		`{"cn":"host","format":"pfx","pfx_password":"bad\npass"}`,
	} {
		f.request(t, "POST", "/issue", input, 400)
	}
	if _, err := os.Stat(f.calls); !os.IsNotExist(err) {
		t.Fatal("invalid input reached step")
	}
	t.Setenv("FAIL_AT", "ca")
	result := f.request(t, "POST", "/issue", deliveryRequest, 500)
	certs, err := f.db.ListCertificates(0, 0, "")
	if err != nil || len(certs) != 0 || f.recorded || result.Certificate.ID != "" || result.Code != "" || result.Download != nil || len(f.notifications) != 0 {
		t.Fatal("signing failure treated as issuance")
	}
}

func TestDeliveryMissingOutput(t *testing.T) {
	for _, failure := range []string{"missing", "empty", "mismatched", "empty-pfx"} {
		t.Run(failure, func(t *testing.T) {
			f := setupDelivery(t)
			t.Setenv("FAIL_AT", failure)
			if failure == "mismatched" {
				leaf := os.Getenv("LEAF")
				f.ca.pair(t, 654321, "leaf.test", "alt.test")
				t.Setenv("LEAF", leaf)
			}
			body := `{"cn":"leaf.test"}`
			stage := "key_read"
			if failure == "empty-pfx" {
				f.ca.pair(t, 123456, "leaf.test", "alt.test")
				body = deliveryRequest
				stage = "pfx_create"
			}
			if failure == "mismatched" {
				result := f.request(t, "POST", "/issue", body, 502)
				if result.Code != "unknown" || result.Serial != "123456" || result.Download != nil || result.Certificate.ID != "" {
					t.Fatal("mismatch confirmed")
				}
				return
			}
			result := f.request(t, "POST", "/issue", body, 500)
			if result.Code != "delivery_failed" || result.Certificate.Serial != "123456" || result.Download != nil || result.Certificate.HasRetainedCertificate != (failure == "empty-pfx") {
				t.Fatal("missing key or PFX was not handled")
			}
			f.checkFailureAudit(t, result.Certificate.ID, stage, "")
		})
	}
}

func TestDeliveryAuditRollback(t *testing.T) {
	f := setupDelivery(t)
	f.ca.pair(t, 123456, "leaf.test", "alt.test")
	if err := f.db.DB.Exec("CREATE TRIGGER reject_failure BEFORE INSERT ON audit_events WHEN NEW.action = 'delivery_failed' BEGIN SELECT RAISE(ABORT, 'test'); END").Error; err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAIL_AT", "pfx")
	result := f.request(t, "POST", "/issue", deliveryRequest, 500)
	certs, err := f.db.ListCertificates(0, 0, "")
	if err != nil || len(certs) != 0 || f.recorded || result.Code != "inventory_failed" || result.Serial != "123456" || len(f.notifications) != 0 {
		t.Fatal("failed transaction was reported as committed or lost serial")
	}
	artifacts, err := f.db.GetArtifactAvailability()
	if err != nil || len(artifacts) != 0 {
		t.Fatal("artifact survived rollback")
	}
	events, err := f.db.GetAuditEvents("", 10)
	if err != nil || len(events) != 1 || events[0].Action != "issue_failed" || events[0].Details != "inventory" || events[0].CertID != "" {
		t.Fatal("rollback should leave only the failed inventory attempt")
	}
}

func TestDeliveryPreparedWithTerminalFallback(t *testing.T) {
	f := setupDelivery(t)
	f.ca.pair(t, 123456, "leaf.test", "alt.test")
	for i := 0; i < maxPendingBundles; i++ {
		f.terminal.pending[[32]byte{byte(i)}] = pendingBundle{}
	}
	result := f.request(t, "POST", "/issue", deliveryRequest, 200)
	for _, format := range []string{"pfx", "pem"} {
		if format == "pem" {
			f.ca.pair(t, 654321, "leaf.test", "alt.test")
			result = f.request(t, "POST", "/"+result.Certificate.ID+"/renew", "", 200)
		}
		if result.Certificate.KeyDelivery != "prepared" || result.Download == nil || result.Download.Terminal != nil {
			t.Fatal("browser bundle unavailable")
		}
		data := result.Download.Data
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		for _, file := range archive.File {
			reader, err := file.Open()
			if err != nil {
				t.Fatal(err)
			}
			content, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				t.Fatal(err)
			}
			files[file.Name] = string(content)
		}
		if files["cert.pem"] != os.Getenv("LEAF") ||
			(format == "pem" && (files["privkey.pem"] != os.Getenv("KEY") || files["cert.p12"] != "")) ||
			(format == "pfx" && (files["cert.p12"] != "test-pfx" || files["privkey.pem"] != "")) {
			t.Errorf("wrong %s contents", format)
		}
	}
	var events []db.AuditEvent
	if err := f.db.DB.Order("id").Find(&events).Error; err != nil || len(events) != 2 ||
		events[0].Action != "issued" || events[0].Details != "" || events[1].Action != "renewed" ||
		events[1].Details != "Previous certificate ID: "+events[0].CertID || events[1].CertID != result.Certificate.ID {
		t.Fatal("expected exactly one issuance and one renewal without request data")
	}
	if strings.Join(f.notifications, ",") != "issued,renewed" {
		t.Fatal("missing issuance or renewal notification")
	}
}
