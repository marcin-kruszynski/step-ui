//go:build unix

package api

import (
	"bytes"
	"context"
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

	"step-ca-webui/internal/db"
)

// Expire the request only once the fake CLI has reached the intended command.
// The step package tests real timers separately.
type stepDeadline struct {
	context.Context
	expired chan struct{}
}

func (d stepDeadline) Done() <-chan struct{} { return d.expired }

func (d stepDeadline) Err() error {
	select {
	case <-d.expired:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func stepRequestContext(t *testing.T, calls, hang string, status int) (context.Context, context.CancelFunc) {
	const guard = 15 * time.Second
	if hang == "" {
		return context.WithTimeout(t.Context(), guard)
	}

	deadline := stepDeadline{context.Background(), make(chan struct{})}
	ctx, cancel := context.WithTimeout(deadline, guard)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				t.Errorf("request ended before step %s started", hang)
				return
			case <-ticker.C:
				data, _ := os.ReadFile(calls)
				if strings.HasSuffix(string(data), hang+"\n") {
					if status == http.StatusRequestTimeout {
						cancel()
					} else {
						close(deadline.expired)
					}
					return
				}
			}
		}
	}()
	return ctx, func() {
		cancel()
		<-done
	}
}

func TestStepRequestCancellation(t *testing.T) {
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: "host.test"}
	cert := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: subject, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "leaf"), leaf, 0600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "key"), keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, key)
	if err != nil {
		t.Fatal(err)
	}
	sign, err := json.Marshal(SignCSRRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))})
	if err != nil {
		t.Fatal(err)
	}
	const script = `#!/bin/sh
set -eu
if [ "$2" = "$HANG" ]; then
  # Partial diagnostics from a hung command must not override its timeout.
  echo "certificate with serial number '17' is already revoked" >&2
  echo "authorized maximum certificate duration of 1h" >&2
fi
echo "$2" >> "$CALLS"
if [ "$2" = "$HANG" ]; then exec /bin/sleep 30; fi
case "$2" in
  root) ;;
  revoke) [ "$3" = "$EXPECTED_SERIAL" ] ;;
  token) echo eyTest ;;
  certificate) /bin/cat "$PATH/leaf" > "$4"; /bin/cat "$PATH/key" > "$5" ;;
  sign) /bin/cat "$PATH/leaf" > "$4" ;;
  p12) echo test-pfx > "$3" ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "step"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	const issue = `{"cn":"host.test","terminal_download":true}`
	const pfx = `{"cn":"host.test","format":"pfx","pfx_password":"test-password"}`
	const interruptedPFX = `{"cn":"host.test","format":"pfx","pfx_password":"test-password","terminal_download":true}`
	for _, tc := range []struct {
		name, path, body, hang, calls, action string
		status                                int
	}{
		{"already canceled", "/issue", issue, "", "", "issue_failed", 408},
		{"renew canceled", "/source/renew", "", "", "", "renew_failed", 408},
		{"root timed out", "/issue", issue, "root", "root", "issue_failed", 504},
		{"certificate timed out", "/issue", `{"cn":"host.test","not_after_days":2}`, "certificate", "root token certificate", "issue_failed", 504},
		{"sign timed out", "/sign", string(sign), "sign", "root token sign", "sign_failed", 504},
		{"revoke timed out", "/source/revoke", "", "revoke", "root token revoke", "revoke_failed", 504},
		{"PFX timed out", "/issue", interruptedPFX, "p12", "root token certificate p12", "delivery_failed", 504},
		{"renewal PFX canceled", "/source/renew", interruptedPFX, "p12", "root token certificate p12", "delivery_failed", 408},
		{"issued before cancellation", "/issue", issue, "", "root token certificate", "issued", 408},
		{"renewed before cancellation", "/source/renew", `{"format":"pem"}`, "", "root token certificate", "renewed", 408},
		{"signed before cancellation", "/sign", string(sign), "", "root token sign", "signed_csr", 408},
		{"revoked before cancellation", "/source/revoke", "", "", "root token revoke", "revoked", 408},
		{"successful PFX", "/issue", pfx, "", "root token certificate p12", "issued", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupDeliveryHandlers(t)
			f.router.POST("/sign", f.SignCSR)
			source := db.Certificate{ID: "source", CN: "host.test", SANs: "[]", Status: "active", KeyStrategy: "server",
				Serial: "17", SerialFormat: "decimal", NotAfter: time.Now().Add(time.Hour)}
			if err := f.db.CreateCertificate(&source); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CALLS", f.calls)
			t.Setenv("HANG", tc.hang)
			t.Setenv("EXPECTED_SERIAL", source.Serial)
			ctx, cancel := stepRequestContext(t, f.calls, tc.hang, tc.status)
			defer cancel()
			if tc.calls == "" {
				cancel()
			}
			notify := f.db.OnCertificate
			f.db.OnCertificate = func(event db.CertificateEvent) {
				notify(event)
				if event.Action != "revoked" && event.Serial != "42" {
					t.Error("notification lost confirmed serial")
				}
				if tc.status == http.StatusRequestTimeout && tc.hang == "" {
					cancel()
				}
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.AddCookie(f.cookie)
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != tc.status || bytes.Contains(rec.Body.Bytes(), []byte("test-password")) ||
				bytes.Contains(rec.Body.Bytes(), []byte("PRIVATE KEY")) || len(f.terminal.pending) != 0 {
				t.Fatalf("unexpected response or secret exposure (HTTP %d)", rec.Code)
			}
			var result deliveryResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || (result.Download != nil) != (tc.status == http.StatusOK) {
				t.Fatal("invalid response or unexpected download")
			}
			got, _ := os.ReadFile(f.calls)
			if strings.Join(strings.Fields(string(got)), " ") != tc.calls {
				t.Error("unexpected step calls")
			}
			stored, err := f.db.GetCertificate(source.ID)
			if err != nil || (stored.Status == "revoked") != (tc.action == "revoked") {
				t.Error("unexpected source status")
			}
			events, err := f.db.GetAuditEvents("", 10)
			if err != nil || len(events) != 1 || events[0].Who != "operator" || events[0].Action != tc.action {
				t.Fatalf("expected exactly one %s audit event by the administrator", tc.action)
			}
			event := events[0]
			switch {
			case tc.action == "delivery_failed":
				if rec.Header().Get("Cache-Control") != "no-store" || result.Code != "delivery_failed" {
					t.Fatal("expected a non-cacheable delivery failure")
				}
				checkInterruptedDelivery(t, f, result.Certificate, event, tc.path)
			case strings.HasSuffix(tc.action, "_failed"):
				reason := "timeout"
				if tc.status == http.StatusRequestTimeout {
					reason = "canceled"
				}
				target := ""
				if strings.HasPrefix(tc.path, "/source/") {
					target = source.ID
				}
				if f.recorded || len(f.notifications) != 0 || event.Details != reason || event.CertID != target || result.Certificate.ID != "" {
					t.Fatal("unexpected audit reason or success before CA confirmation")
				}
			default:
				if !f.recorded || event.CertID == "" || len(f.notifications) != 1 || f.notifications[0] != tc.action {
					t.Error("confirmed operation lost or duplicated")
				}
				if tc.action == "issued" || tc.action == "renewed" {
					cert, err := f.db.GetCertificate(event.CertID)
					if err != nil || cert.Serial != "42" || cert.KeyDelivery != "prepared" {
						t.Error("committed delivery status changed")
					}
				}
			}
		})
	}
}

func checkInterruptedDelivery(t *testing.T, f *deliveryTest, response CertResponse, event db.AuditEvent, path string) {
	t.Helper()
	var added []db.Certificate
	if err := f.db.DB.Where("id <> ?", "source").Find(&added).Error; err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0].Status != "active" || added[0].Serial != "42" || added[0].KeyDelivery != "failed" {
		t.Fatal("interrupted PFX did not preserve exactly one revocable certificate")
	}
	cert := added[0]
	if response.ID != cert.ID || response.Serial != cert.Serial || response.KeyDelivery != "failed" || response.Status != "active" {
		t.Fatal("response does not identify the failed delivery")
	}
	details := "Private key bundle unavailable for serial 42, stage: pfx_create"
	if path == "/source/renew" {
		details += ", previous certificate ID: source"
	}
	if !f.recorded || len(f.notifications) != 0 || event.CertID != cert.ID || event.Details != details {
		t.Fatal("unexpected PFX audit details or success notification")
	}
	t.Setenv("EXPECTED_SERIAL", cert.Serial)
	f.request(t, http.MethodPost, "/"+cert.ID+"/revoke", "", http.StatusOK)
	stored, err := f.db.GetCertificate(cert.ID)
	if err != nil || stored.Status != "revoked" || stored.KeyDelivery != "failed" || strings.Join(f.notifications, ",") != "revoked" {
		t.Fatal("revocation failed or lost delivery history")
	}
}
