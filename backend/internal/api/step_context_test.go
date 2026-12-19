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
	"step-ca-webui/internal/step"

	"github.com/gin-gonic/gin"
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

func stepRequestContext(t *testing.T, calls, hang string) (context.Context, context.CancelFunc) {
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
					close(deadline.expired)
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
  root|revoke) ;;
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
	for _, tc := range []struct {
		name, path, body, hang, calls, action string
		status                                int
	}{
		{"already canceled", "/issue", issue, "", "", "", 408},
		{"renew canceled", "/source/renew", "", "", "", "", 408},
		{"root timed out", "/issue", issue, "root", "root", "", 504},
		{"certificate timed out", "/issue", `{"cn":"host.test","not_after_days":2}`, "certificate", "root token certificate", "", 504},
		{"sign timed out", "/sign", string(sign), "sign", "root token sign", "", 504},
		{"revoke timed out", "/source/revoke", "", "revoke", "root token revoke", "", 504},
		{"PFX timed out", "/issue", pfx, "p12", "root token certificate p12", "", 504},
		{"issued before cancellation", "/issue", issue, "", "root token certificate", "issued", 408},
		{"renewed before cancellation", "/source/renew", `{"format":"pem"}`, "", "root token certificate", "renewed", 408},
		{"signed before cancellation", "/sign", string(sign), "", "root token sign", "signed_csr", 408},
		{"revoked before cancellation", "/source/revoke", "", "", "root token revoke", "revoked", 408},
		{"successful PFX", "/issue", pfx, "", "root token certificate p12", "issued", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			database, err := db.NewDatabase(filepath.Join(t.TempDir(), "step.db"))
			if err != nil {
				t.Fatal(err)
			}
			sqlDB, err := database.DB.DB()
			if err != nil {
				t.Fatal(err)
			}
			defer sqlDB.Close()
			source := db.Certificate{ID: "source", CN: "host.test", SANs: "[]", Status: "active", KeyStrategy: "server",
				Serial: "17", SerialFormat: "decimal", NotAfter: time.Now().Add(time.Hour)}
			if err := database.CreateCertificate(&source); err != nil {
				t.Fatal(err)
			}
			h := NewHandlers(database, &step.StepClient{})
			h.terminal = newTerminalDownloads(time.Minute)
			router.POST("/issue", h.IssueCertificate)
			router.POST("/:id/renew", h.RenewCertificate)
			router.POST("/:id/revoke", h.RevokeCertificate)
			router.POST("/sign", h.SignCSR)
			calls := filepath.Join(t.TempDir(), "calls")
			t.Setenv("CALLS", calls)
			t.Setenv("HANG", tc.hang)
			ctx, cancel := stepRequestContext(t, calls, tc.hang)
			defer cancel()
			if tc.calls == "" {
				cancel()
			}
			var committed db.CertificateEvent
			database.OnCertificate = func(event db.CertificateEvent) {
				committed = event
				if tc.status == http.StatusRequestTimeout {
					cancel()
				}
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, tc.path, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status || bytes.Contains(rec.Body.Bytes(), []byte("test-password")) || len(h.terminal.pending) != 0 {
				t.Fatalf("unexpected response %d: %s", rec.Code, rec.Body)
			}
			got, _ := os.ReadFile(calls)
			if strings.Join(strings.Fields(string(got)), " ") != tc.calls {
				t.Errorf("unexpected step calls %q", got)
			}
			if tc.hang == "p12" {
				// Issuance must be recorded even if packaging fails without a success notification.
				var added []db.Certificate
				if err := database.DB.Where("id <> ?", source.ID).Find(&added).Error; err != nil {
					t.Fatal(err)
				}
				if len(added) != 1 || added[0].Status != "active" || added[0].Serial != "42" {
					t.Errorf("unexpected certificates after PFX timeout: %+v", added)
				}
			} else if committed.Action != tc.action || (tc.action != "" && tc.action != "revoked" && committed.Serial != "42") {
				t.Errorf("unexpected committed result %+v", committed)
			}
			stored, err := database.GetCertificate(source.ID)
			if err != nil || (stored.Status == "revoked") != (tc.action == "revoked") {
				t.Errorf("unexpected source status: %v, %v", stored, err)
			}
		})
	}
}
