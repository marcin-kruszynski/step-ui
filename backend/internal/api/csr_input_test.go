package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"step-ca-webui/internal/step"
)

func TestSignCSRDifferentiatesInputAndSigningFailures(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeRequest := func(cn string) []byte {
		t.Helper()
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: cn}, DNSNames: []string{"cert.example.test"},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	encode := func(kind string, data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}))
	}
	valid := makeRequest("cert.example.test")
	damaged := bytes.Clone(valid)
	damaged[len(damaged)-1] ^= 1
	// A valid request reaches the normal signing path, where the CLI is unavailable.
	t.Setenv("PATH", t.TempDir())
	router := gin.New()
	router.POST("/api/certs/sign-csr", NewHandlers(nil, &step.StepClient{}).SignCSR)
	for _, tc := range []struct {
		name, input string
		code        int
		contains    string
	}{
		{"plain text", "not a PEM file", 400, "PEM-encoded CSR"},
		{"wrong PEM type", encode("CERTIFICATE", valid), 400, "PEM-encoded CSR"},
		{"invalid DER", encode("CERTIFICATE REQUEST", []byte("bad")), 400, "could not be parsed"},
		{"invalid signature", encode("CERTIFICATE REQUEST", damaged), 400, "signature"},
		{"SAN only", encode("CERTIFICATE REQUEST", makeRequest("")), 400, "Common Name"},
		{"valid request with unavailable CLI", encode("CERTIFICATE REQUEST", valid), 500, "step root command failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(SignCSRRequest{CSRPEM: tc.input})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/certs/sign-csr", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			var result struct{ Error string }
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.code || !strings.Contains(result.Error, tc.contains) {
				t.Fatalf("HTTP %d: %s", w.Code, result.Error)
			}
		})
	}
}
