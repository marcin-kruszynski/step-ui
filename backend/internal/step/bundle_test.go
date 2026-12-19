package step

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"os/exec"
	"testing"
	"time"
)

func testCertBundle(t *testing.T) *CertBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPEM, intermediates, err := splitCertificateChain(leaf)
	if err != nil || len(intermediates) != 0 {
		t.Fatalf("leaf without intermediates: %v", err)
	}
	return &CertBundle{CertPEM: certPEM, FullChainPEM: leaf, KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})}
}

// Exercise the CLI used by the production image, including a root-signed leaf.
func TestPFXBundleContainsOnlyTheProtectedKey(t *testing.T) {
	if _, err := exec.LookPath("step"); err != nil {
		t.Skip("requires Smallstep CLI")
	}
	bundle := testCertBundle(t)
	const password = "test-only-export-password"
	client := &StepClient{}
	raw, err := client.CreateDownloadBundle(t.Context(), bundle, "pfx", password)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	pfx := false
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name == "privkey.pem" || bytes.Contains(data, []byte(password)) || bytes.Contains(data, []byte("PRIVATE KEY-----")) {
			t.Fatalf("unprotected credential in %q", entry.Name)
		}
		if entry.Name == "cert.p12" && len(data) > 0 {
			pfx = true
		}
	}
	if !pfx {
		t.Fatal("missing PKCS#12 bundle")
	}
}
