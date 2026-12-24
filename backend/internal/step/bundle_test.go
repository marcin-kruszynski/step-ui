package step

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestDeliveryStageZIPFailure(t *testing.T) {
	// A small archive flushes to the broken destination only on Close.
	r, w := io.Pipe()
	defer w.Close()
	r.CloseWithError(errors.New("sensitive diagnostic"))
	err := writeBundleZIP(w, []bundleFile{{"cert.pem", []byte("test")}})
	if !errors.Is(err, errZIPPack) || DeliveryStage(fmt.Errorf("wrapped: %w", err)) != "zip_pack" {
		t.Fatal("ZIP write failure lost its stage")
	}
	if DeliveryStage(errors.New(err.Error())) != "unknown" {
		t.Fatal("an unrelated error was classified by its text")
	}
}

func testCertBundle(t *testing.T) *CertBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{Subject: pkix.Name{CommonName: "fixture"}, SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROOT", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})))
	t.Setenv("PIN", fingerprint(rootDER))
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "host.test"}, SerialNumber: big.NewInt(3), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, root, &key.PublicKey, caKey)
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

// Exercise the actual PEM encodings emitted by step without connecting to a CA.
func TestDownloadBundleKeyTypes(t *testing.T) {
	if _, err := exec.LookPath("step"); err != nil {
		t.Skip("requires Smallstep CLI")
	}
	t.Setenv("STEPPATH", t.TempDir())
	for _, keyType := range []string{"ec-p256", "ec-p384", "rsa-2048", "rsa-3072", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"} {
		t.Run(keyType, func(t *testing.T) {
			dir := t.TempDir()
			cert, key := filepath.Join(dir, "leaf.crt"), filepath.Join(dir, "leaf.key")
			keyArgs, err := keyArguments(keyType)
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"certificate", "create", "local.test", cert, key, "--profile", "self-signed", "--subtle", "--no-password", "--insecure"}
			ctx, cancel := context.WithTimeout(t.Context(), operationTimeout)
			defer cancel()
			if _, err := runStep(ctx, append(args, keyArgs...)...); err != nil {
				t.Fatal("local key generation failed")
			}
			leaf, err := os.ReadFile(cert)
			if err != nil {
				t.Fatal(err)
			}
			private, err := os.ReadFile(key)
			if err != nil {
				t.Fatal(err)
			}
			bundle := &CertBundle{CertPEM: leaf, FullChainPEM: leaf, KeyPEM: private}
			for _, format := range []string{"pem", "pfx"} {
				if _, err := (&StepClient{}).CreateDownloadBundle(t.Context(), bundle, format, "test-only-export-password"); err != nil {
					t.Errorf("%s: %v", format, err)
				}
			}
		})
	}
}
