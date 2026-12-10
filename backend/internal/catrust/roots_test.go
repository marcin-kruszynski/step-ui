package catrust

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVerifiedRotationBundle(t *testing.T) {
	var pinned, bundle []byte
	var fp string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/root/" + fp:
			json.NewEncoder(w).Encode(map[string]string{"ca": string(pinned)})
		case "/roots.pem":
			w.Write(bundle)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	der := server.Certificate().Raw
	digest := sha256.Sum256(der)
	fp = hex.EncodeToString(digest[:])
	pinned = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(2), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err = x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	other := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	bundle = append(bytes.Clone(other), pinned...)
	f := New(server.URL, fp)
	result, err := f.RootsPEM(context.Background())
	if err != nil || !bytes.Equal(result, append(bytes.Clone(pinned), other...)) {
		t.Fatalf("rotation roots: %v", err)
	}
	for _, response := range [][]byte{other, append(bytes.Clone(pinned), []byte("broken PEM")...)} {
		bundle = response
		if _, err = f.RootsPEM(context.Background()); err == nil {
			t.Fatal("unusable bundle accepted")
		}
	}
}
