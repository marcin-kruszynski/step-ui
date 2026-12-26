package uitls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/step"
)

func testPEM(t *testing.T, now time.Time) (root, bundle []byte, fp string) {
	t.Helper()
	return testPEMWithCurve(t, now, elliptic.P256())
}

func testPEMWithCurve(t *testing.T, now time.Time, curve elliptic.Curve) (root, bundle []byte, fp string) {
	t.Helper()
	cakey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &cakey.PublicKey, cakey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	root = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"ui.example.test"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.3")}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, cakey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	bundle = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	return root, bundle, hex.EncodeToString(sum[:])
}

func TestManagedIdentityAndAtomicReplacement(t *testing.T) {
	now := time.Now()
	root, pair, fp := testPEM(t, now)
	other, otherPair, _ := testPEM(t, now)
	pool := x509.NewCertPool()
	pool.AddCert(pinnedRoot(append(bytes.Clone(root), other...), fp))
	m := Manager{host: "ui.example.test", path: filepath.Join(t.TempDir(), "site.pem"), roots: pool,
		issue: func(context.Context, int) ([]byte, error) { return pair, nil }}
	if err := m.replace(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(m.path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("unexpected key file permissions", err)
	}
	for _, tc := range []struct {
		name string
		data []byte
		at   time.Time
		ok   bool
	}{
		{"ui.example.test", pair, now, true}, {"192.0.2.3", pair, now, true}, {"other.test", pair, now, false},
		{"ui.example.test", otherPair, now, false}, {"ui.example.test", pair, now.Add(2 * time.Hour), false},
		{"ui.example.test", root, now, false},
	} {
		m.host = tc.name
		_, err := m.verify(tc.data, tc.at)
		if (err == nil) != tc.ok {
			t.Fatalf("host %s valid=%v: %v", tc.name, tc.ok, err)
		}
	}
	m.host = "ui.example.test"
	for _, issue := range []func(context.Context, int) ([]byte, error){
		func(context.Context, int) ([]byte, error) { return nil, errors.New("issuer offline") },
		func(context.Context, int) ([]byte, error) { return otherPair, nil },
	} {
		m.issue = issue
		if err := m.replace(context.Background()); err == nil {
			t.Fatal("unexpected replacement")
		}
		data, err := os.ReadFile(m.path)
		if err != nil || !bytes.Equal(data, pair) {
			t.Fatal("last valid certificate changed", err)
		}
	}
}

func TestRestartReusesVerifiedCertificateWithoutCA(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "leaf"), 0700); err != nil {
		t.Fatal(err)
	}
	root, pair, fp := testPEM(t, time.Now())
	for name, data := range map[string][]byte{"mode": []byte("step-ca"), "leaf/root.crt": root, "leaf/site.pem": pair} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Empty CA URL makes a network fetch or new issuance fail immediately.
	if _, err := Start(ctx, dir, "ui.example.test", step.NewStepClient("", fp, "", ""), catrust.New("", fp), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mode"), []byte("files"), 0444); err != nil {
		t.Fatal(err)
	}
	if manager, err := Start(ctx, dir, "", nil, nil, nil); err != nil || manager != nil {
		t.Fatal(err)
	}
}

func TestMaintainRenewsAnOverdueCertificate(t *testing.T) {
	now := time.Now()
	root, pair, fp := testPEM(t, now)
	roots := x509.NewCertPool()
	roots.AddCert(pinnedRoot(root, fp))
	m := Manager{
		host: "ui.example.test", path: filepath.Join(t.TempDir(), "site.pem"), roots: roots,
		issue: func(context.Context, int) ([]byte, error) { return pair, nil },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	m.leaf = &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Minute)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.maintain(ctx)
	}()
	defer func() { cancel(); <-done }()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("overdue certificate was not renewed")
		case <-ticker.C:
			data, err := os.ReadFile(m.path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || !bytes.Equal(data, pair) {
				t.Fatal("invalid renewed certificate", err)
			}
			return
		}
	}
}

func TestManagedValidityFallbackRequiresCARefusal(t *testing.T) {
	for _, failure := range []error{context.Canceled, context.DeadlineExceeded, errors.New("step command failed"), &step.ValidityError{Days: 2, Maximum: "24h"}} {
		var calls []int
		m := Manager{
			policy: validityPolicy{Days: 2},
			issue: func(ctx context.Context, days int) ([]byte, error) {
				calls = append(calls, days)
				return nil, failure
			},
		}
		if err := m.replace(t.Context()); !errors.Is(err, failure) {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []int{2}
		if _, denied := failure.(*step.ValidityError); denied {
			want = append(want, 0)
		}
		if !slices.Equal(calls, want) {
			t.Errorf("%v: requested validity %v, want %v", failure, calls, want)
		}
	}
}

func TestIntermediateExpiryBlocksActiveAndHealth(t *testing.T) {
	now := time.Now()
	makeCert := func(serial int64, ca bool, until time.Time, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		spec := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: fmt.Sprint(serial)}, BasicConstraintsValid: true, IsCA: ca, NotBefore: now.Add(-time.Hour), NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature}
		if ca {
			spec.KeyUsage |= x509.KeyUsageCertSign
		} else {
			spec.DNSNames = []string{"localhost"}
		}
		if parent == nil {
			parent = spec
			signer = key
		}
		der, e := x509.CreateCertificate(rand.Reader, spec, parent, &key.PublicKey, signer)
		if e != nil {
			t.Fatal(e)
		}
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return cert, key
	}
	root, rk := makeCert(1, true, now.Add(time.Hour), nil, nil)
	intermediate, ik := makeCert(2, true, now.Add(3*time.Second), root, rk)
	leaf, key := makeCert(3, false, now.Add(time.Hour), intermediate, ik)
	m := Manager{host: "localhost", anchor: root.Raw, pair: &tls.Certificate{Certificate: [][]byte{leaf.Raw, intermediate.Raw}, Leaf: leaf, PrivateKey: key}}
	if _, _, err := m.Public(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(intermediate.NotAfter) + time.Millisecond*50)
	if _, err := m.Config().GetCertificate(nil); err == nil {
		t.Fatal("served expired chain")
	}
	if _, _, err := m.Public(); err == nil {
		t.Fatal("healthy with expired intermediate")
	}
}

func TestPersistentSigningReservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site.pem")
	original := Manager{path: path}
	if err := original.reserve(); err != nil {
		t.Fatal(err)
	}
	restart := Manager{path: path, lastError: uncertain}
	if err := restart.reserve(); err == nil {
		t.Fatal("signed twice")
	}
	if err := restart.SetValidity(2, "admin"); err == nil {
		t.Fatal("reset unresolved request")
	}
}

func TestExpiredManagedRestart(t *testing.T) {
	now := time.Now()
	root, data, fp := testPEM(t, now.Add(-2*time.Hour))
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "leaf"), 0700); err != nil {
		t.Fatal(err)
	}
	for file, b := range map[string][]byte{"mode": []byte("step-ca"), "leaf/root.crt": root, "leaf/site.pem": data} {
		if err := os.WriteFile(filepath.Join(dir, file), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	const host = "ui.example.test"
	if Cached(dir, host, fp) || !Restartable(dir, host, fp) || Restartable(dir, "elsewhere.example.test", fp) || Restartable(dir, host, "invalid") {
		t.Fatal("expired leaf recovery identity")
	}
	if err := os.WriteFile(filepath.Join(dir, "leaf/site.pem.pending"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if Restartable(dir, host, fp) {
		t.Fatal("recovery while pending")
	}
}
func TestSuppliedCopyCommitment(t *testing.T) {
	dir, backup, live, saved := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("STEP_UI_TLS_CERT_FILE", "server.crt")
	t.Setenv("STEP_UI_TLS_KEY_FILE", "server.key")
	write := func(dir, n string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{dir, backup} {
		write(p, "mode", []byte("files"))
	}
	pair := func(p string, root, data []byte) {
		cert, key := pem.Decode(data)
		write(p, "server.crt", append(pem.EncodeToMemory(cert), root...))
		write(p, "server.key", key)
	}
	root, data, _ := testPEM(t, time.Now())
	pair(live, root, data)
	pair(saved, root, data)
	const host = "ui.example.test"
	id, e := storageID(dir, live, host, "")
	if e != nil {
		t.Fatal(e)
	}
	check := func() error { return checkCopies(dir, backup, live, saved, host, "", id) }
	if e = check(); e != nil {
		t.Fatal(e)
	}
	if checkCopies(dir, backup, live, live, host, "", id) == nil {
		t.Fatal("alias")
	}
	other, second, _ := testPEM(t, time.Now())
	pair(live, other, second)
	if check() == nil {
		t.Fatal("changed working pair")
	}
	pair(saved, other, second)
	if check() == nil {
		t.Fatal("both pairs substituted")
	}
	pair(live, root, data)
	if check() == nil {
		t.Fatal("changed backup")
	}
}

func TestRenewalDefaultSuccessAndPublicFailure(t *testing.T) {
	root, data, fp := testPEMWithCurve(t, time.Now(), elliptic.P384())
	pool := x509.NewCertPool()
	pool.AddCert(pinnedRoot(root, fp))
	var calls []int
	m := Manager{host: "ui.example.test", keyType: step.DefaultKeyType, roots: pool, path: filepath.Join(t.TempDir(), "site.pem"), policy: validityPolicy{Days: 2}}
	m.issue = func(_ context.Context, days int) ([]byte, error) {
		calls = append(calls, days)
		if days > 0 {
			return nil, &step.ValidityError{Days: days, Maximum: "restricted-policy"}
		}
		return data, nil
	}
	if e := m.replace(t.Context()); e != nil {
		t.Fatal(e)
	}
	r := m.Renewal()
	if !slices.Equal(calls, []int{2, 0}) || !r.UsedDefault || r.Pending || r.Error != "" || !m.Status().UsedDefault || !r.NotAfter.Equal(m.leaf.NotAfter) {
		t.Fatal(calls, r)
	}
	if e := m.replace(t.Context()); e == nil {
		t.Fatal("expected actual refusal while prior leaf is fresh")
	}
	r = m.Renewal()
	if r.UsedDefault || r.Error == "" || r.Stopped || r.Error == m.Status().Error {
		t.Fatal("did not separate private failure", r)
	}
}
