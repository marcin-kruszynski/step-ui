package uitls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// The operator's last supplied certificate is the explicit trust anchor.
// A single certificate pins that exact leaf, including self-signed sites.
func suppliedNames() ([]string, error) {
	names := []string{os.Getenv("STEP_UI_TLS_CERT_FILE"), os.Getenv("STEP_UI_TLS_KEY_FILE")}
	if names[0] == "" && names[1] == "" {
		names = []string{"cert.pem", "privkey.pem"}
	}
	for _, n := range names {
		if !filepath.IsLocal(n) {
			return nil, errors.New("set both TLS filenames relative to tls/")
		}
	}
	return names, nil
}

func Supplied() (*tls.Certificate, error) {
	names, err := suppliedNames()
	if err != nil {
		return nil, err
	}
	dir, err := os.OpenRoot("/supplied")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	cert, err := dir.ReadFile(names[0])
	if err != nil {
		return nil, err
	}
	key, err := dir.ReadFile(names[1])
	if err != nil {
		return nil, err
	}
	return suppliedPair(cert, key, os.Getenv("STEP_UI_TLS_HOST"))
}

func suppliedPair(cert, key []byte, host string) (*tls.Certificate, error) {
	if host == "" {
		return nil, errors.New("missing TLS hostname")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	roots, chain := x509.NewCertPool(), x509.NewCertPool()
	for i, der := range pair.Certificate {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, e
		}
		if i == 0 {
			pair.Leaf = c
		}
		if i == len(pair.Certificate)-1 {
			roots.AddCert(c)
		} else if i > 0 {
			chain.AddCert(c)
		}
	}
	if len(pair.Certificate) == 1 && (!bytes.Equal(pair.Leaf.RawIssuer, pair.Leaf.RawSubject) || pair.Leaf.CheckSignature(pair.Leaf.SignatureAlgorithm, pair.Leaf.RawTBSCertificate, pair.Leaf.Signature) != nil) {
		return nil, errors.New("include the issuing chain for a non-self-signed server certificate")
	}
	if pair.Leaf.IsCA {
		return nil, errors.New("expected server leaf")
	}
	_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: chain, DNSName: host})
	return &pair, err
}

func Files(ctx context.Context) (*Manager, error) {
	pair, err := Supplied()
	if err != nil {
		return nil, err
	}
	m := &Manager{pair: pair, files: true, host: os.Getenv("STEP_UI_TLS_HOST"), leaf: pair.Leaf}
	m.workers.Go(func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				next, err := Supplied()
				if err != nil {
					m.mu.Lock()
					m.lastError = "Replacement rejected. Serving the previous certificate until expiry. Retrying every five seconds."
					m.mu.Unlock()
					log.Printf("TLS files rejected, retaining previous pair until expiry and retrying: %v", err)
					continue
				}
				m.mu.Lock()
				m.pair = next
				m.leaf = next.Leaf
				m.lastError = ""
				m.mu.Unlock()
			}
		}
	})
	return m, nil
}

// Active returns only public data from the currently served generation.
// Revalidate the complete chain, including the trust anchor, at handshake time.
func (m *Manager) active() (*tls.Certificate, []byte, error) {
	m.mu.Lock()
	pair := m.pair
	anchor := m.anchor
	if m.files && pair != nil && len(pair.Certificate) > 0 {
		anchor = pair.Certificate[len(pair.Certificate)-1]
	}
	m.mu.Unlock()
	if pair == nil || pair.Leaf == nil {
		return nil, nil, errors.New("no active certificate")
	}
	if len(anchor) == 0 {
		return nil, nil, errors.New("missing trust anchor")
	}
	roots, chain := x509.NewCertPool(), x509.NewCertPool()
	root, err := x509.ParseCertificate(anchor)
	if err != nil {
		return nil, nil, err
	}
	roots.AddCert(root)
	for _, der := range pair.Certificate[1:] {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, nil, e
		}
		chain.AddCert(c)
	}
	if _, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: chain, DNSName: m.host}); err != nil {
		return nil, nil, err
	}
	return pair, anchor, nil
}
func (m *Manager) Public() ([]byte, []byte, error) {
	pair, anchor, err := m.active()
	if err != nil {
		return nil, nil, err
	}
	return pair.Certificate[0], anchor, nil
}
func (m *Manager) Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, _, err := m.active()
		return pair, err
	}}
}
func HealthTransport(leaf, anchor []byte) (*http.Transport, error) {
	root, err := x509.ParseCertificate(anchor)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: os.Getenv("STEP_UI_TLS_HOST"), VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, leaf) {
			return errors.New("active TLS generation changed")
		}
		return nil
	}}}, nil
}

// Cached permits restart during a transport outage only. A changed live
// identity, migrations and first installation must still fail closed.
func Cached(dir, host, fp string) bool {
	return storedIdentity(dir, host, fp, false)
}

// Restartable is used after a successful live CA check. Offline starts and
// migration still require an unexpired identity.
func Restartable(dir, host, fp string) bool {
	return storedIdentity(dir, host, fp, true)
}

func storedIdentity(dir, host, fp string, allowExpired bool) bool {
	managed, err := IsManaged(dir)
	if err != nil || !managed || host == "" {
		return false
	}
	return verifyStoredPair(dir, host, fp, allowExpired)
}

func CheckSwitch(dir, host, fp string) error {
	entries, e := os.ReadDir(filepath.Join(dir, "leaf"))
	if os.IsNotExist(e) || e == nil && len(entries) == 0 {
		return nil
	}
	if _, pending := os.Lstat(filepath.Join(dir, "leaf", "site.pem.pending")); !os.IsNotExist(pending) {
		return errors.New(uncertain)
	}
	if e != nil || !verifyStoredPair(dir, host, fp, true) {
		return errors.New("restore prior managed identity before switching")
	}
	return nil
}

func verifyStoredPair(dir, host, fp string, allowExpired bool) bool {
	rootPEM, err := os.ReadFile(filepath.Join(dir, "leaf", "root.crt"))
	if err != nil {
		return false
	}
	root := pinnedRoot(rootPEM, fp)
	if root == nil {
		return false
	}
	m := Manager{host: host, roots: x509.NewCertPool()}
	m.roots.AddCert(root)
	data, err := os.ReadFile(filepath.Join(dir, "leaf", "site.pem"))
	if err != nil {
		return false
	}
	now := time.Now()
	_, err = m.verify(data, now)
	if err == nil {
		return true
	}
	_, pending := os.Lstat(filepath.Join(dir, "leaf", "site.pem.pending"))
	return allowExpired && os.IsNotExist(pending) && m.expiredOnly(data, now)
}
