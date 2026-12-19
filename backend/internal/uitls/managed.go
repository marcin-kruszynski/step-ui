// Package uitls maintains the one server certificate selected for the UI.
package uitls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/settings"
	"step-ca-webui/internal/step"
)

type Manager struct {
	host, path, keyType string
	roots               *x509.CertPool
	issue               func(context.Context, int) ([]byte, error)
	store               *settings.Store
	maxDays             int
	wake                chan struct{}

	mu          sync.Mutex
	policy      validityPolicy
	leaf        *x509.Certificate
	publishedAt time.Time
	lastError   string
	rotate      bool
}

func IsManaged(dir string) (bool, error) {
	mode, err := os.ReadFile(filepath.Join(dir, "mode"))
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(mode)) {
	case "files":
		return false, nil
	case "step-ca":
		return true, nil
	default:
		return false, errors.New("unknown UI TLS mode")
	}
}

func Start(ctx context.Context, dir, host string, client *step.StepClient, trust *catrust.Fetcher, store *settings.Store) (*Manager, error) {
	managed, err := IsManaged(dir)
	if err != nil || !managed {
		return nil, err
	}
	if host == "" || client.CARootFingerprint == "" {
		return nil, errors.New("managed HTTPS needs a UI host and a trusted CA root fingerprint")
	}

	dir = filepath.Join(dir, "leaf")
	rootPath := filepath.Join(dir, "root.crt")
	rootPEM, err := os.ReadFile(rootPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	fp := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(client.CARootFingerprint), ":", ""))
	root := pinnedRoot(rootPEM, fp)
	if root == nil {
		rootPEM, err = trust.Root(ctx)
		if err != nil {
			return nil, fmt.Errorf("fetch trusted root: %w", err)
		}
		root = pinnedRoot(rootPEM, fp)
		if root == nil {
			return nil, errors.New("invalid CA root or fingerprint")
		}
		if err := writeAtomic(rootPath, rootPEM); err != nil {
			return nil, err
		}
	}
	m := &Manager{
		host: host, path: filepath.Join(dir, "site.pem"), roots: x509.NewCertPool(),
		store: store, maxDays: int(client.MaxDuration / (24 * time.Hour)), wake: make(chan struct{}, 1),
	}
	m.roots.AddCert(root)
	keyType := os.Getenv("STEP_UI_TLS_KEY_TYPE")
	if keyType == "" {
		keyType = step.DefaultKeyType
	}
	if keyType != step.DefaultKeyType && keyType != "ml-dsa-65" {
		return nil, errors.New("STEP_UI_TLS_KEY_TYPE must be ec-p384 or ml-dsa-65")
	}
	m.keyType = keyType
	if m.maxDays > 0 {
		m.policy.Days = useMaximum
	}
	if store != nil {
		if _, err := store.Get(settingsKey, &m.policy); err != nil {
			return nil, err
		}
	}
	m.issue = func(ctx context.Context, days int) ([]byte, error) {
		bundle, err := client.IssueCertificate(ctx, host, []string{host}, days, keyType)
		if err != nil {
			return nil, err
		}
		return append(bytes.Clone(bundle.FullChainPEM), bundle.KeyPEM...), nil
	}
	data, err := os.ReadFile(m.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	leaf, err := m.verify(data, time.Now())
	if err != nil {
		if err := m.replace(ctx); err != nil {
			return nil, err
		}
	} else {
		m.leaf = leaf
		if info, err := os.Stat(m.path); err == nil {
			m.publishedAt = info.ModTime()
		}
		if days := m.effectiveDays(m.policy.Days); m.policy.ChangedAt.IsZero() && days > 0 &&
			int(leaf.NotAfter.Sub(leaf.NotBefore).Round(24*time.Hour)/(24*time.Hour)) != days {
			m.rotate = true
		}
	}
	go m.maintain(ctx)
	return m, nil
}

func matchesKeyType(leaf *x509.Certificate, keyType string) bool {
	switch key := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return keyType == step.DefaultKeyType && key.Curve == elliptic.P384()
	case *mldsa.PublicKey:
		return keyType == "ml-dsa-65" && key.Parameters() == mldsa.MLDSA65()
	default:
		return false
	}
}

func pinnedRoot(data []byte, fingerprint string) *x509.Certificate {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil
	}
	sum := sha256.Sum256(b.Bytes)
	if hex.EncodeToString(sum[:]) != fingerprint {
		return nil
	}
	root, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return root
}

func (m *Manager) verify(data []byte, now time.Time) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		intermediates.AddCert(cert)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: m.roots, Intermediates: intermediates, DNSName: m.host, CurrentTime: now})
	return leaf, err
}

func (m *Manager) replace(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	m.mu.Lock()
	policy := m.policy
	allowFallback := m.leaf == nil || !time.Now().Before(renewalDue(m.leaf))
	m.mu.Unlock()

	days := m.effectiveDays(policy.Days)
	data, leaf, err := m.issueVerified(ctx, days)
	var preferenceError error
	var denied *step.ValidityError
	if days > 0 && allowFallback && ctx.Err() == nil && errors.As(err, &denied) {
		// Keep the panel reachable if the CA no longer accepts the configured validity.
		preferenceError = err
		data, leaf, err = m.issueVerified(ctx, 0)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.policy != policy {
		return nil // Newer settings will wake the worker.
	}
	if err == nil {
		err = writeAtomic(m.path, data)
	}
	if err != nil {
		m.lastError = renewalError(err)
		return err
	}
	m.leaf, m.publishedAt, m.rotate = leaf, time.Now(), false
	m.lastError = ""
	if preferenceError != nil {
		m.lastError = "Using CA default after a failed validity request. " + renewalError(preferenceError)
		log.Printf("UI TLS requested validity failed; issued with CA default: %v", preferenceError)
	}
	log.Printf("Published UI TLS certificate for %s, serial %s, valid until %s", m.host, leaf.SerialNumber, leaf.NotAfter.UTC())
	return nil
}

func (m *Manager) issueVerified(ctx context.Context, days int) ([]byte, *x509.Certificate, error) {
	data, err := m.issue(ctx, days)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := m.verify(data, time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("verify new server certificate: %w", err)
	}
	return data, leaf, nil
}

func renewalError(err error) string {
	var denied *step.ValidityError
	if errors.As(err, &denied) {
		return denied.Error()
	}
	return "The requested certificate could not be issued. Check the CA policy and backend logs."
}

func (m *Manager) maintain(ctx context.Context) {
	for {
		m.mu.Lock()
		delay := time.Until(renewalDue(m.leaf))
		if m.needsReplacement() {
			delay = time.Second
		}
		if m.lastError != "" && delay <= time.Second {
			delay = max(5*time.Second, min(time.Minute, time.Until(m.leaf.NotAfter)/4))
		}
		m.mu.Unlock()
		timer := time.NewTimer(max(time.Second, delay))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.wake:
			timer.Stop()
			continue
		case <-timer.C:
		}
		if err := m.replace(ctx); err != nil {
			log.Printf("UI TLS renewal failed, will retry: %v", err)
		}
	}
}

func renewalDue(leaf *x509.Certificate) time.Time {
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	return leaf.NotAfter.Add(-lifetime / 3)
}

// needsReplacement is called with the mutex held.
func (m *Manager) needsReplacement() bool {
	return m.rotate || m.publishedAt.Before(m.policy.ChangedAt) || !matchesKeyType(m.leaf, m.keyType)
}

// A reader always opens a complete certificate and key from the same generation.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ui-tls-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
