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
	switchReady         bool
	spent               bool
	workers             sync.WaitGroup
	host, path, keyType string
	roots               *x509.CertPool
	issue               func(context.Context, int) ([]byte, error)
	store               *settings.Store
	maxDays             int
	wake                chan struct{}

	mu          sync.Mutex
	pair        *tls.Certificate
	files       bool
	anchor      []byte
	policy      validityPolicy
	leaf        *x509.Certificate
	publishedAt time.Time
	lastError   string
	usedDefault bool
	rotate      bool
}

func IsManaged(dir string) (bool, error) {
	path := filepath.Join(dir, "mode")
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() {
		return false, errors.New("restore regular TLS mode file")
	}
	mode, err := os.ReadFile(path)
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

	base := dir
	dir = filepath.Join(dir, "leaf")
	firstSwitch := false
	if _, stateErr := os.Lstat(filepath.Join(base, ".issue")); !os.IsNotExist(stateErr) {
		if _, siteErr := os.Lstat(filepath.Join(dir, "site.pem")); os.IsNotExist(siteErr) {
			if !ResumeBeforeSign(base, strings.ToLower(strings.ReplaceAll(strings.TrimSpace(client.CARootFingerprint), ":", "")), trust) {
				return nil, errors.New(uncertain)
			}
			firstSwitch = true
		}
	}
	rootPath := filepath.Join(dir, "root.crt")
	rootPEM, err := os.ReadFile(rootPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	fp := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(client.CARootFingerprint), ":", ""))
	root := pinnedRoot(rootPEM, fp)
	if root == nil {
		if _, statErr := os.Lstat(filepath.Join(dir, "site.pem")); !errors.Is(statErr, os.ErrNotExist) || len(rootPEM) > 0 {
			return nil, errors.New("restore pinned TLS root")
		}
		rootPEM, err = trust.Root(ctx)
		if err != nil {
			return nil, fmt.Errorf("fetch trusted root: %w", err)
		}
		root = pinnedRoot(rootPEM, fp)
		if root == nil {
			return nil, errors.New("invalid CA root or fingerprint")
		}
		if firstSwitch {
			err = stageRoot(base, rootPEM)
		} else {
			err = writeAtomic(rootPath, rootPEM)
		}
		if err != nil {
			return nil, err
		}
	}
	m := &Manager{
		switchReady: firstSwitch, host: host, path: filepath.Join(dir, "site.pem"), roots: x509.NewCertPool(),
		store: store, maxDays: int(client.MaxDuration / (24 * time.Hour)), wake: make(chan struct{}, 1),
	}
	m.roots.AddCert(root)
	m.anchor = root.Raw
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
		bundle, err := client.IssueWithReservation(ctx, host, []string{host}, days, keyType, m.reserve)
		var denied *step.ValidityError
		if errors.As(err, &denied) {
			// The CA refused this request and signed nothing. Settle the
			// reservation into a durable refusal marker and give the one-time
			// switch consent back, so an interruption before the next
			// successful signature can still be completed after a restart.
			if e := m.settle(); e != nil {
				return nil, e
			}
		}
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
	if err != nil && data != nil && !m.expiredOnly(data, time.Now()) {
		return nil, fmt.Errorf("restore verified TLS storage before issuance: %w", err)
	}
	if err != nil {
		if _, pendingErr := os.Lstat(m.path + ".pending"); !errors.Is(pendingErr, os.ErrNotExist) {
			return nil, errors.New(uncertain)
		}
		if err := m.replace(ctx); err != nil {
			return nil, err
		}
	} else {
		pair, err := tls.X509KeyPair(data, data)
		if err != nil {
			return nil, err
		}
		m.pair = &pair
		m.leaf = leaf
		if info, err := os.Stat(m.path); err == nil {
			m.publishedAt = info.ModTime()
		}
		if days := m.effectiveDays(m.policy.Days); m.policy.ChangedAt.IsZero() && days > 0 &&
			int(leaf.NotAfter.Sub(leaf.NotBefore).Round(24*time.Hour)/(24*time.Hour)) != days {
			m.rotate = true
		}
	}
	if _, e := os.Lstat(m.path + ".pending"); !errors.Is(e, os.ErrNotExist) {
		m.lastError = uncertain
		log.Print(uncertain)
	} else {
		m.workers.Go(func() { m.maintain(ctx) })
	}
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

// An expired leaf is evidence of the prior identity only. Never serve it.
// Confirm the path at leaf expiry and require every issuer to remain valid now.
func (m *Manager) expiredOnly(data []byte, now time.Time) bool {
	pair, err := tls.X509KeyPair(data, data)
	if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || !now.After(pair.Leaf.NotAfter) {
		return false
	}
	leaf := pair.Leaf
	chain := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			return false
		}
		chain.AddCert(cert)
	}
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: m.roots, Intermediates: chain, DNSName: m.host, CurrentTime: leaf.NotAfter})
	if err != nil {
		return false
	}
	for _, path := range paths {
		valid := len(path) > 1
		for _, ca := range path[1:] {
			if now.Before(ca.NotBefore) || now.After(ca.NotAfter) {
				valid = false
			}
		}
		if valid {
			return true
		}
	}
	return false
}

func (m *Manager) replace(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	m.mu.Lock()
	policy := m.policy
	allowFallback := m.leaf == nil || !time.Now().Before(renewalDue(m.leaf))
	// This start still owns the one-time switch consent. A definite refusal
	// gives that consent back for the operator's next attempt, so this start
	// must not spend it again on a second request of its own.
	ownsConsent := m.switchReady
	m.mu.Unlock()

	days := m.effectiveDays(policy.Days)
	data, leaf, err := m.issueVerified(ctx, days)
	var preferenceError error
	var denied *step.ValidityError
	if days > 0 && allowFallback && !ownsConsent && ctx.Err() == nil && errors.As(err, &denied) {
		// Keep the panel reachable if the CA no longer accepts the configured validity.
		preferenceError = err
		data, leaf, err = m.issueVerified(ctx, 0)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// Publish a confirmed response even if a newer request arrived in flight.
	changed := m.policy != policy
	if err == nil {
		prior := "empty"
		old, e := os.ReadFile(m.path)
		if e == nil {
			prior = fmt.Sprintf("%x", sha256.Sum256(old))
		} else if !os.IsNotExist(e) {
			err = e
		}
		if err == nil {
			err = writeAtomic(m.path, data)
		}
		if err == nil {
			proof := fmt.Sprintf("%x %s\n", sha256.Sum256(data), prior)
			err = writeAtomic(m.path+".confirmed", []byte(proof))
		}
		if err == nil {
			err = m.release()
		}
		if err == nil {
			m.clearRefusal()
		}
	}
	if err != nil {
		m.usedDefault = false
		m.lastError = renewalError(err)
		if _, e := os.Lstat(m.path + ".pending"); !errors.Is(e, os.ErrNotExist) {
			m.lastError = uncertain
			return errors.New(uncertain)
		}
		return err
	}
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return err
	}
	m.pair = &pair
	m.leaf, m.publishedAt, m.rotate = leaf, time.Now(), changed
	m.lastError = ""
	m.usedDefault = preferenceError != nil
	if preferenceError != nil {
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
			if err.Error() == uncertain {
				log.Print(uncertain)
				return
			}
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
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(path)
}

func (m *Manager) Wait() { m.workers.Wait() }

const uncertain = "HTTPS signing result is unconfirmed. Automatic issuance is stopped. Reconcile site.pem.pending with the CA journal before retrying."

func syncDir(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (m *Manager) reserve() error {
	path := m.path + ".pending"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New(uncertain)
	}
	_, err = fmt.Fprintln(f, time.Now().UTC().Format(time.RFC3339Nano), m.host, m.keyType)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.New(uncertain)
	}
	if err = syncDir(path); err != nil {
		return err
	}
	if m.switchReady {
		if err = m.spendSwitch(); err != nil {
			return err
		}
		m.switchReady, m.spent = false, true
	}
	return nil
}

// settle records a definite CA refusal. Renaming the reservation into a
// refusal marker is atomic, so every state after it can be resumed: the
// marker proves the CA signed nothing, and the consent an interrupted
// settlement left spent is given back here.
func (m *Manager) settle() error {
	pending, denied := m.path+".pending", m.path+".denied"
	if err := os.Rename(pending, denied); err != nil {
		return err
	}
	if err := syncDir(pending); err != nil {
		return err
	}
	if !m.spent {
		return nil
	}
	dir := filepath.Dir(filepath.Dir(m.path))
	state := filepath.Join(dir, ".issue")
	link, spent := filepath.Join(state, "ready"), filepath.Join(state, "spent")
	if err := os.Rename(spent, link); err != nil {
		return err
	}
	if err := syncDir(link); err != nil {
		return err
	}
	if !readyLink(dir) {
		return errors.New(uncertain)
	}
	m.switchReady, m.spent = true, false
	return nil
}

// clearRefusal removes a stale refusal marker after a confirmed publication.
// The marker only matters while no certificate exists, so a leftover never
// authorizes another first signature.
func (m *Manager) clearRefusal() {
	path := m.path + ".denied"
	if os.Remove(path) == nil {
		_ = syncDir(path)
	}
}

func (m *Manager) release() error {
	path := m.path + ".pending"
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncDir(path)
}
