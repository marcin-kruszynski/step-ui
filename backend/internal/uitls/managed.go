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
	"time"

	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/step"
)

type manager struct {
	host, path string
	roots      *x509.CertPool
	issue      func(context.Context) ([]byte, error)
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

func Start(ctx context.Context, dir, host string, client *step.StepClient, trust *catrust.Fetcher) error {
	managed, err := IsManaged(dir)
	if err != nil || !managed {
		return err
	}
	if host == "" || client.CARootFingerprint == "" {
		return errors.New("managed HTTPS needs a UI host and a trusted CA root fingerprint")
	}

	dir = filepath.Join(dir, "leaf")
	rootPath := filepath.Join(dir, "root.crt")
	rootPEM, err := os.ReadFile(rootPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fp := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(client.CARootFingerprint), ":", ""))
	root := pinnedRoot(rootPEM, fp)
	if root == nil {
		rootPEM, err = trust.Root(ctx)
		if err != nil {
			return fmt.Errorf("fetch trusted root: %w", err)
		}
		root = pinnedRoot(rootPEM, fp)
		if root == nil {
			return errors.New("invalid CA root or fingerprint")
		}
		if err := writeAtomic(rootPath, rootPEM); err != nil {
			return err
		}
	}
	m := manager{host: host, path: filepath.Join(dir, "site.pem"), roots: x509.NewCertPool()}
	m.roots.AddCert(root)
	keyType := os.Getenv("STEP_UI_TLS_KEY_TYPE")
	if keyType == "" {
		keyType = step.DefaultKeyType
	}
	if keyType != step.DefaultKeyType && keyType != "ml-dsa-65" {
		return errors.New("STEP_UI_TLS_KEY_TYPE must be ec-p384 or ml-dsa-65")
	}
	m.issue = func(ctx context.Context) ([]byte, error) {
		bundle, err := client.IssueCertificateContext(ctx, host, []string{host}, 0, keyType)
		if err != nil {
			return nil, err
		}
		return append(bytes.Clone(bundle.FullChainPEM), bundle.KeyPEM...), nil
	}
	data, err := os.ReadFile(m.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	leaf, err := m.verify(data, time.Now())
	if err != nil {
		leaf, err = m.replace(ctx)
		if err != nil {
			return err
		}
	}
	go m.maintain(ctx, leaf, !matchesKeyType(leaf, keyType))
	return nil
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

func (m *manager) verify(data []byte, now time.Time) (*x509.Certificate, error) {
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

func (m *manager) replace(ctx context.Context) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	data, err := m.issue(ctx)
	if err != nil {
		return nil, err
	}
	leaf, err := m.verify(data, time.Now())
	if err != nil {
		return nil, fmt.Errorf("verify new server certificate: %w", err)
	}
	if err := writeAtomic(m.path, data); err != nil {
		return nil, err
	}
	log.Printf("Published UI TLS certificate for %s, serial %s, valid until %s", m.host, leaf.SerialNumber, leaf.NotAfter.UTC())
	return leaf, nil
}

func (m *manager) maintain(ctx context.Context, leaf *x509.Certificate, rotate bool) {
	for {
		due := leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)
		if rotate {
			due = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(time.Second, time.Until(due))):
		}
		next, err := m.replace(ctx)
		if err == nil {
			leaf = next
			rotate = false
			continue
		}
		log.Printf("UI TLS renewal failed, will retry: %v", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(5*time.Second, min(time.Minute, time.Until(leaf.NotAfter)/4))):
		}
	}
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
