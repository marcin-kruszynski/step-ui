package catrust

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// RootsPEM returns the public bundle (including rotation roots) over a
// connection authenticated with the operator's pinned CA certificate.
func (f *Fetcher) RootsPEM(ctx context.Context) ([]byte, error) {
	root, err := f.Root(ctx)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		return nil, errors.New("invalid CA root")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.caURL+"/roots.pem", nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" {
		return nil, errors.New("CA URL must use HTTPS")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CA returned HTTP %d", resp.StatusCode)
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("CA root bundle too large")
	}
	// Put the pinned CA first for single-anchor system trust stores.
	result := bytes.Clone(root)
	found := false
	pinned, _ := pem.Decode(root)
	for rest := bytes.TrimSpace(data); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid CA bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, errors.New("invalid CA certificate in bundle")
		}
		if bytes.Equal(block.Bytes, pinned.Bytes) {
			found = true
		} else {
			result = append(result, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		}
		rest = tail
	}
	if !found {
		return nil, errors.New("pinned root absent from CA bundle")
	}
	return result, nil
}
