package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"step-ca-webui/internal/catrust"
)

type issuerHealth struct{ available atomic.Bool }

// A bounded worker probes the configured origin. Public probes never initiate CA requests.
func (h *Handlers) MonitorIssuer(ctx context.Context, trust *catrust.Fetcher) {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			check, cancel := context.WithTimeout(ctx, 4*time.Second)
			h.issuer.available.Store(h.probeIssuer(check, trust))
			cancel()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
func (h *Handlers) probeIssuer(ctx context.Context, trust *catrust.Fetcher) bool {
	pem, err := trust.Root(ctx)
	if err != nil {
		return false
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return false
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(h.stepClient.CAURL, "/")+"/health", nil)
	if err != nil {
		return false
	}
	res, err := client.Do(req)
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == 200
}
