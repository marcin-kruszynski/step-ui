//go:build unix

package api

import (
	"context"
	"errors"
	"testing"

	"step-ca-webui/internal/step"
)

type failedAuthority struct {
	Authority
	calls int
}

func (a *failedAuthority) IssueCertificate(context.Context, string, []string, int, string) (*step.CertBundle, error) {
	a.calls++
	return nil, errors.New("unavailable")
}

func TestAuthorityFailureAndStatus(t *testing.T) {
	f := setupDelivery(t)
	a := &failedAuthority{}
	f.authority = a
	r := opRouter(f.Handlers)
	if opRequest(r, f.cookie, "/issue", "once", `{"cn":"host.test"}`, "").Code != 500 {
		t.Fatal("expected issuer failure")
	}
	if opRequest(r, f.cookie, "/status", "once", "", "").Code != 200 || a.calls != 1 {
		t.Fatal("status must not sign")
	}
}
