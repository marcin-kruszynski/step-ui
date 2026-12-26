package uitls

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/step"
)

// firstSwitch publishes the state init-tls leaves for a files to step-ca switch.
func firstSwitch(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	leaf, state := filepath.Join(dir, "leaf"), filepath.Join(dir, ".issue")
	for _, path := range []string{leaf, state} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mode := filepath.Join(dir, "mode")
	if err := os.WriteFile(mode, []byte("step-ca\n"), 0444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mode, 0444); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(mode, filepath.Join(state, "ready")); err != nil {
		t.Fatal(err)
	}
	if !readyLink(dir) {
		t.Fatal("fixture is not a ready first switch")
	}
	return dir
}

func serveRoot(t *testing.T, root []byte, fp string) *catrust.Fetcher {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/root/"+fp {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"ca": string(root)})
	}))
	t.Cleanup(server.Close)
	return catrust.New(server.URL, fp)
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// A definite refusal settles the reservation and gives the one-time consent
// back. Every interruption after the marker still allows safe completion.
func TestRefusedFirstSwitchResumesAfterInterruption(t *testing.T) {
	root, _, fp := testPEM(t, time.Now())
	trust := serveRoot(t, root, fp)
	dir := firstSwitch(t)
	m := Manager{path: filepath.Join(dir, "leaf", "site.pem"), switchReady: true}

	if err := m.reserve(); err != nil {
		t.Fatal(err)
	}
	if BeforeSign(dir, fp, trust) {
		t.Fatal("a spent consent still authorizes a signature")
	}
	if err := m.settle(); err != nil {
		t.Fatal(err)
	}
	if exists(t, m.path+".pending") {
		t.Fatal("reservation kept after a definite refusal")
	}
	if !exists(t, m.path+".denied") {
		t.Fatal("missing refusal marker")
	}
	if !BeforeSign(dir, fp, trust) {
		t.Fatal("a refused first switch cannot be completed")
	}

	// An interruption between the marker and the restored consent.
	ready, spent := filepath.Join(dir, ".issue", "ready"), filepath.Join(dir, ".issue", "spent")
	if err := os.Rename(ready, spent); err != nil {
		t.Fatal(err)
	}
	if BeforeSign(dir, fp, trust) {
		t.Fatal("a spent consent was accepted without the resume path")
	}
	if !ResumeBeforeSign(dir, fp, trust) {
		t.Fatal("an interrupted settlement cannot be completed")
	}
	if !readyLink(dir) {
		t.Fatal("consent was not restored")
	}
}

// An unresolved reservation still stops the start, even next to an older
// refusal marker. Never retry an unknown signing result.
func TestUnresolvedReservationStopsRefusedSwitch(t *testing.T) {
	root, _, fp := testPEM(t, time.Now())
	trust := serveRoot(t, root, fp)
	dir := firstSwitch(t)
	m := Manager{path: filepath.Join(dir, "leaf", "site.pem"), switchReady: true}
	if err := m.reserve(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path+".denied", []byte("earlier refusal\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if ResumeBeforeSign(dir, fp, trust) {
		t.Fatal("an unresolved reservation was resumed")
	}
	if exists(t, filepath.Join(dir, ".issue", "ready")) {
		t.Fatal("consent restored for an unknown signing result")
	}
}

// A marker without a spent consent is not a resumable settlement.
func TestRefusalMarkerWithoutSpentConsentStops(t *testing.T) {
	root, _, fp := testPEM(t, time.Now())
	trust := serveRoot(t, root, fp)
	dir := firstSwitch(t)
	if err := os.Remove(filepath.Join(dir, ".issue", "ready")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "leaf", "site.pem.denied"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if ResumeBeforeSign(dir, fp, trust) {
		t.Fatal("an unauthorized state was resumed")
	}
}

// The refused switch restarts and attempts one signature instead of stopping.
func TestStartResumesRefusedSwitch(t *testing.T) {
	root, _, fp := testPEM(t, time.Now())
	trust := serveRoot(t, root, fp)
	dir := firstSwitch(t)
	if err := os.Rename(filepath.Join(dir, ".issue", "ready"), filepath.Join(dir, ".issue", "spent")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "leaf", "site.pem.denied"), []byte("refused\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// An unreachable CA fails the attempt. Only an unconfirmed result stops.
	_, err := Start(ctx, dir, "ui.example.test", step.NewStepClient("", fp, "", ""), trust, nil)
	if err == nil || err.Error() == uncertain {
		t.Fatalf("refused switch did not resume: %v", err)
	}
	if !readyLink(dir) {
		t.Fatal("consent was not restored before the new attempt")
	}
}

// A confirmed publication retires the refusal marker.
func TestConfirmedPublicationClearsRefusalMarker(t *testing.T) {
	root, pair, fp := testPEM(t, time.Now())
	pool := x509.NewCertPool()
	pool.AddCert(pinnedRoot(root, fp))
	m := Manager{host: "ui.example.test", path: filepath.Join(t.TempDir(), "site.pem"), roots: pool,
		issue: func(context.Context, int) ([]byte, error) { return pair, nil }}
	if err := os.WriteFile(m.path+".denied", []byte("refused\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.replace(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exists(t, m.path+".denied") {
		t.Fatal("stale refusal marker after a confirmed publication")
	}
}
