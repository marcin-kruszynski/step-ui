package uitls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/settings"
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

// testCA is the authority the delivered client reaches through the step CLI.
// Its limit never changes: a request for a longer validity is refused every
// time, the CA default is always accepted, and it counts signing requests,
// refusals and issued certificates separately. It can also interrupt a start
// the way a killed panel does. Nothing here touches a real authority.
type testCA struct {
	url, fp string
	key     *ecdsa.PrivateKey
	cert    *x509.Certificate
	limit   time.Duration

	mu        sync.Mutex
	requests  int
	refusals  int
	issued    int
	serial    int64
	interrupt func()
	mode      string
	armed     string
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	ca := &testCA{fp: hex.EncodeToString(sum[:]), key: key, cert: cert, limit: 24 * time.Hour, serial: 1}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if interrupt, armed := ca.take("cli"); r.Header.Get(testCAShimHeader) != "" && armed {
			// The panel dies while it prepares the next request. No answer
			// reaches the client, exactly as with a killed process.
			if interrupt != nil {
				interrupt()
			}
			waitForClient(r)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/root/"+ca.fp:
			_ = json.NewEncoder(w).Encode(map[string]string{"ca": string(root)})
		case r.Method == http.MethodPost && r.URL.Path == "/1.0/sign":
			ca.sign(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	ca.url = server.URL
	return ca
}

// take consumes an armed interruption of the given kind.
func (ca *testCA) take(kind string) (func(), bool) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.armed != kind {
		return nil, false
	}
	ca.armed = ""
	return ca.interrupt, true
}

func waitForClient(r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(30 * time.Second):
	}
}

// sign counts the request before it decides, so a refusal is observed too.
func (ca *testCA) sign(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Subject  string   `json:"subject"`
		SANs     []string `json:"sans"`
		NotAfter string   `json:"notAfter"`
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil {
		http.Error(w, "unreadable signing request", http.StatusBadRequest)
		return
	}
	ca.mu.Lock()
	ca.requests++
	ca.mu.Unlock()
	if interrupt, armed := ca.take("sign"); armed {
		// The result stays unknown: this request was never answered.
		if interrupt != nil {
			interrupt()
		}
		waitForClient(r)
		return
	}
	requested, err := time.ParseDuration(request.NotAfter)
	if err == nil && requested > ca.limit {
		ca.mu.Lock()
		ca.refusals++
		if ca.mode != "" {
			ca.armed, ca.mode = ca.mode, ""
		}
		ca.mu.Unlock()
		// A definite refusal: the authority signed nothing for this request.
		http.Error(w, "The request was forbidden by the certificate authority: requested duration of "+
			request.NotAfter+" is more than the authorized maximum certificate duration of "+ca.limit.String()+".",
			http.StatusForbidden)
		return
	}
	notAfter := ca.limit
	if err == nil && requested > 0 {
		notAfter = requested
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		http.Error(w, "no leaf key", http.StatusInternalServerError)
		return
	}
	ca.mu.Lock()
	ca.serial++
	serial := ca.serial
	ca.mu.Unlock()
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: request.Subject},
		DNSNames: request.SANs, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(-time.Minute).Add(notAfter),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		http.Error(w, "no leaf certificate", http.StatusInternalServerError)
		return
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		http.Error(w, "no leaf key", http.StatusInternalServerError)
		return
	}
	ca.mu.Lock()
	ca.issued++
	ca.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]string{
		"crt": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"key": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
	})
}

// interruptAfterRefusal arms the interruption that follows the next definite
// refusal: "cli" kills the panel while it prepares the following request,
// "sign" kills it while the following signing request is in flight.
func (ca *testCA) interruptAfterRefusal(kind string, interrupt func()) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.mode, ca.interrupt = kind, interrupt
}

// disarm drops an interruption the finished start never reached.
func (ca *testCA) disarm() {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.armed, ca.mode = "", ""
}

func (ca *testCA) counts() (requests, refusals, issued int) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.requests, ca.refusals, ca.issued
}

// seedValidity stores the validity preference an operator saved, above the
// limit of the test authority.
func seedValidity(t *testing.T, days int) *settings.Store {
	t.Helper()
	dir := t.TempDir()
	database, err := gorm.Open(sqlite.Open(filepath.Join(dir, "certs.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := settings.Open(database, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(settingsKey, validityPolicy{Days: days, ChangedAt: time.Now().UTC()}, "test"); err != nil {
		t.Fatal(err)
	}
	return store
}

const testCAShim = "STEP_UI_TEST_CA_SHIM"
const testCAShimHeader = "X-Test-Step-Cli"

// shimClient never consults a proxy for the loopback test authority.
var shimClient = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{}}

// TestStepCAShim is the step CLI the delivered client executes. The wrapper
// written by the resume test runs this binary for every invocation, so a
// signature cannot be observed without reaching the test authority.
func TestStepCAShim(t *testing.T) {
	if os.Getenv(testCAShim) == "" {
		return
	}
	if code := runTestCAShim(cliArgs(os.Args)); code != 0 {
		os.Exit(code)
	}
}

func cliArgs(args []string) []string {
	for i, arg := range args {
		if arg == "--" {
			return args[i+1:]
		}
	}
	return nil
}

func runTestCAShim(args []string) int {
	if len(args) < 3 || args[0] != "ca" {
		return 1
	}
	option := func(name string) string {
		for i := 2; i+1 < len(args); i++ {
			if args[i] == name {
				return args[i+1]
			}
		}
		return ""
	}
	call := func(method, url string, body io.Reader) (*http.Response, error) {
		request, err := http.NewRequest(method, url, body)
		if err != nil {
			return nil, err
		}
		request.Header.Set(testCAShimHeader, "1")
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		return shimClient.Do(request)
	}
	switch args[1] {
	case "root":
		resp, err := call(http.MethodGet, option("--ca-url")+"/root/"+option("--fingerprint"), nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer resp.Body.Close()
		var body struct {
			CA string `json:"ca"`
		}
		if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&body) != nil {
			fmt.Fprintln(os.Stderr, "the authority did not serve the pinned root")
			return 1
		}
		if os.WriteFile(args[2], []byte(body.CA), 0600) != nil {
			return 1
		}
	case "token":
		fmt.Println("eyJ0ZXN0LWNBIiwidG9rZW4iOiJzeW50aGV0aWMifQ")
	case "certificate":
		payload, err := json.Marshal(map[string]any{
			"subject": args[2], "sans": []string{args[2]}, "notAfter": option("--not-after"),
		})
		if err != nil {
			return 1
		}
		resp, err := call(http.MethodPost, option("--ca-url")+"/1.0/sign", bytes.NewReader(payload))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			message, _ := io.ReadAll(resp.Body)
			fmt.Fprint(os.Stderr, string(message))
			return 1
		}
		var body struct {
			CRT string `json:"crt"`
			Key string `json:"key"`
		}
		if json.NewDecoder(resp.Body).Decode(&body) != nil {
			return 1
		}
		if os.WriteFile(args[3], []byte(body.CRT), 0600) != nil || os.WriteFile(args[4], []byte(body.Key), 0600) != nil {
			return 1
		}
	default:
		return 1
	}
	return 0
}

// installStepShim puts the forwarding CLI first on PATH for this test.
func installStepShim(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wrapper := "#!/bin/sh\nexec \"$" + testCAShim + "\" -test.run '^TestStepCAShim$' -- \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "step"), []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv(testCAShim, self)
}

// The refused switch resumes and signs exactly once. The authority keeps a
// constant limit, so the saved validity is refused every time and only the CA
// default is accepted. The start is interrupted after the definite refusal and
// before the first successful signature, exactly as a killed panel.
func TestStartResumesRefusedSwitch(t *testing.T) {
	const host = "ui.example.test"
	installStepShim(t)
	ca := newTestCA(t)
	trust := catrust.New(ca.url, ca.fp)
	dir := firstSwitch(t)
	leaf := filepath.Join(dir, "leaf", "site.pem")
	store := seedValidity(t, 3650)
	client := step.NewStepClient(ca.url, ca.fp, "step-ui", "synthetic-provisioner-password")

	// A killed start: the definite refusal settled the reservation and gave
	// the one-time consent back, and nothing was signed.
	killed, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var interruptions atomic.Int32
	ca.interruptAfterRefusal("cli", func() {
		interruptions.Add(1)
		cancel()
	})
	if _, err := Start(killed, dir, host, client, trust, store); err == nil || err.Error() == uncertain {
		t.Fatalf("an interrupted refused switch did not stop the start: %v", err)
	}
	ca.disarm()
	if got := interruptions.Load(); got != 1 {
		t.Fatalf("the interruption ran %d times, want exactly 1", got)
	}
	requests, refusals, issued := ca.counts()
	if requests != 1 || refusals != 1 || issued != 0 {
		t.Fatalf("after the interrupted refusal: %d requests, %d refusals, %d signatures, want 1/1/0", requests, refusals, issued)
	}
	if exists(t, leaf+".pending") || !exists(t, leaf+".denied") || !readyLink(dir) {
		t.Fatal("the interruption left an unresolved reservation or a spent consent")
	}
	t.Logf("interrupted after the definite refusal: %d requests, %d refusals, %d signatures", requests, refusals, issued)

	// A real restart completes the refused switch with exactly one signature.
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	manager, err := Start(ctx, dir, host, client, trust, store)
	if err != nil {
		t.Fatalf("the resumed switch did not complete: %v", err)
	}
	requests, refusals, issued = ca.counts()
	if issued != 1 {
		t.Fatalf("the resumed switch signed %d certificates: %d requests, %d refusals", issued, requests, refusals)
	}
	if exists(t, leaf+".pending") || exists(t, leaf+".denied") || !exists(t, leaf) {
		t.Fatal("the resumed switch did not publish a settled certificate")
	}
	t.Logf("resumed after the interruption: %d requests, %d refusals, %d signatures", requests, refusals, issued)

	// A further restart issues nothing.
	restarted, err := Start(ctx, dir, host, client, trust, store)
	if err != nil {
		t.Fatal(err)
	}
	// Give an unexpected renewal loop the second it needs to sign again.
	time.Sleep(1500 * time.Millisecond)
	requests, refusals, issued = ca.counts()
	if issued != 1 {
		t.Fatalf("a restart issued again: %d requests, %d refusals, %d signatures", requests, refusals, issued)
	}
	t.Logf("further restart: %d requests, %d refusals, %d signatures", requests, refusals, issued)
	stop()
	manager.Wait()
	restarted.Wait()
}

// An unknown signing result still stops the start without a retry, and a
// restart must not reach the authority again.
func TestUnknownSigningResultStopsWithoutRetry(t *testing.T) {
	const host = "ui.example.test"
	installStepShim(t)
	ca := newTestCA(t)
	trust := catrust.New(ca.url, ca.fp)
	dir := firstSwitch(t)
	leaf := filepath.Join(dir, "leaf", "site.pem")
	store := seedValidity(t, 3650)
	client := step.NewStepClient(ca.url, ca.fp, "step-ui", "synthetic-provisioner-password")

	// The panel dies while the authority handles the request that follows the
	// definite refusal: the result stays unknown and the reservation stays.
	killed, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var interruptions atomic.Int32
	ca.interruptAfterRefusal("sign", func() {
		interruptions.Add(1)
		cancel()
	})
	_, err := Start(killed, dir, host, client, trust, store)
	ca.disarm()
	if got := interruptions.Load(); got != 1 {
		t.Fatalf("the interruption ran %d times, want exactly 1", got)
	}
	if !exists(t, leaf+".pending") {
		t.Fatalf("the request that follows a definite refusal never reached the authority: %v", err)
	}
	if err == nil || err.Error() != uncertain {
		t.Fatalf("an unknown signing result did not stop the start: %v", err)
	}
	beforeRequests, beforeRefusals, beforeIssued := ca.counts()
	if beforeRequests != 2 || beforeRefusals != 1 || beforeIssued != 0 {
		t.Fatalf("after the unknown result: %d requests, %d refusals, %d signatures, want 2/1/0",
			beforeRequests, beforeRefusals, beforeIssued)
	}

	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	if _, err := Start(ctx, dir, host, client, trust, store); err == nil || err.Error() != uncertain {
		t.Fatalf("an unresolved reservation was retried: %v", err)
	}
	requests, refusals, issued := ca.counts()
	if requests != beforeRequests || refusals != beforeRefusals || issued != beforeIssued {
		t.Fatalf("a retry reached the authority: %d/%d/%d before, %d/%d/%d after",
			beforeRequests, beforeRefusals, beforeIssued, requests, refusals, issued)
	}
	t.Logf("unknown result: %d requests, %d refusals, %d signatures before and after the refused restart",
		requests, refusals, issued)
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
