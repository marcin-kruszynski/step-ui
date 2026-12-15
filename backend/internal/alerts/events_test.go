package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"step-ca-webui/internal/db"
)

func TestCommittedCertificateEvents(t *testing.T) {
	h := newHarness(t)
	h.db.OnCertificate = h.svc.Notify
	sink, legacy, disabled := newSink(t), newSink(t), newSink(t)
	d := webhookDest(sink.srv.URL)
	for _, key := range []string{"issued", "signed_csr", "renewed", "revoked"} {
		d.Settings["notify_"+key] = "true"
	}
	off := webhookDest(disabled.srv.URL)
	off.Enabled = false
	off.Settings = d.Settings
	up := ConfigUpdate{Enabled: true, Thresholds: []int{7}, Destinations: []DestinationUpdate{d, webhookDest(legacy.srv.URL), off}}
	h.configure(up)
	check := func(action string, count int) {
		t.Helper()
		select {
		case job := <-h.svc.events:
			h.svc.deliverEvent(context.Background(), job)
		default:
			t.Fatal("missing event")
		}
		if sink.count() != count || legacy.count() != 0 || disabled.count() != 0 {
			t.Fatal("incorrect routing")
		}
		got := sink.last()
		cert := got["certificate"].(map[string]any)
		if got["event"] != action || cert["cn"] != "host.test" || cert["serial"] != "42" || cert["timestamp"] != h.clock.Format(time.RFC3339) || got["alerts"] != nil {
			t.Fatalf("bad event: %v", got)
		}
		raw, _ := json.Marshal(got)
		if strings.Contains(string(raw), "private-data") {
			t.Fatal("unexpected metadata")
		}
	}
	for i, action := range []string{"issued", "signed_csr", "renewed"} {
		c := &db.Certificate{ID: action, CN: "host.test", Serial: "42", Status: "active", SANs: "private-data", NotAfter: h.clock.Add(time.Hour)}
		audit := &db.AuditEvent{CertID: c.ID, Action: action, Details: "private-data", Timestamp: h.clock}
		if err := h.db.CreateCertificateWithArtifact(c, nil, audit); err != nil {
			t.Fatal(err)
		}
		check(action, i+1)
		if err := h.db.CreateCertificateWithArtifact(c, nil, audit); err == nil || len(h.svc.events) != 0 {
			t.Fatal("duplicate insert should fail without notification")
		}
		if action == "renewed" {
			for range 2 {
				if err := h.db.ConfirmRevocation(c, "tester"); err != nil {
					t.Fatal(err)
				}
			}
			if len(h.svc.events) != 1 || (<-h.svc.events).event.Action != "revoked" {
				t.Fatal("expected one revocation")
			}
		}
	}
	up.Enabled = false
	h.configure(up)
	h.svc.deliverEvent(t.Context(), queuedEvent{event: db.CertificateEvent{Action: "issued"}})
	if sink.count() != 3 {
		t.Fatal("disabled service delivered")
	}
}

func TestAsyncNtfyFailureAndPrivacy(t *testing.T) {
	h := newHarness(t)
	started := make(chan struct{})
	release := make(chan struct{})
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		http.Error(w, r.Header.Get("Authorization")+r.URL.Path, 500)
	}))
	defer bad.Close()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	received := make(chan string, 1)
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer t0k" || r.Header.Get("Title") != "step-ui: Certificate revoked" || r.Header.Get("Click") != "" {
			t.Error("wrong ntfy headers")
		}
		received <- string(b)
	}))
	defer ntfy.Close()
	fail, d := webhookDest(bad.URL+"/secret"), webhookDest(ntfy.URL)
	for _, dest := range []DestinationUpdate{fail, d} {
		dest.Settings["notify_revoked"] = "true"
		dest.Settings["hide_names"] = "true"
		dest.Settings["format"] = "ntfy"
	}
	cfg := h.configure(ConfigUpdate{Enabled: true, TimeZone: "UTC", Thresholds: []int{1}, StepUIURL: "https://admin.test", Destinations: []DestinationUpdate{fail, d}})
	h.db.OnCertificate = h.svc.Notify
	h.svc.Start(t.Context())
	cert := &db.Certificate{ID: "one", CN: "hidden.test", Serial: "123", Status: "active", NotAfter: h.clock}
	if err := h.db.CreateCertificate(cert); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.db.ConfirmRevocation(cert, "tester") }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing webhook")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("webhook blocked commit")
	}
	unblock()
	select {
	case body := <-received:
		if strings.Contains(body, ".test") || strings.Contains(body, "t0k") || !strings.Contains(body, "123") || !strings.Contains(body, h.clock.Format(time.RFC3339)) {
			t.Fatalf("bad body %q", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first failure blocked ntfy")
	}
	h.svc.mu.Lock()
	defer h.svc.mu.Unlock()
	if got := h.svc.destStates[cfg.Destinations[0].ID].LastError; got != "certificate notification failed" {
		t.Fatalf("unsafe error %q", got)
	}
}

func TestPrivateExpiryAndEventSelection(t *testing.T) {
	h := newHarness(t)
	private, normal := newSink(t), newSink(t)
	d := webhookDest(private.srv.URL)
	d.Settings["hide_names"] = "true"
	d.Settings["notify_issued"] = "true"
	cfg := h.configure(ConfigUpdate{Enabled: true, Thresholds: []int{1}, StepUIURL: "https://admin.test", Destinations: []DestinationUpdate{d, webhookDest(normal.srv.URL)}})
	event := db.CertificateEvent{Action: "renewed", CN: "hidden.test", Serial: "42"}
	h.svc.deliverEvent(t.Context(), queuedEvent{event: event})
	if private.count() != 0 {
		t.Fatal("renewal misclassified as issuance")
	}
	event.Action = "issued"
	h.svc.deliverEvent(t.Context(), queuedEvent{event: event})
	if private.count() != 1 || normal.count() != 0 {
		t.Fatal("event selection")
	}
	assertHidden := func() {
		raw, _ := json.Marshal(private.last())
		if strings.Contains(string(raw), ".test") || !strings.Contains(string(raw), "42") {
			t.Fatalf("privacy: %s", raw)
		}
	}
	assertHidden()
	h.addCert("42", "hidden.test", h.clock.Add(time.Hour), "active")
	if _, err := h.svc.Check(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	assertHidden()
	if private.count() != 2 || normal.count() != 1 || normal.last()["event"] != "certificate_expiry" || !strings.Contains(normal.last()["title"].(string), "hidden.test") {
		t.Fatal("expiry changed")
	}
	snap := &Snapshot{Certs: []CertStatus{{CN: "hidden.test", Serial: "42"}}}
	mqtt := Destination{Type: "mqtt", Settings: map[string]string{"hide_names": "true"}}
	_, out, _ := forDestination(mqtt, nil, snap, cfg)
	if out.Certs[0].CN != "Serial 42" || snap.Certs[0].CN != "hidden.test" {
		t.Fatal("retained MQTT name")
	}
}

func TestEventRollback(t *testing.T) {
	h := newHarness(t)
	h.db.OnCertificate = h.svc.Notify
	first := &db.Certificate{ID: "first", Status: "active"}
	audit := &db.AuditEvent{CertID: first.ID, Action: "issued"}
	if err := h.db.CreateCertificateWithArtifact(first, nil, audit); err != nil {
		t.Fatal(err)
	}
	<-h.svc.events
	// Reusing the audit primary key fails after the inventory insert.
	second := &db.Certificate{ID: "second", Status: "active"}
	audit.CertID = second.ID
	if err := h.db.CreateCertificateWithArtifact(second, nil, audit); err == nil {
		t.Fatal("expected audit failure")
	}
	if _, err := h.db.GetCertificate(second.ID); err == nil || len(h.svc.events) != 0 {
		t.Fatal("rolled-back certificate was stored or notified")
	}

}

func TestPendingSettingsChange(t *testing.T) {
	h := newHarness(t)
	event := db.CertificateEvent{Action: "issued"}
	h.svc.Notify(event)
	pending := <-h.svc.events
	sink := newSink(t)
	d := webhookDest(sink.srv.URL)
	d.Settings["notify_issued"] = "true"
	up := ConfigUpdate{Enabled: true, Thresholds: []int{1}, Destinations: []DestinationUpdate{d}}
	h.putConfig(up, http.StatusOK)
	h.svc.deliverEvent(t.Context(), pending)
	if sink.count() != 0 {
		t.Fatal("new recipient received a past event")
	}
	h.svc.Notify(event)
	h.svc.deliverEvent(t.Context(), <-h.svc.events)
	if sink.count() != 1 {
		t.Fatal("new event missing")
	}
	h.svc.Notify(event)
	up.Thresholds = []int{-1}
	h.putConfig(up, http.StatusBadRequest)
	h.svc.deliverEvent(t.Context(), <-h.svc.events)
	if sink.count() != 2 {
		t.Fatal("rejected save invalidated queued event")
	}
}

func TestEventSchemaDefaults(t *testing.T) {
	for _, schema := range schemas {
		d := Destination{Type: schema.Type}
		for _, key := range []string{"notify_issued", "notify_signed_csr", "notify_renewed", "notify_revoked", "hide_names"} {
			found := false
			for _, f := range schema.Fields {
				if f.Key == key && f.Kind == "checkbox" && !f.Secret {
					found = true
				}
			}
			if !found || d.setting(key) == "true" {
				t.Errorf("%s: expected opt-in checkbox %s", schema.Type, key)
			}
		}
	}
}

func TestEventWebhookRedirectAndErrorPrivacy(t *testing.T) {
	h := newHarness(t)
	sink := newSink(t)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", sink.srv.URL)
		http.Error(w, r.Header.Get("Authorization")+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	d := webhookDest(redirect.URL + "/secret")
	old := h.configure(ConfigUpdate{Thresholds: []int{1}, Destinations: []DestinationUpdate{d}})
	if err := h.svc.Test(t.Context(), old.Destinations[0].ID); err != nil || sink.count() != 1 {
		t.Fatal("expiry-only webhook behavior changed")
	}
	d.Settings["notify_issued"] = "true"
	next := h.configure(ConfigUpdate{Thresholds: []int{1}, Destinations: []DestinationUpdate{d}})
	if err := h.svc.Test(t.Context(), next.Destinations[0].ID); err == nil || err.Error() != "webhook: HTTP 307" || sink.count() != 1 {
		t.Fatal("unexpected redirect or unsafe error")
	}
}
