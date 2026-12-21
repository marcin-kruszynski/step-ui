package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"step-ca-webui/internal/db"
)

func TestSSOConsentRoutingAndPrivacy(t *testing.T) {
	h := newHarness(t)
	opt, legacy, off := newSink(t), newSink(t), newSink(t)
	selected := webhookDest(opt.srv.URL)
	selected.Settings["notify_sso"] = "true"
	previous := webhookDest(legacy.srv.URL)
	previous.Settings["notify_issued"] = "true"
	disabled := webhookDest(off.srv.URL)
	disabled.Enabled = false
	disabled.Settings = selected.Settings
	cfg := ConfigUpdate{Enabled: true, Thresholds: []int{7}, StepUIURL: "https://private.example.test", Destinations: []DestinationUpdate{selected, previous, disabled}}
	h.putConfig(cfg, 200)
	saved, err := h.svc.loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range saved.Destinations {
		cfg.Destinations[i].ID = d.ID
		cfg.Destinations[i].Secrets = nil
	}
	for i, available := range []bool{false, true} {
		event := db.SSOAvailability{Available: available, Timestamp: h.clock}
		h.svc.NotifySSO(event)
		h.svc.deliverEvent(t.Context(), <-h.svc.events)
		if opt.count() != i+1 || legacy.count() != 0 || off.count() != 0 {
			t.Fatal("unexpected recipient")
		}
		body := opt.last()
		delete(body, "_auth") // metadata added by the test sink
		raw, _ := json.Marshal(body)
		if len(body) != 3 || body["event"] != event.Event() || body["timestamp"] != h.clock.Format(time.RFC3339) || body["message"] == nil || strings.Contains(string(raw), "private") {
			t.Fatal("unexpected SSO payload")
		}
	}
	// Older clients omit the setting. The existing choice survives a save.
	cfg.Destinations[0].Settings = map[string]string{"format": "json"}
	h.putConfig(cfg, 200)
	current, _ := h.svc.loadConfig()
	if current.Destinations[0].setting("notify_sso") != "true" || current.Destinations[1].setting("notify_sso") == "true" {
		t.Fatal("implicit consent change")
	}
	h.svc.NotifySSO(db.SSOAvailability{Timestamp: h.clock})
	cfg.Destinations[0].Settings["notify_sso"] = "false"
	h.putConfig(cfg, 200)
	h.svc.deliverEvent(t.Context(), <-h.svc.events)
	h.svc.NotifySSO(db.SSOAvailability{Available: true, Timestamp: h.clock})
	h.svc.deliverEvent(t.Context(), <-h.svc.events)
	if opt.count() != 2 || legacy.count() != 0 || off.count() != 0 {
		t.Fatal("sent despite withdrawn consent")
	}
	cfg.Enabled = false
	cfg.Destinations[0].Settings["notify_sso"] = "true"
	h.putConfig(cfg, 200)
	h.svc.NotifySSO(db.SSOAvailability{Timestamp: h.clock})
	h.svc.deliverEvent(t.Context(), <-h.svc.events)
	if opt.count() != 2 {
		t.Fatal("alerts disabled")
	}
}

func TestSSOQueueDoesNotBlockOrFollowRedirects(t *testing.T) {
	h := newHarness(t)
	downstream := newSink(t)
	started, release := make(chan struct{}), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		http.Redirect(w, r, downstream.srv.URL, http.StatusTemporaryRedirect)
	}))
	defer slow.Close()
	defer close(release)
	d := webhookDest(slow.URL)
	d.Settings["notify_sso"] = "true"
	h.putConfig(ConfigUpdate{Enabled: true, Thresholds: []int{7}, Destinations: []DestinationUpdate{d}}, 200)
	h.svc.NotifySSO(db.SSOAvailability{Timestamp: h.clock})
	job := <-h.svc.events
	done := make(chan struct{})
	go func() { h.svc.deliverEvent(context.Background(), job); close(done) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("delivery did not start")
	}
	queued := make(chan struct{})
	go func() {
		for i := 0; i <= cap(h.svc.events); i++ {
			h.svc.NotifySSO(db.SSOAvailability{Available: true, Timestamp: h.clock})
		}
		close(queued)
	}()
	select {
	case <-queued:
	case <-time.After(time.Second):
		t.Fatal("producer blocked behind HTTP or queue")
	}
	release <- struct{}{}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("delivery did not finish")
	}
	if downstream.count() != 0 {
		t.Fatal("redirect followed")
	}
}
