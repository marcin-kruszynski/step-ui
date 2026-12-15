package alerts

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse/paho.mqtt.golang/packets"
	"github.com/gin-gonic/gin"
	"step-ca-webui/internal/db"
)

func (h *harness) putConfig(up ConfigUpdate, status int) {
	h.t.Helper()
	b, err := json.Marshal(up)
	if err != nil {
		h.t.Fatal(err)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPut, "/alerts/config", bytes.NewReader(b))
	h.svc.handlePutConfig(c)
	if w.Code != status {
		h.t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
}

func TestExpiryRevalidatesAfterSave(t *testing.T) {
	for _, change := range []string{"privacy", "disabled", "url"} {
		t.Run(change, func(t *testing.T) {
			h := newHarness(t)
			started, release := make(chan struct{}), make(chan struct{})
			first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-release }))
			defer first.Close()
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			second, third, replacement := newSink(t), newSink(t), newSink(t)
			up := ConfigUpdate{Enabled: true, Thresholds: []int{7}, StepUIURL: "https://admin.test", Destinations: []DestinationUpdate{webhookDest(first.URL), webhookDest(second.srv.URL), webhookDest(third.srv.URL)}}
			up.Destinations[1].Name = "changed"
			cfg := h.configure(up)
			for i, d := range cfg.Destinations {
				up.Destinations[i].ID = d.ID
				up.Destinations[i].Secrets = nil
			}
			h.addCert("one", "hidden.test", h.clock.Add(time.Hour), "active")
			done := make(chan error, 1)
			go func() { _, err := h.svc.Check(t.Context(), false); done <- err }()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("first send missing")
			}
			d := &up.Destinations[1]
			switch change {
			case "privacy":
				d.Settings["hide_names"] = "true"
			case "disabled":
				d.Enabled = false
			case "url":
				d.Secrets = map[string]string{"url": replacement.srv.URL}
			}
			h.putConfig(up, 200)
			unblock()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if second.count() != 0 || third.count() != 1 || replacement.count() != 0 {
				t.Fatal("stale send or missed unchanged destination")
			}
			var rec SentAlert
			if err := h.db.DB.First(&rec).Error; err != nil || !strings.Contains(rec.Pending, d.ID) || strings.Contains(rec.Results, "changed") || rec.CN != "hidden.test" {
				t.Fatalf("incorrect history: %+v %v", rec, err)
			}
			if change == "disabled" {
				if _, err := h.svc.Check(t.Context(), false); err != nil || second.count() != 0 {
					t.Fatal("disabled recipient received retry")
				}
				d.Enabled = true
				h.putConfig(up, 200)
			}
			if _, err := h.svc.Check(t.Context(), false); err != nil {
				t.Fatal(err)
			}
			if change == "url" {
				if second.count() != 0 || replacement.count() != 1 {
					t.Fatal("wrong replacement")
				}
			} else if second.count() != 1 {
				t.Fatal("retry missing")
			}
			if change == "privacy" {
				b, _ := json.Marshal(second.last())
				if bytes.Contains(b, []byte(".test")) {
					t.Fatal("private retry leaked names")
				}
			}
			if third.count() != 1 {
				t.Fatal("resent successful delivery")
			}
		})
	}
}

func TestLegacyPrivateTopics(t *testing.T) {
	items := []Item{{CertID: "id1", CN: "a.test"}, {CertID: "id2", CN: "b.test"}, {CertID: "id3", CN: "c.test", Serial: "42"}}
	snap := &Snapshot{}
	for _, it := range items {
		snap.Certs = append(snap.Certs, CertStatus{CertID: it.CertID, CN: it.CN, Serial: it.Serial})
	}
	cfg := Config{StepUIURL: "https://admin.test"}
	d := Destination{Type: "mqtt", Settings: map[string]string{"hide_names": "true"}}
	out, status, public := forDestination(d, items, snap, cfg)
	msg := new(Service).compose(out, public)
	if msg.Link != "" || strings.Contains(msg.Body, ".test") || topicName(status.Certs[0].CN) == topicName(status.Certs[1].CN) {
		t.Fatal("invalid private message or topic")
	}
	for i, label := range []string{"Certificate id1", "Certificate id2", "Serial 42"} {
		if out[i].CN != label || status.Certs[i].CN != label || !strings.Contains(msg.Body, label) {
			t.Fatal("label mismatch")
		}
	}
	if items[0].CN != "a.test" || snap.Certs[1].CN != "b.test" {
		t.Fatal("mutated original")
	}
	d.Settings["publish_status"] = "false"
	for _, kind := range []string{"mqtt", "webhook", "email", "pushover"} {
		d.Type = kind
		batch, unused, _ := forDestination(d, items, snap, cfg)
		if unused != nil || batch[0].CN != "Certificate id1" {
			t.Fatal("unexpected snapshot or unredacted batch")
		}
	}
}

func TestBlockedEventDoesNotBlockExpiry(t *testing.T) {
	h := newHarness(t)
	started, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct{ Event string }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if payload.Event == "issued" {
			close(started)
			<-release
		}
	}))
	defer srv.Close()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	d := webhookDest(srv.URL)
	d.Settings["notify_issued"] = "true"
	h.configure(ConfigUpdate{Enabled: true, Thresholds: []int{1}, Destinations: []DestinationUpdate{d}})
	h.addCert("one", "host.test", h.clock.Add(time.Hour), "active")
	h.svc.Start(t.Context())
	h.svc.Notify(db.CertificateEvent{Action: "issued"})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing event")
	}
	done := make(chan CheckResult, 1)
	go func() { res, _ := h.svc.Check(t.Context(), true); done <- res }()
	select {
	case res := <-done:
		if res.Sent != 1 {
			t.Fatalf("expiry failed: %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expiry blocked by webhook")
	}
}

func TestMQTTSerializesEventExpiryAndTest(t *testing.T) {
	h := newHarness(t)
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	d := DestinationUpdate{Type: "mqtt", Enabled: true, Settings: map[string]string{"broker": "tcp://" + listener.Addr().String(), "client_id": "shared", "notify_issued": "true", "publish_status": "false"}}
	cfg := h.configure(ConfigUpdate{Enabled: true, Thresholds: []int{1}, Destinations: []DestinationUpdate{d}})
	h.addCert("one", "host.test", h.clock.Add(time.Hour), "active")
	done := make(chan error, 3)
	go func() {
		h.svc.deliverEvent(t.Context(), queuedEvent{event: db.CertificateEvent{Action: "issued"}})
		done <- nil
	}()
	topics := map[string]int{}
	for i := range 3 {
		listener.SetDeadline(time.Now().Add(4 * time.Second))
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		packet, err := packets.ReadPacket(conn)
		if err != nil || packet.(*packets.ConnectPacket).ClientIdentifier != "shared" {
			t.Fatalf("CONNECT: %v", err)
		}
		if err := packets.NewControlPacket(packets.Connack).Write(conn); err != nil {
			t.Fatal(err)
		}
		packet, err = packets.ReadPacket(conn)
		if err != nil {
			t.Fatal(err)
		}
		pub := packet.(*packets.PublishPacket)
		topics[pub.TopicName]++
		if i == 0 {
			go func() { done <- h.svc.Test(t.Context(), cfg.Destinations[0].ID) }()
			go func() {
				res, err := h.svc.Check(t.Context(), true)
				if res.Sent != 1 {
					t.Error("expiry send failed")
				}
				done <- err
			}()
		}
		// Withhold PUBACK so this connection must stay active.
		if i < 2 {
			listener.SetDeadline(time.Now().Add(200 * time.Millisecond))
			if overlap, err := listener.Accept(); err == nil {
				overlap.Close()
				t.Fatal("overlapping MQTT clients")
			}
		}
		ack := packets.NewControlPacket(packets.Puback).(*packets.PubackPacket)
		ack.MessageID = pub.MessageID
		if err := ack.Write(conn); err != nil {
			t.Fatal(err)
		}
		if _, err := packets.ReadPacket(conn); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if topics["step-ui/alerts"] != 2 || topics["step-ui/test"] != 1 {
		t.Fatalf("topics: %v", topics)
	}
}
