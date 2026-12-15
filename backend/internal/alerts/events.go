package alerts

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"step-ca-webui/internal/db"
)

type queuedEvent struct {
	event   db.CertificateEvent
	version uint64
}

// Notify never waits for settings, network I/O or room in the queue.
func (s *Service) Notify(event db.CertificateEvent) {
	select {
	case s.events <- queuedEvent{event, s.configVersion.Load()}:
	default:
		log.Print("alerts: certificate event queue full, dropping notification")
	}
}

func (s *Service) runEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-s.events:
			s.deliverEvent(ctx, job)
		}
	}
}

var eventTitles = map[string]string{
	"issued":     "Certificate issued",
	"signed_csr": "CSR signed",
	"renewed":    "Certificate renewed",
	"revoked":    "Certificate revoked",
}

func (s *Service) deliverEvent(ctx context.Context, job queuedEvent) {
	title, ok := eventTitles[job.event.Action]
	if !ok {
		return
	}
	s.configMu.Lock()
	cfg, err := s.loadConfig()
	s.configMu.Unlock()
	if err != nil {
		log.Print("alerts: could not read certificate notification settings")
		return
	}
	if !cfg.Enabled {
		return
	}
	for _, d := range cfg.Destinations {
		if ctx.Err() != nil || job.version != s.configVersion.Load() {
			return
		}
		if !d.Enabled || d.setting("notify_"+job.event.Action) != "true" {
			continue
		}
		event := job.event
		link := ""
		if d.setting("hide_names") == "true" {
			event.CN = ""
		} else if cfg.StepUIURL != "" {
			link = cfg.StepUIURL + "/inventory"
		}
		loc := cfg.location()
		body := fmt.Sprintf("%s at %s\nSerial: %s\nValid until: %s", title, event.Timestamp.In(loc).Format(time.RFC3339), event.Serial, event.NotAfter.In(loc).Format(time.RFC3339))
		if event.CN != "" {
			body += "\nCommon name: " + event.CN
		}
		msg := Message{Event: &event, Title: "step-ui: " + title, Body: body, Link: link}
		sendCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		err := s.dispatch(sendCtx, cfg, job.version, d, msg, nil)
		cancel()
		if errors.Is(err, errSettingsChanged) {
			return
		}
		if err != nil {
			// Upstream errors can echo credentials, URLs or certificate names.
			err = errors.New("certificate notification failed")
			log.Printf("alerts: %s delivery failed (%s)", event.Action, d.Type)
		}
		s.recordDest(d.ID, err)
	}
}

// Redact before formatting, including retained MQTT topic names. Keep the
// original inventory, history and other destinations' messages unchanged.
func forDestination(d Destination, items []Item, snap *Snapshot, cfg Config) ([]Item, *Snapshot, Config) {
	if d.setting("hide_names") != "true" {
		return items, snap, cfg
	}
	cfg.StepUIURL = ""
	items = slices.Clone(items)
	for i := range items {
		items[i].CN = privateLabel(items[i].Serial, items[i].CertID)
	}
	if d.Type != "mqtt" || d.setting("publish_status") == "false" {
		return items, nil, cfg
	}
	redacted := *snap
	redacted.Certs = slices.Clone(snap.Certs)
	for i := range redacted.Certs {
		redacted.Certs[i].CN = privateLabel(redacted.Certs[i].Serial, redacted.Certs[i].CertID)
	}
	return items, &redacted, cfg
}

func privateLabel(serial, id string) string {
	if serial != "" {
		return "Serial " + serial
	}
	return "Certificate " + id
}
