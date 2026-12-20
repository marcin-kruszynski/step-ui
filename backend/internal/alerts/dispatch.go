package alerts

import (
	"context"
	"errors"
	"reflect"
	"slices"
)

var errSettingsChanged = errors.New("alert settings changed before delivery")

func (s *Service) deliveryConfig() (Config, uint64, error) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	cfg, err := s.loadConfig()
	return cfg, s.configVersion.Load(), err
}

type mqttIdentity struct{ broker, client string }

// A broker disconnects the previous connection when a client ID is reused.
// Only competing sends wait, including tests and retained status updates.
func (s *Service) acquireMQTT(ctx context.Context, d Destination) (func(), error) {
	key := mqttIdentity{mqttBroker(d), d.setting("client_id")}
	done := make(chan struct{})
	for {
		current, busy := s.mqttBusy.LoadOrStore(key, done)
		if !busy {
			return func() { s.mqttBusy.Delete(key); close(done) }, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-current.(chan struct{}):
		}
	}
}

func (s *Service) dispatch(ctx context.Context, cfg Config, version uint64, d Destination, msg Message, snap *Snapshot) error {
	if d.Type == "mqtt" {
		release, err := s.acquireMQTT(ctx, d)
		if err != nil {
			return err
		}
		defer release()
	}
	env := s.env(ctx, cfg, d, snap)
	// Revalidate after potentially slow trust discovery and MQTT waits. A
	// settings save must never have to wait for network I/O.
	s.configMu.Lock()
	stale := s.configVersion.Load() != version
	if stale && msg.Event == nil && msg.SSO == nil && !msg.Test {
		current, err := s.loadConfig()
		stale = err != nil || !unchangedDestination(cfg, current, d)
	}
	s.configMu.Unlock()
	if stale {
		return errSettingsChanged
	}
	return send(ctx, d, msg, env)
}

func unchangedDestination(old, current Config, d Destination) bool {
	if old.Enabled != current.Enabled || old.StepUIURL != current.StepUIURL ||
		old.TimeZone != current.TimeZone || old.TrustCARoot != current.TrustCARoot ||
		!slices.Equal(old.Thresholds, current.Thresholds) {
		return false
	}
	for _, candidate := range current.Destinations {
		if candidate.ID == d.ID {
			return reflect.DeepEqual(candidate, d)
		}
	}
	return false
}
