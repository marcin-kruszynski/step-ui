package uitls

import (
	"fmt"
	"time"

	"step-ca-webui/internal/db"
)

const (
	settingsKey  = "ui_tls"
	useMaximum   = -1
	maxWholeDays = 106751 // Largest whole-day duration representable by time.Duration.
)

type validityPolicy struct {
	Days      int       `json:"days"`
	ChangedAt time.Time `json:"changed_at"`
}

type Status struct {
	UsedDefault bool      `json:"used_default"`
	Stopped     bool      `json:"stopped"`
	Files       bool      `json:"files"`
	Host        string    `json:"host"`
	NotAfter    time.Time `json:"not_after"`
	Days        int       `json:"days"`
	MaxDays     int       `json:"max_days,omitempty"`
	CanEdit     bool      `json:"can_edit"`
	Pending     bool      `json:"pending"`
	Error       string    `json:"error,omitempty"`
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Status{
		UsedDefault: m.usedDefault,
		Stopped:     m.lastError == uncertain, Files: m.files, Host: m.host, NotAfter: m.leaf.NotAfter, Days: m.policy.Days,
		MaxDays: m.maxDays, CanEdit: m.store != nil && m.lastError != uncertain,
		Pending: !m.files && m.lastError != uncertain && m.needsReplacement(), Error: m.lastError,
	}
}

func (m *Manager) ValidateDays(days int) error {
	if days < useMaximum || days > maxWholeDays {
		return fmt.Errorf("choose CA default or enter a positive number of days")
	}
	if days == useMaximum && m.maxDays == 0 {
		return fmt.Errorf("the maximum validity is unavailable for this CA")
	}
	if m.maxDays > 0 && days > m.maxDays {
		return fmt.Errorf("the CA allows up to %d days", m.maxDays)
	}
	return nil
}

func (m *Manager) SetValidity(days int, who string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.files || m.lastError == uncertain || m.store == nil {
		return fmt.Errorf("HTTPS validity is read-only")
	}
	if days == m.policy.Days && m.lastError == "" {
		return nil
	}
	next := validityPolicy{Days: days, ChangedAt: time.Now().UTC()}
	if err := m.store.PutAudited(settingsKey, next, db.AuditEvent{
		Who: who, Action: "ui_tls_validity_updated", Details: fmt.Sprintf("Requested validity preference: %d", days), Timestamp: next.ChangedAt,
	}); err != nil {
		return err
	}
	m.policy, m.lastError, m.usedDefault = next, "", false
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return nil
}

func (m *Manager) effectiveDays(days int) int {
	if days == useMaximum {
		return m.maxDays
	}
	if m.maxDays > 0 {
		return min(days, m.maxDays)
	}
	return days
}

func (m *Manager) Managed() bool { return !m.files }

// Renewal contains only public state. Never return the CA policy, the host,
// or an upstream response to a client polling without a session.
type Renewal struct {
	NotAfter    time.Time `json:"not_after"`
	Pending     bool      `json:"pending"`
	Stopped     bool      `json:"stopped"`
	UsedDefault bool      `json:"used_default"`
	Error       string    `json:"error"`
}

func (m *Manager) Renewal() Renewal {
	state := m.Status()
	r := Renewal{NotAfter: state.NotAfter, Pending: state.Pending, Stopped: state.Stopped, UsedDefault: state.UsedDefault}
	if state.Stopped {
		r.Error = uncertain
	} else if state.Error != "" {
		r.Error = "Renewal failed. Check the authenticated CA settings for details."
	}
	return r
}
