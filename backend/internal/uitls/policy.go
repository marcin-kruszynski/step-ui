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
	Host     string    `json:"host"`
	NotAfter time.Time `json:"not_after"`
	Days     int       `json:"days"`
	MaxDays  int       `json:"max_days,omitempty"`
	CanEdit  bool      `json:"can_edit"`
	Pending  bool      `json:"pending"`
	Error    string    `json:"error,omitempty"`
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Status{
		Host: m.host, NotAfter: m.leaf.NotAfter, Days: m.policy.Days,
		MaxDays: m.maxDays, CanEdit: m.store != nil,
		Pending: m.needsReplacement(), Error: m.lastError,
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
	if days == m.policy.Days && m.lastError == "" {
		return nil
	}
	next := validityPolicy{Days: days, ChangedAt: time.Now().UTC()}
	if err := m.store.PutAudited(settingsKey, next, db.AuditEvent{
		Who: who, Action: "ui_tls_validity_updated", Details: fmt.Sprintf("Requested validity preference: %d", days), Timestamp: next.ChangedAt,
	}); err != nil {
		return err
	}
	m.policy, m.lastError = next, ""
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
