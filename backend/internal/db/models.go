// 2026-11-14: REV01 - Preserve existing production retention preferences during v1.1 download integration; no behavioral changes.
package db

import (
	"time"
)

type Certificate struct {
	ID                    string     `gorm:"primaryKey" json:"id"`
	CN                    string     `gorm:"index" json:"cn"`
	SANs                  string     `json:"sans"` // JSON array
	SerialFormat          string     `json:"-"`
	Serial                string     `gorm:"index" json:"serial"`
	RequestedValidityDays int        `gorm:"not null;default:0" json:"requested_validity_days"`
	NotAfter              time.Time  `gorm:"index" json:"not_after"`
	Status                string     `json:"status"`       // active, revoked, expired
	KeyStrategy           string     `json:"key_strategy"` // server, csr
	KeyType               string     `json:"key_type"`
	KeyDelivery           string     `json:"key_delivery,omitempty"` // prepared, failed, or empty for CSR and older records
	StorageRef            string     `json:"storage_ref"`            // ephemeral, or file path
	OwnerUser             string     `json:"owner_user"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
	ArchivedAt            *time.Time `gorm:"index" json:"archived_at"` // 2026-10-24: Manual certificate archiving.
}

type AuditEvent struct {
	TargetUserID   uint      `json:"target_user_id,omitempty"`
	TargetUsername string    `json:"target_username,omitempty"`
	SessionsEnded  *int64    `json:"sessions_ended,omitempty"`
	SSOReason      string    `json:"-"`
	ID             uint      `gorm:"primaryKey" json:"id"`
	CertID         string    `gorm:"index" json:"cert_id"`
	Who            string    `json:"who"`
	Action         string    `json:"action"`
	Details        string    `json:"details"`
	Timestamp      time.Time `json:"timestamp"`
}

type CASettings struct {
	ID                  uint      `gorm:"primaryKey" json:"id"`
	CAURL               string    `json:"ca_url"`
	RootFingerprint     string    `json:"root_fingerprint"`
	ACMEDirectories     []string  `gorm:"type:text" json:"acme_directories"` // JSON array
	DefaultKeyType      string    `json:"default_key_type"`
	DefaultValidityDays int       `json:"default_validity_days"`
	DefaultDNSSuffix    string    `json:"default_dns_suffix"`
	AppendDNSSuffix     bool      `json:"append_dns_suffix"`
	RetainCertificates  bool      `json:"retain_certificates"`
	RetainPrivateKeys   bool      `json:"retain_private_keys"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

func (c Certificate) EffectiveStatus(now time.Time) string {
	if c.Status == "active" && !now.Before(c.NotAfter) {
		return "expired"
	}
	return c.Status
}
