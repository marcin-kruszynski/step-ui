package db

import (
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Only metadata. The request fingerprint deliberately excludes PFX passwords.
type Operation struct {
	ID            string `gorm:"primaryKey"`
	OriginalKey   string
	Scope         string `gorm:"not null"`
	Intent        string `gorm:"not null"`
	Kind          string
	State         string `gorm:"not null"`
	Serial        string
	CertificateID string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// A second key encountering an unresolved operation stays bound to it even
// after completion. Never promote a replay into a new signing request.
type OperationKey struct {
	Scope       string `gorm:"primaryKey"`
	Key         string `gorm:"primaryKey"`
	Request     string
	OperationID string
}

const pending = "state IN ('started','unknown','signed','inventory_failed')"

func (d *Database) LookupOperation(scope, key string) (OperationKey, Operation, error) {
	var k OperationKey
	var op Operation
	err := d.DB.Where("scope = ? AND key = ?", scope, key).Take(&k).Error
	if err == nil {
		if d.DB.Where("scope = ? AND id = ?", scope, k.OperationID).Take(&op).Error != nil {
			err = errors.New("operation unavailable")
		}
	}
	return k, op, err
}

type OperationAuthority struct {
	ID          uint   `gorm:"primaryKey"`
	Fingerprint string `gorm:"not null"`
}

var ErrAuthority = errors.New("Verify the CA root fingerprint and its match with the signing journal before signing")

func RootID(value string) string {
	fp := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), ":", ""))
	if b, err := hex.DecodeString(fp); err != nil || len(b) != 32 {
		return ""
	}
	return fp
}

var errVerifyRoot = errors.New("initial root verification required")

// The configured trust pin is also verified by step ca root before signing.
// Bind once under the reservation's writer lock. Never adopt an unbound journal.
func bindOperations(tx *gorm.DB, fp string, verified bool) error {
	if fp == "" {
		return ErrAuthority
	}
	var binding OperationAuthority
	result := tx.Where("id = 1").Limit(1).Find(&binding)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 1 {
		if binding.Fingerprint != fp {
			return ErrAuthority
		}
		return nil
	}
	var settings CASettings
	if err := tx.Limit(1).Find(&settings).Error; err != nil {
		return err
	}
	if settings.RootFingerprint != "" && RootID(settings.RootFingerprint) != fp {
		return ErrAuthority
	}
	var existing Operation
	result = tx.Limit(1).Find(&existing)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 0 {
		return ErrAuthority
	}
	if !verified {
		return errVerifyRoot
	}
	return tx.Create(&OperationAuthority{ID: 1, Fingerprint: fp}).Error
}

// The first statement is a write, so concurrent SQLite writers serialize
// before reading any state. Only a committed new row grants execution.
func (d *Database) ReserveOperation(k OperationKey, op Operation, pin string, verify func() error) (bool, error) {
	fp := RootID(pin)
	won, err := d.reserveOperation(k, op, fp, false)
	if !errors.Is(err, errVerifyRoot) {
		return won, err
	}
	// The probe rolled back, including the key. Never hold the write lock
	// over the CLI. Recheck both the key and the binding after verification.
	if err := verify(); err != nil {
		return false, err
	}
	return d.reserveOperation(k, op, fp, true)
}

func (d *Database) reserveOperation(k OperationKey, op Operation, fp string, verified bool) (bool, error) {
	won := false
	err := d.DB.Transaction(func(tx *gorm.DB) error {
		insert := clause.OnConflict{DoNothing: true}
		result := tx.Clauses(insert).Create(&k)
		if result.Error != nil || result.RowsAffected == 0 {
			return result.Error
		}
		if err := bindOperations(tx, fp, verified); err != nil {
			return err
		}
		// The probe saw an empty journal. A competing first request may
		// already have completed while this request was verifying the root.
		if verified {
			var concurrent Operation
			match := tx.Where("scope = ? AND intent = ?", op.Scope, op.Intent).Order("created_at").Limit(1).Find(&concurrent)
			if match.Error != nil {
				return match.Error
			}
			if match.RowsAffected != 0 {
				return tx.Model(&k).Update("operation_id", concurrent.ID).Error
			}
		}
		result = tx.Clauses(insert).Create(&op)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 1 {
			won = true
			return nil
		}
		var existing Operation
		if err := tx.Where("scope = ? AND intent = ? AND "+pending, op.Scope, op.Intent).Take(&existing).Error; err != nil {
			return err
		}
		return tx.Model(&k).Update("operation_id", existing.ID).Error
	})
	return won && err == nil, err
}

func (d *Database) RecordSigning(id, state, serial string) error {
	return transition(d.DB, id, "started", state, serial, "")
}

func transition(tx *gorm.DB, id, from, to, serial, certID string) error {
	result := tx.Model(&Operation{}).Where("id = ? AND state = ?", id, from).Updates(map[string]any{
		"state": to, "serial": serial, "certificate_id": certID,
	})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return errors.New("operation state changed")
	}
	return nil
}

func (d *Database) CommitOperation(id string, cert *Certificate, artifact *CertificateArtifact, event *AuditEvent) error {
	err := d.createCertificateWithArtifact(cert, artifact, event, id)
	if err != nil {
		// A commit error may be ambiguous. Never overwrite a completed operation.
		if transition(d.DB, id, "signed", "inventory_failed", cert.Serial, "") != nil {
			var op Operation
			if d.DB.Where("id = ? AND certificate_id = ?", id, cert.ID).Take(&op).Error == nil {
				return nil
			}
		}
	}
	return err
}
