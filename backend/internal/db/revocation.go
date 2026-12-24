package db

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"time"

	"gorm.io/gorm"
)

// RevocationSerial returns a decimal serial suitable for step-ca. Some prior
// forks stored unmarked hexadecimal values in the same column as decimal ones.
func (cert Certificate) RevocationSerial() (string, error) {
	base := 10
	switch cert.SerialFormat {
	case "decimal":
	case "hex":
		base = 16
	case "":
		if !strings.ContainsAny(cert.Serial, "abcdefABCDEF") {
			return "", errors.New("Legacy serial has no recorded encoding. Use the original certificate to revoke it with the step CLI")
		}
		base = 16
	default:
		return "", errors.New("Unknown certificate serial encoding")
	}

	serial, ok := new(big.Int).SetString(cert.Serial, base)
	if !ok || serial.Sign() <= 0 {
		return "", errors.New("Invalid certificate serial")
	}
	return serial.String(), nil
}

// ConfirmRevocation records a confirmed CA result only once, including on retry.
func (d *Database) ConfirmRevocation(cert *Certificate, who string) error {
	return d.CommitRevocation("", cert, who)
}

func (d *Database) CommitRevocation(id string, cert *Certificate, who string) error {
	opSerial, serialErr := d.RevocationSerial(cert)
	if id != "" && serialErr != nil {
		return serialErr
	}
	var event *AuditEvent
	err := d.DB.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&Certificate{}).
			Where("id = ? AND serial = ? AND status <> ?", cert.ID, cert.Serial, "revoked").
			Update("status", "revoked")
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			var existing Certificate
			return tx.Select("id").Where("id = ? AND serial = ? AND status = ?", cert.ID, cert.Serial, "revoked").First(&existing).Error
		}
		event = &AuditEvent{
			CertID: cert.ID, Who: who, Action: "revoked",
			Details:   "CA confirmed revocation for serial " + cert.Serial,
			Timestamp: time.Now().UTC(),
		}
		if err := tx.Create(event).Error; err != nil {
			return err
		}
		if id != "" {
			return transition(tx, id, "signed", "completed", opSerial, cert.ID)
		}
		return nil
	})
	if err != nil && id != "" {
		_ = transition(d.DB, id, "signed", "inventory_failed", opSerial, "")
	}
	if err == nil && event != nil {
		d.certificateCommitted(cert, event)
	}
	return err
}

// RevocationSerial uses a retained public leaf to disambiguate older records.
func (d *Database) RevocationSerial(cert *Certificate) (string, error) {
	serial, err := cert.RevocationSerial()
	if err == nil || cert.SerialFormat != "" || cert.Serial == "" {
		return serial, err
	}
	var artifact CertificateArtifact
	queryErr := d.DB.Select("cert_pem").Where("certificate_id = ?", cert.ID).First(&artifact).Error
	if errors.Is(queryErr, gorm.ErrRecordNotFound) {
		return "", err
	}
	if queryErr != nil {
		return "", queryErr
	}
	block, _ := pem.Decode([]byte(artifact.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return "", err
	}
	leaf, parseErr := x509.ParseCertificate(block.Bytes)
	if parseErr != nil {
		return "", err
	}
	for _, base := range []int{10, 16} {
		n, ok := new(big.Int).SetString(cert.Serial, base)
		if ok && n.Sign() > 0 && n.Cmp(leaf.SerialNumber) == 0 {
			return leaf.SerialNumber.String(), nil
		}
	}
	return "", err
}

// Include archived rows and ambiguous legacy encodings in collision checks.
func SameSerial(cert Certificate, serial string) bool {
	for _, base := range []int{10, 16} {
		if base == 10 && cert.SerialFormat == "hex" || base == 16 && cert.SerialFormat == "decimal" {
			continue
		}
		if n, ok := new(big.Int).SetString(cert.Serial, base); ok && n.String() == serial {
			return true
		}
	}
	return false
}

var ErrSerialConflict = errors.New("certificate serial collision")

// The journal is bound to one root. Include every actor, even when the
// competing result has not reached Inventory. Only the original signing
// operation or a single completed issuance linked to the target is exempt.
func CheckJournalSerial(tx *gorm.DB, serial, certID, operationID string) error {
	var matches []Operation
	err := tx.Select("id,certificate_id,state").Where("serial=? AND kind IN ('issue','renew','csr') AND state IN ('signed','inventory_failed','completed','delivery_failed')", serial).Limit(2).Find(&matches).Error
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		return nil
	}
	if len(matches) == 1 {
		m := matches[0]
		if operationID != "" && operationID == m.ID {
			return nil
		}
		if certID != "" && m.CertificateID == certID && (m.State == "completed" || m.State == "delivery_failed") {
			return nil
		}
	}
	return ErrSerialConflict
}

func CheckSerial(tx *gorm.DB, serial, except, operationID string) error {
	if err := CheckJournalSerial(tx, serial, except, operationID); err != nil {
		return err
	}
	var rows []Certificate
	if err := tx.Select("id,serial,serial_format").Find(&rows).Error; err != nil {
		return err
	}
	for _, row := range rows {
		if (except == "" || row.ID != except) && SameSerial(row, serial) {
			return ErrSerialConflict
		}
	}
	return nil
}

func (d *Database) RejectRevocation(id string) bool {
	r := d.DB.Model(&Operation{}).Where("id=? AND kind='revoke' AND state='started'", id).Updates(map[string]any{"state": "rejected", "revoke_guard": nil})
	return r.Error == nil && r.RowsAffected == 1
}
