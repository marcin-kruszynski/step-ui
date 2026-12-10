package db

import (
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
	return d.DB.Transaction(func(tx *gorm.DB) error {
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
		return tx.Create(&AuditEvent{
			CertID: cert.ID, Who: who, Action: "revoked",
			Details:   "CA confirmed revocation for serial " + cert.Serial,
			Timestamp: time.Now().UTC(),
		}).Error
	})
}
