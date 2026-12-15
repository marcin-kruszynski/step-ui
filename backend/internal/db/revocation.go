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
		return tx.Create(event).Error
	})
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
