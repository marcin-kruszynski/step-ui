package db

import (
	"errors"

	"gorm.io/gorm"
)

// BindBundledCA prevents restored inventory records from being used with another issuer.
func (d *Database) BindBundledCA(fingerprint string) error {
	return d.DB.Transaction(func(tx *gorm.DB) error {
		return bindBundledCA(tx, fingerprint)
	})
}

func bindBundledCA(tx *gorm.DB, fingerprint string) error {
	if fingerprint == "" {
		return errors.New("bundled CA fingerprint is required")
	}
	var settings CASettings
	err := tx.First(&settings).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	if settings.RootFingerprint == fingerprint {
		return nil
	}
	if settings.RootFingerprint != "" {
		return errors.New("bundled inventory belongs to a different CA. Restore the matching volumes")
	}
	var cert Certificate
	result := tx.Select("id").Limit(1).Find(&cert)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 0 {
		return errors.New("existing certificates have no recorded CA fingerprint. Restore the matching bundled inventory")
	}
	settings.RootFingerprint = fingerprint
	return tx.Save(&settings).Error
}
