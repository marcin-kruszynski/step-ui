// 2026-11-14: REV01 - Migrate public certificate artifacts and atomically delete artifacts with inventory entries.
// Preserve production schema, settings, and existing database operations.
package db

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// CertificateEvent contains only public inventory metadata from a committed change.
type CertificateEvent struct {
	Action    string    `json:"event"`
	CN        string    `json:"cn,omitempty"`
	Serial    string    `json:"serial"`
	NotAfter  time.Time `json:"not_after"`
	Timestamp time.Time `json:"timestamp"`
}

func (d *Database) certificateCommitted(cert *Certificate, event *AuditEvent) {
	if d.OnCertificate != nil {
		d.OnCertificate(CertificateEvent{Action: event.Action, CN: cert.CN, Serial: cert.Serial, NotAfter: cert.NotAfter, Timestamp: event.Timestamp})
	}
}

type Database struct {
	directory string
	// Optional nonblocking observer, set once before serving requests.
	OnCertificate     func(CertificateEvent)
	OnSSOAvailability func(SSOAvailability)
	DB                *gorm.DB
	SessionLifetime   time.Duration
}

func NewDatabase(dbPath string) (*Database, error) {
	return openDatabase(dbPath, nil, nil, false)
}

// NewBundledDatabase checks the CA in the migration transaction. A mismatched
// volume must not commit schema changes or invalidate legacy sessions.
func NewBundledDatabase(dbPath, fingerprint string) (*Database, error) {
	return openDatabase(dbPath, &fingerprint, nil, false)
}

// Install commits the installation identity in the schema transaction.
func Install(path string, pin *string, stamp func(*gorm.DB) error) (*Database, error) {
	return openDatabase(path, pin, stamp, false)
}

// Restart opens only a validated installation, with no create or import path.
func Restart(path string) (*Database, error) {
	return openDatabase(path, nil, nil, true)
}

func openDatabase(dbPath string, bundledFingerprint *string, stamp func(*gorm.DB) error, restart bool) (*Database, error) {
	// Ensure directory exists
	dir := filepath.Dir(dbPath)
	if restart {
		dbPath = "file:" + dbPath + "?mode=rw"
	} else if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}

	db, err := gorm.Open(sqlite.New(sqlite.Config{DriverName: "inventory_sqlite", DSN: dbPath}), &gorm.Config{Logger: logger.New(log.New(os.Stderr, "", log.LstdFlags), logger.Config{
		SlowThreshold: time.Second, LogLevel: logger.Warn, IgnoreRecordNotFoundError: true, ParameterizedQueries: true,
	})})
	if err != nil {
		return nil, err
	}

	var policy sessionPolicy
	if restart {
		err = db.First(&policy, 1).Error
	} else if err = backupBeforeMigration(db, dbPath); err == nil {
		err = db.Transaction(func(tx *gorm.DB) error {
			if err := migrate(tx); err != nil {
				return err
			}
			if bundledFingerprint != nil {
				if err := bindBundledCA(tx, *bundledFingerprint); err != nil {
					return err
				}
			}
			if stamp != nil {
				if err := stamp(tx); err != nil {
					return err
				}
			}
			return tx.First(&policy, 1).Error
		})
	}
	if err != nil {
		if sqlDB, openErr := db.DB(); openErr == nil {
			_ = sqlDB.Close()
		}
		return nil, fmt.Errorf("migrate Step UI database: %w", err)
	}
	return &Database{directory: dir, DB: db, SessionLifetime: time.Duration(policy.Hours) * time.Hour}, nil
}

func (d *Database) GetCASettings() (*CASettings, error) {
	var settings CASettings
	err := d.DB.First(&settings).Error
	if err == gorm.ErrRecordNotFound {
		return &CASettings{}, nil
	}
	return &settings, err
}

func (d *Database) SaveCASettings(settings *CASettings) error {
	if settings.ID == 0 {
		return d.DB.Create(settings).Error
	}
	return d.DB.Save(settings).Error
}

func (d *Database) CreateCertificate(cert *Certificate) error {
	return d.DB.Create(cert).Error
}

func (d *Database) GetCertificate(id string) (*Certificate, error) {
	var cert Certificate
	err := d.DB.Where("id = ?", id).First(&cert).Error
	return &cert, err
}

func (d *Database) ListCertificates(limit, offset int, status string) ([]Certificate, error) {
	var certs []Certificate
	// 2026-10-24: Archived certificates remain stored but are hidden from inventory.
	query := d.DB.Where("archived_at IS NULL").Order("created_at DESC")

	now := time.Now().UTC()
	switch status {
	case "active":
		query = query.Where("status = 'active' AND julianday(not_after) > julianday(?)", now)
	case "expired":
		query = query.Where("(status = 'expired' OR (status = 'active' AND julianday(not_after) <= julianday(?)))", now)
	case "":
	default:
		query = query.Where("status = ?", status)
	}

	if limit > 0 {
		query = query.Limit(limit)
	}

	if offset > 0 {
		query = query.Offset(offset)
	}

	err := query.Find(&certs).Error
	return certs, err
}

func (d *Database) UpdateCertificate(cert *Certificate) error {
	return d.DB.Save(cert).Error
}

func (d *Database) DeleteCertificate(id string) error {
	return d.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("certificate_id = ?", id).Delete(&InventoryMetadata{}).Error; err != nil {
			return err
		}
		if err := tx.Where("certificate_id = ?", id).Delete(&CertificateArtifact{}).Error; err != nil {
			return err
		}
		return tx.Where("id = ?", id).Delete(&Certificate{}).Error
	})
}

func (d *Database) LogAuditEvent(event *AuditEvent) error {
	return d.DB.Create(event).Error
}

func (d *Database) GetAuditEvents(certID string, limit int) ([]AuditEvent, error) {
	var events []AuditEvent
	query := d.DB.Order("timestamp DESC")

	if certID != "" {
		query = query.Where("cert_id = ?", certID)
	}

	if limit > 0 {
		query = query.Limit(limit)
	}

	err := query.Find(&events).Error
	return events, err
}

// 2026-10-24: Archived certificates remain available for historical review.
func (d *Database) ListArchivedCertificates(limit, offset int) ([]Certificate, error) {
	var certs []Certificate
	query := d.DB.Where("archived_at IS NOT NULL").Order("archived_at DESC")

	if limit > 0 {
		query = query.Limit(limit)
	}
	if offset > 0 {
		query = query.Offset(offset)
	}

	err := query.Find(&certs).Error
	return certs, err
}

// 2026-10-24: Archive only revoked or expired certificates.
// The certificate update and audit record share one transaction.
func (d *Database) ArchiveCertificate(id, actor string) error {
	return d.DB.Transaction(func(tx *gorm.DB) error {
		var cert Certificate

		if err := tx.Where("id = ?", id).First(&cert).Error; err != nil {
			return err
		}

		if cert.ArchivedAt != nil {
			return errors.New("certificate is already archived")
		}

		if cert.Status != "revoked" && !cert.NotAfter.Before(time.Now()) {
			return errors.New("only revoked or expired certificates can be archived")
		}

		now := time.Now().UTC()

		result := tx.Model(&Certificate{}).
			Where("id = ? AND archived_at IS NULL", id).
			Update("archived_at", now)

		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errors.New("certificate archive state changed; retry")
		}

		return tx.Create(&AuditEvent{
			CertID:    id,
			Who:       actor,
			Action:    "archived",
			Details:   fmt.Sprintf("Certificate archived; status=%s; serial=%s", cert.Status, cert.Serial),
			Timestamp: now,
		}).Error
	})
}

// 2026-10-24: Restore inventory visibility without contacting step-ca.
// Restoration never changes certificate validity or revocation status.
func (d *Database) RestoreCertificate(id, actor string) error {
	return d.DB.Transaction(func(tx *gorm.DB) error {
		var cert Certificate

		if err := tx.Where("id = ?", id).First(&cert).Error; err != nil {
			return err
		}

		if cert.ArchivedAt == nil {
			return errors.New("certificate is not archived")
		}

		now := time.Now().UTC()

		result := tx.Model(&Certificate{}).
			Where("id = ? AND archived_at IS NOT NULL", id).
			Update("archived_at", nil)

		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errors.New("certificate archive state changed; retry")
		}

		return tx.Create(&AuditEvent{
			CertID:    id,
			Who:       actor,
			Action:    "restored",
			Details:   fmt.Sprintf("Certificate restored to inventory; serial=%s", cert.Serial),
			Timestamp: now,
		}).Error
	})
}
