package db

import (
	"context"
	"database/sql"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"
	"golang.org/x/text/cases"
	"golang.org/x/text/collate"
	"golang.org/x/text/language"
	"gorm.io/gorm"
)

type InventoryMetadata struct {
	CertificateID  string `gorm:"primaryKey"`
	InventoryOwner string `gorm:"index;not null"`
	Service        string `gorm:"index;not null"`
	Version        int64  `gorm:"not null"`
}

func (InventoryMetadata) TableName() string { return "inventory_metadata" }

type InventoryRow struct {
	Certificate
	InventoryOwner string
	Service        string
	Version        int64
	LastObservedAt *time.Time
	ExpiryMS       *int64
	Effective      string
	HasCertificate bool
	HasChain       bool
}

const effectiveStatus = "CASE WHEN c.status='active' AND julianday(c.not_after)<=julianday(?) THEN 'expired' ELSE c.status END"

// A scalar subquery keeps observations out of the count and sort unless
// explicitly filtered. Never infer origin from a serial, CN or key strategy.
const observedEvents = ` FROM audit_events a
 WHERE a.cert_id=c.id AND a.cert_id<>''
 AND (a.action IN ('issued','renewed','delivery_failed','signed_csr') OR (a.action='reconciled' AND a.details GLOB '* verified_leaf *'))
 AND julianday(a.timestamp)>julianday('0001-01-01')`

const inventoryColumns = `c.*, m.inventory_owner, m.service, m.version,
 (SELECT a.timestamp` + observedEvents + `
 ORDER BY inventory_instant(a.timestamp) DESC,a.id DESC LIMIT 1) AS last_observed_at,
 ` + effectiveStatus + " AS effective"

func inventoryDetail(tx *gorm.DB, id string) (InventoryRow, error) {
	var row InventoryRow
	err := inventoryBase(tx).
		Joins("LEFT JOIN certificate_artifacts AS f ON f.certificate_id=c.id").
		Select(inventoryColumns+", length(f.cert_pem)>0 AS has_certificate, length(f.chain_pem)>0 AS has_chain", time.Now().UTC()).
		Where("c.id=?", id).Take(&row).Error
	return row, err
}

func (d *Database) InventoryDetail(ctx context.Context, id string) (InventoryRow, error) {
	return inventoryDetail(d.DB.WithContext(ctx), id)
}

// Start with a conditional write so competing SQLite writers serialize
// before reading a snapshot, including when there is no metadata yet.
func (d *Database) SaveMetadata(ctx context.Context, m InventoryMetadata, who string) (row InventoryRow, conflict bool, err error) {
	err = d.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var result *gorm.DB
		if m.Version == 0 {
			result = tx.Exec(`INSERT INTO inventory_metadata(certificate_id,inventory_owner,service,version)
 SELECT id,?,?,1 FROM certificates WHERE id=? AND archived_at IS NULL
 ON CONFLICT(certificate_id) DO NOTHING`, m.InventoryOwner, m.Service, m.CertificateID)
		} else {
			result = tx.Exec(`UPDATE inventory_metadata SET inventory_owner=?,service=?,version=version+1
 WHERE certificate_id=? AND version=? AND EXISTS(SELECT 1 FROM certificates WHERE id=certificate_id AND archived_at IS NULL)`, m.InventoryOwner, m.Service, m.CertificateID, m.Version)
		}
		if result.Error != nil {
			return result.Error
		}
		conflict = result.RowsAffected == 0
		var readErr error
		row, readErr = inventoryDetail(tx, m.CertificateID)
		if readErr != nil {
			return readErr
		}
		if conflict {
			return nil
		}
		return tx.Create(&AuditEvent{CertID: m.CertificateID, Who: who, Action: "metadata_updated", Timestamp: time.Now().UTC()}).Error
	})
	return
}

// SQLite's julianday rounds fractional seconds to milliseconds. Normalize the
// driver's timestamp formats to UTC, retaining all nine fractional digits.
func inventoryInstant(value string) string {
	for _, layout := range sqlite3.SQLiteTimestampFormats {
		if t, err := time.Parse(layout, value); err == nil {
			return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
		}
	}
	return ""
}

// InventoryFold preserves the existing İ → i match before folding Unicode
// variants such as σ and ς. Serial matching uses its own rules.
func InventoryFold(value string) string {
	return cases.Fold().String(strings.ToLower(value))
}

func init() {
	sql.Register("inventory_sqlite", &sqlite3.SQLiteDriver{ConnectHook: func(conn *sqlite3.SQLiteConn) error {
		// A committed signing reservation must survive loss of the writer.
		if _, err := conn.Exec("PRAGMA synchronous=FULL", nil); err != nil {
			return err
		}
		names := collate.New(language.Und, collate.Loose, collate.Numeric)
		if err := conn.RegisterCollation("inventory_name", names.CompareString); err != nil {
			return err
		}
		if err := conn.RegisterFunc("inventory_instant", inventoryInstant, true); err != nil {
			return err
		}
		return conn.RegisterFunc("inventory_fold", InventoryFold, true)
	}})
}

func inventoryBase(tx *gorm.DB) *gorm.DB {
	return tx.Table("certificates AS c").Joins("LEFT JOIN inventory_metadata AS m ON m.certificate_id=c.id")
}

type InventoryFilter struct {
	Search, Owner, Service, Status, Source, Sort, Order string
	Days, Limit, Offset                                 int
}

var inventorySort = map[string]string{
	"cn":         "coalesce(c.cn,'') COLLATE inventory_name",
	"status":     "effective",
	"not_after":  "julianday(c.not_after)",
	"days_left":  "julianday(c.not_after)",
	"created_at": "inventory_instant(c.created_at)",
}

func (f InventoryFilter) Valid() bool {
	switch f.Status {
	case "", "active", "expired", "revoked", "unverified":
	default:
		return false
	}
	return inventorySort[f.Sort] != "" && (f.Order == "asc" || f.Order == "desc") &&
		(f.Source == "" || f.Source == "unknown" || f.Source == "step_ui") &&
		f.Limit >= 0 && f.Offset >= 0 && f.Days >= 0 && f.Days <= 36500
}

func searchInventory(tx, query *gorm.DB, q string) (*gorm.DB, error) {
	q = strings.ToLower(q)
	names := `instr(inventory_fold(coalesce(c.cn,'')),?)>0 OR EXISTS (
 SELECT 1 FROM json_each(CASE WHEN json_valid(c.sa_ns) THEN c.sa_ns ELSE '[]' END) AS san
 WHERE san.type='text' AND instr(inventory_fold(san.value),?)>0)`
	digits, base := q, 10
	if strings.HasPrefix(q, "0x") {
		digits, base = q[2:], 16
	}
	n, ok := new(big.Int).SetString(digits, base)
	exact := "coalesce(c.serial_format,'') NOT IN ('decimal','hex') AND lower(c.serial)=?"
	args := []any{q}
	if ok && !strings.ContainsAny(digits, "+-") {
		exact = `(c.serial_format='decimal' AND c.serial<>'' AND ltrim(c.serial,'0')=?) OR
 (c.serial_format='hex' AND c.serial<>'' AND ltrim(lower(c.serial),'0')=?) OR
 (coalesce(c.serial_format,'') NOT IN ('decimal','hex') AND lower(c.serial)=?)`
		args = []any{strings.TrimLeft(n.String(), "0"), strings.TrimLeft(n.Text(16), "0"), q}
	}

	// Decide once for the whole unarchived inventory, before filters or paging.
	// A full serial must never silently become a fragment on a different page.
	var full bool
	if err := tx.Raw("SELECT EXISTS(SELECT 1 FROM certificates c WHERE c.archived_at IS NULL AND ("+exact+"))", args...).Scan(&full).Error; err != nil {
		return nil, err
	}
	if full {
		return query.Where("("+exact+")", args...), nil
	}
	folded := InventoryFold(q)
	return query.Where("("+names+` OR instr(CASE WHEN c.serial_format='hex' AND c.serial<>''
 THEN '0x'||lower(c.serial) ELSE lower(c.serial) END,?)>0)`, folded, folded, q), nil
}

func (d *Database) Inventory(ctx context.Context, f InventoryFilter) (rows []InventoryRow, total int64, err error) {
	if !f.Valid() {
		return nil, 0, gorm.ErrInvalidData
	}
	now := time.Now().UTC()
	err = d.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		query := inventoryBase(tx).Where("c.archived_at IS NULL")
		if f.Status != "" {
			query = query.Where(effectiveStatus+"=?", now, f.Status)
		}
		if f.Days > 0 {
			query = query.Where("julianday(c.not_after)>julianday(?) AND julianday(c.not_after)<=julianday(?)+?", now, now, f.Days)
		}
		if f.Owner != "" {
			query = query.Where("instr(inventory_fold(coalesce(m.inventory_owner,'')),?)>0", InventoryFold(f.Owner))
		}
		if f.Service != "" {
			query = query.Where("instr(inventory_fold(coalesce(m.service,'')),?)>0", InventoryFold(f.Service))
		}
		if f.Search != "" {
			var searchErr error
			query, searchErr = searchInventory(tx, query, f.Search)
			if searchErr != nil {
				return searchErr
			}
		}
		if f.Source != "" {
			query = query.Where("EXISTS(SELECT 1"+observedEvents+")=?", f.Source == "step_ui")
		}
		if err := query.Session(&gorm.Session{}).Count(&total).Error; err != nil {
			return err
		}
		if int64(f.Offset) >= total {
			return nil
		}
		// Use the status filter's clock and SQLite millisecond precision for
		// the signed interval displayed on this page, including unverified rows.
		const expiry = ", CAST(round((julianday(c.not_after)-julianday(?))*86400000) AS INTEGER) AS expiry_ms"
		query = query.Select(inventoryColumns+expiry, now, now).
			Order(inventorySort[f.Sort] + " " + f.Order + ", c.id ASC").Offset(f.Offset)
		if f.Limit > 0 {
			query = query.Limit(f.Limit)
		}
		if err := query.Find(&rows).Error; err != nil {
			return err
		}
		for batch := range slices.Chunk(rows, 900) {
			ids := make([]string, len(batch))
			for i, r := range batch {
				ids[i] = r.ID
			}
			availability, err := artifactAvailability(tx.Where("certificate_id IN ?", ids))
			if err != nil {
				return err
			}
			for i, r := range batch {
				a := availability[r.ID]
				batch[i].HasCertificate = a.HasCertificate
				batch[i].HasChain = a.HasChain
			}
		}
		return nil
	})
	return
}
