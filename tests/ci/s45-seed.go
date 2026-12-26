// Built only inside the archived cde75363 backend, never in the UI image.
package main

import (
	"io"
	"os"
	"time"

	"step-ca-webui/internal/alerts"
	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/settings"
)

func must(err error) {
	if err != nil {
		panic("cannot prepare synthetic 3.3.0 source")
	}
}

func main() {
	if len(os.Args) != 3 || len(os.Args[1]) != 64 {
		os.Exit(1)
	}
	entries, err := os.ReadDir(".")
	must(err)
	if len(entries) != 0 {
		os.Exit(1)
	}
	pw, err := io.ReadAll(io.LimitReader(os.Stdin, 64))
	must(err)
	hash, err := auth.HashPassword(string(pw))
	must(err)
	var d *db.Database
	switch os.Args[2] {
	case "bundled":
		d, err = db.NewBundledDatabase("certs.db", os.Args[1])
		must(err)
	case "external":
		d, err = db.NewDatabase("certs.db")
		must(err)
		// The historical reservation supplies the binding. Simulate rejection
		// before any signature. This fixture has no CA client.
		k := db.OperationKey{Scope: "trial", Key: "old-key", Request: "probe", OperationID: "old-op"}
		op := db.Operation{ID: k.OperationID, OriginalKey: k.Key, Kind: "issue", Scope: k.Scope, Intent: "probe", State: "started"}
		won, e := d.ReserveOperation(k, op, os.Args[1], func() error { return nil })
		must(e)
		if !won {
			os.Exit(1)
		}
		must(d.RecordSigning(op.ID, "rejected", ""))
	default:
		os.Exit(1)
	}
	_, err = settings.Open(d.DB, "", ".")
	must(err)
	must(d.DB.AutoMigrate(&alerts.SentAlert{}))
	must(d.DB.Create(&db.AdminUser{ID: 45, Username: "operator", Role: db.RoleAdmin, AuthSource: db.AuthSourceLocal, PasswordHash: hash}).Error)
	var saved db.AdminUser
	must(d.DB.First(&saved, 45).Error)
	if saved.Username != "operator" || saved.Role != db.RoleAdmin || !auth.VerifyPassword(string(pw), saved.PasswordHash) {
		os.Exit(1)
	}
	must(d.CreateCertificate(&db.Certificate{ID: "fixture", CN: "fixture.invalid", Status: "active", Serial: "340282366920938463463374607431768211455", SerialFormat: "decimal", NotAfter: time.Now().UTC().Add(24 * time.Hour)}))
	must(d.LogAuditEvent(&db.AuditEvent{ID: 61, Who: "operator", CertID: "fixture", Action: "issued", Timestamp: time.Now().UTC()}))
	cfg, err := d.GetCASettings()
	must(err)
	cfg.DefaultDNSSuffix = "s45.invalid"
	must(d.SaveCASettings(cfg))
	pool, err := d.DB.DB()
	must(err)
	must(pool.Close())
}
