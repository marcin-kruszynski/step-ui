package api

import (
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/step"
)

// The database is trusted like the S03 journal. The checksum binds a
// verifier result to one reservation and detects incomplete or mixed rows.
type proof struct {
	MissingKey                            bool `json:",omitempty"`
	Intent, Request                       string
	Authority                             string
	Identity                              step.Evidence
	CN, SANs, KeyStrategy, KeyType, Owner string
	Days                                  int
	Expires                               time.Time
	Binding                               string
}

func (p proof) checksum(o db.Operation) string {
	p.Binding = ""
	return digest("verified-v1", o.Scope, o.ID, o.OriginalKey, o.Kind, o.Intent, o.Serial, o.PreviousID, o.PreviousSerial, o.TargetID, o.RevokeGuard, p)
}

func verified(o db.Operation, pin string) (proof, bool) {
	var p proof
	if pin == "" || json.Unmarshal([]byte(o.Proof), &p) != nil || p.Intent == "" || p.Request == "" || p.Authority != pin || p.Binding != p.checksum(o) || o.Serial == "" || o.Intent == "" || o.Scope == "" || p.Expires.IsZero() || db.RootID(p.Identity.PublicKey) == "" || db.RootID(p.Identity.Leaf) == "" || db.RootID(p.Identity.Issuer) == "" {
		return proof{}, false
	}
	return p, true
}

func (h *Handlers) confirm(c *gin.Context, cert db.Certificate, e step.Evidence) error {
	o := c.MustGet("reserved").(db.Operation)
	o.Serial = cert.Serial
	p := proof{MissingKey: c.GetBool("missingKey"), Intent: c.GetString("effectiveIntent"), Request: c.GetString("requestDigest"), Authority: db.RootID(h.stepClient.CARootFingerprint), Identity: e, CN: cert.CN, SANs: cert.SANs, KeyStrategy: cert.KeyStrategy, KeyType: cert.KeyType, Owner: cert.OwnerUser, Days: cert.RequestedValidityDays, Expires: cert.NotAfter.UTC()}
	p.Binding = p.checksum(o)
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	result := h.db.DB.Model(&db.Operation{}).Where("id=? AND state='started'", o.ID).Updates(map[string]any{"serial": o.Serial, "state": "signed", "proof": string(raw)})
	if result.Error != nil || result.RowsAffected != 1 {
		return errConflict
	}
	return nil
}

// Old inventory alone cannot identify the public key or authority.
func targetEvidence(tx *gorm.DB, cert *db.Certificate, serial, pin string) step.Evidence {
	var source db.Operation
	if tx.Where("certificate_id=? AND serial=? AND kind IN ('issue','renew','csr') AND state IN ('completed','delivery_failed')", cert.ID, serial).Take(&source).Error != nil {
		return step.Evidence{}
	}
	p, ok := verified(source, pin)
	if !ok || cert.SerialFormat != "decimal" || cert.Serial != serial || p.CN != cert.CN || p.SANs != cert.SANs || !p.Expires.Equal(cert.NotAfter) || p.KeyStrategy != cert.KeyStrategy || p.KeyType != cert.KeyType {
		return step.Evidence{}
	}
	return p.Identity
}

var errConflict = errors.New("operation cannot be reconciled")

func repairsEnabled() bool { return os.Getenv("STEP_UI_DISABLE_REPAIR") == "" }

func (h *Handlers) recoveryScope(c *gin.Context) string {
	c.Header("Cache-Control", "no-store")
	scope, marker := h.operationContext(c)
	values := c.Request.Header.Values(sessionHeader)
	if scope == "" || len(values) != 1 || values[0] != marker {
		c.AbortWithStatus(403)
		return ""
	}
	return scope
}

func version(o db.Operation) string { return digest(o) }

func bound(tx *gorm.DB, pin string) bool {
	var a db.OperationAuthority
	return pin != "" && tx.Take(&a, 1).Error == nil && a.Fingerprint == pin
}

func eligible(o db.Operation) bool {
	if (o.State != "inventory_failed" && o.State != "signed") || o.Reconciled || o.CertificateID != "" {
		return false
	}
	switch o.Kind {
	case "issue", "csr":
		return true
	case "revoke":
		return o.TargetID != ""
	case "renew":
		return o.PreviousID != "" && o.PreviousSerial != "" && o.PreviousSerial != o.Serial
	}
	return false
}

func (h *Handlers) Operations(c *gin.Context) {
	scope := h.recoveryScope(c)
	if scope == "" {
		return
	}
	var ops []db.Operation
	q := h.db.DB.Where("scope=?", scope)
	if id := c.Param("id"); id != "" {
		q = q.Where("id=?", id)
	}
	if q.Order("created_at DESC,id").Find(&ops).Error != nil {
		operationUnavailable(c)
		return
	}
	if c.Param("id") != "" && len(ops) == 0 {
		c.Status(404)
		return
	}
	pin := db.RootID(h.stepClient.CARootFingerprint)
	trusted := bound(h.db.DB, pin)
	release, lockErr := h.db.WorkLock(true)
	if release != nil {
		release()
	}
	list := make([]gin.H, 0, len(ops))
	for _, o := range ops {
		p, ok := verified(o, pin)
		state := o.State
		if state == "started" {
			state = "unknown"
		}
		_, busy := h.running.Load(o.ID)
		if busy && (o.State == "started" || eligible(o)) {
			state = "processing"
		}
		source := ""
		if ok && trusted && !p.MissingKey {
			source = "verified_leaf"
			if o.Kind == "revoke" {
				source = "confirmed_revocation"
			}
		}
		item := gin.H{
			"id": o.ID, "key": o.OriginalKey, "kind": o.Kind, "state": state,
			"version": version(o), "created_at": o.CreatedAt, "updated_at": o.UpdatedAt,
			"serial": o.Serial, "previous_serial": o.PreviousSerial, "previous_id": o.PreviousID,
			"certificate_id": o.CertificateID, "target_id": o.TargetID, "delivery": o.Delivery,
			"response_attempted": o.ResponseAttempted, "reconciled": o.Reconciled,
			"evidence": source, "authority": pin,
			"repairable": source != "" && eligible(o) && !busy && lockErr == nil && repairsEnabled(),
		}
		if serialConflict(h.db.DB, o) {
			item["serial_conflict"] = true
			item["repairable"] = false
		}
		if item["repairable"] == true {
			_, _, err := applyRepair(h.db.DB, o, p, source, false)
			item["repairable"] = err == nil
		}
		if source != "" {
			item["public_key_sha256"] = p.Identity.PublicKey
			item["issuer_sha256"] = p.Identity.Issuer
			item["leaf_sha256"] = p.Identity.Leaf
			item["cn"] = p.CN
			item["requested_days"] = p.Days
			item["key_type"] = p.KeyType
			item["sans"] = p.SANs
			item["intent"] = p.Intent
			item["expires"] = p.Expires
		}
		list = append(list, item)
	}
	c.JSON(200, gin.H{"operations": list, "repairs_enabled": repairsEnabled(), "busy": lockErr != nil})
}

type decision struct {
	Version  string `json:"version"`
	Evidence string `json:"evidence"`
	Reason   string `json:"reason"`
	Confirm  bool   `json:"confirm"`
}

func (h *Handlers) Reconcile(c *gin.Context) {
	scope := h.recoveryScope(c)
	if scope == "" {
		return
	}
	if !repairsEnabled() {
		c.Status(403)
		return
	}
	var in decision
	if c.ShouldBindJSON(&in) != nil || !in.Confirm || in.Version == "" || (in.Reason != "storage_failure" && in.Reason != "interrupted_write" && in.Reason != "audit_failure") {
		c.Status(400)
		return
	}
	id := c.Param("id")
	release, err := h.db.WorkLock(true)
	if err != nil {
		c.Status(409)
		return
	}
	defer release()
	pin := db.RootID(h.stepClient.CARootFingerprint)
	cookie, _ := c.Cookie(h.sessionCookieName())
	err = h.db.DB.Transaction(func(tx *gorm.DB) error {
		// Acquire SQLite's writer lock before re-reading the session and proof.
		r := tx.Exec("UPDATE operations SET id=id WHERE id=? AND scope=?", id, scope)
		if r.Error != nil || r.RowsAffected != 1 {
			return errConflict
		}
		session, err := auth.LookupSession(tx, cookie)
		if err != nil || session.User.Role != db.RoleAdmin || session.SessionID != c.GetUint("sessionID") || (!session.User.IsLocal() && !session.Current()) || accountScope(pin, &session.User) != scope {
			return errConflict
		}
		var o db.Operation
		if tx.Where("id=? AND scope=?", id, scope).Take(&o).Error != nil || version(o) != in.Version || !eligible(o) || !bound(tx, pin) {
			return errConflict
		}
		p, ok := verified(o, pin)
		if !ok || p.MissingKey {
			return errConflict
		}
		certID, state, err := applyRepair(tx, o, p, in.Evidence, true)
		if err != nil {
			return err
		}
		event := db.AuditEvent{CertID: certID, Who: session.User.Username, Timestamp: time.Now().UTC(), Action: "reconciled", Details: in.Reason + " " + in.Evidence + " " + id + " " + o.Serial + " " + in.Version}
		if err = tx.Create(&event).Error; err != nil {
			return err
		}
		r = tx.Model(&o).Updates(map[string]any{"state": state, "certificate_id": certID, "reconciled": true})
		if r.Error != nil || r.RowsAffected != 1 {
			return errConflict
		}
		return nil
	})
	if err != nil {
		c.JSON(409, gin.H{"error": "Cannot confirm this repair. Refresh Operations and verify the evidence."})
		return
	}
	c.Status(204)
}

func trustedTarget(tx *gorm.DB, cert *db.Certificate, pin string) bool {
	if pin == "" {
		return false
	}
	var settings db.CASettings
	if tx.Limit(1).Find(&settings).Error != nil {
		return false
	}
	serial, err := (&db.Database{DB: tx}).RevocationSerial(cert)
	if err == nil && db.CheckSerial(tx, serial, cert.ID, "") != nil {
		return false
	}
	if settings.RootFingerprint != "" {
		return db.RootID(settings.RootFingerprint) == pin
	}
	return err == nil && bound(tx, pin) && targetEvidence(tx, cert, serial, pin).Leaf != ""
}

func applyRepair(tx *gorm.DB, o db.Operation, p proof, evidence string, write bool) (string, string, error) {
	var key db.OperationKey
	if tx.Where("scope=? AND key=? AND operation_id=?", o.Scope, o.OriginalKey, o.ID).Take(&key).Error != nil || key.Request == "" || key.Request != p.Request {
		return "", "", errConflict
	}
	except := ""
	if o.Kind == "revoke" {
		except = o.TargetID
	}
	if db.CheckSerial(tx, o.Serial, except, o.ID) != nil {
		return "", "", errConflict
	}
	if o.Kind == "revoke" {
		var cert db.Certificate
		if evidence != "confirmed_revocation" || o.RevokeGuard == nil || *o.RevokeGuard != digest(p.Authority, o.Serial) || tx.First(&cert, "id=?", o.TargetID).Error != nil || targetEvidence(tx, &cert, o.Serial, p.Authority) != p.Identity {
			return "", "", errConflict
		}
		if cert.Status != "active" {
			return "", "", errConflict
		}
		if !write {
			return "", "", nil
		}
		r := tx.Model(&cert).Where("status='active'").Update("status", "revoked")
		if r.Error != nil || r.RowsAffected != 1 {
			return "", "", errConflict
		}
		return cert.ID, "completed", nil
	}
	if evidence != "verified_leaf" {
		return "", "", errConflict
	}
	if o.Kind == "renew" {
		var prev db.Certificate
		if tx.First(&prev, "id=?", o.PreviousID).Error != nil {
			return "", "", errConflict
		}
		current, err := (&db.Database{DB: tx}).RevocationSerial(&prev)
		if err != nil || current != o.PreviousSerial || !trustedTarget(tx, &prev, p.Authority) {
			return "", "", errConflict
		}
	}
	if !write {
		return "", "", nil
	}
	cert := db.Certificate{ID: uuid.NewString(), Serial: o.Serial, SerialFormat: "decimal", CN: p.CN, SANs: p.SANs, KeyStrategy: p.KeyStrategy, KeyType: p.KeyType, OwnerUser: p.Owner, RequestedValidityDays: p.Days, NotAfter: p.Expires, CreatedAt: o.CreatedAt, StorageRef: "ephemeral", Status: "active"}
	state := "completed"
	if o.Kind != "csr" {
		cert.KeyDelivery = "failed"
		state = "delivery_failed"
	}
	return cert.ID, state, tx.Create(&cert).Error
}

func serialConflict(tx *gorm.DB, o db.Operation) bool {
	if o.Serial == "" || o.State == "unknown" || o.State == "started" || o.State == "rejected" {
		return false
	}
	target := o.CertificateID
	if o.Kind == "revoke" {
		target = o.TargetID
	}
	if target == "" {
		return db.CheckSerial(tx, o.Serial, "", o.ID) != nil
	}
	return db.CheckJournalSerial(tx, o.Serial, target, o.ID) != nil
}
