package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"step-ca-webui/internal/db"
	"step-ca-webui/internal/step"
)

const keyHeader = "Idempotency-Key"
const sessionHeader = "X-Step-Session"
const outcomeHeader = "X-Step-Operation"

var keyPattern = regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$")

func digest(values ...any) string {
	data, err := json.Marshal(values)
	if err != nil {
		panic("invalid fingerprint input")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func accountScope(ca string, user *db.AdminUser) string {
	return digest(ca, user.ID, user.CreatedAt.UTC(), user.AuthSource, user.OIDCIssuer, user.OIDCSubject)
}
func (h *Handlers) operationContext(c *gin.Context) (string, string) {
	user, ok := CurrentAdmin(c)
	if !ok || user.Role != db.RoleAdmin || h.stepClient == nil {
		return "", ""
	}
	ca := db.RootID(h.stepClient.CARootFingerprint)
	scope := accountScope(ca, user)
	// A public session marker, never the session credential or its stored digest.
	return scope, digest("operation-session", scope, c.GetUint("sessionID"))
}

func (h *Handlers) operationKey(c *gin.Context) (db.OperationKey, bool) {
	c.Header("Cache-Control", "no-store")
	scope, session := h.operationContext(c)
	key := c.GetHeader(keyHeader)
	values := c.Request.Header.Values(keyHeader)
	if len(values) == 0 && c.Request.Method == http.MethodPost {
		return db.OperationKey{Scope: scope}, true
	}
	if len(values) != 1 || !keyPattern.MatchString(key) {
		c.JSON(400, gin.H{"error": "Invalid Idempotency-Key"})
		return db.OperationKey{}, false
	}
	markers := c.Request.Header.Values(sessionHeader)
	if scope == "" || ((strings.HasPrefix(key, "ui.") || len(markers) > 0) && (len(markers) != 1 || markers[0] != session)) {
		c.JSON(403, gin.H{"error": "Session changed. Reload the form."})
		return db.OperationKey{}, false
	}
	return db.OperationKey{Scope: scope, Key: key}, true
}

func (h *Handlers) OperationStatus(c *gin.Context) {
	if k, ok := h.operationKey(c); ok {
		h.replay(c, k, true)
	}
}

func operationUnavailable(c *gin.Context) {
	c.Header(outcomeHeader, "unknown")
	c.JSON(503, gin.H{"error": "Cannot verify operation. Check status."})
}

func (h *Handlers) replay(c *gin.Context, k db.OperationKey, required bool) bool {
	if k.Key == "" {
		return false
	}
	stored, op, err := h.db.LookupOperation(k.Scope, k.Key)
	if errors.Is(err, gorm.ErrRecordNotFound) && !required {
		return false
	}
	c.Set("skipOperationAudit", true)
	c.Header(outcomeHeader, "unknown")
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		c.JSON(404, gin.H{"error": "Operation not found"})
	case err != nil:
		operationUnavailable(c)
	case k.Request != "" && stored.Request != k.Request:
		c.JSON(409, gin.H{"code": "key_conflict", "error": "This key belongs to a different request."})
	default:
		status := 200
		if op.State == "started" {
			op.State = "unknown"
			if _, active := h.running.Load(op.ID); active {
				op.State = "processing"
				status = 202
			}
		}
		c.Header(outcomeHeader, op.State)
		c.JSON(status, gin.H{"operation": gin.H{"key": op.OriginalKey, "kind": op.Kind, "state": op.State, "serial": op.Serial, "certificate_id": op.CertificateID, "serial_conflict": serialConflict(h.db.DB, op), "reconciled": op.Reconciled, "updated_at": op.UpdatedAt}})
	}
	return true
}

func (h *Handlers) reserve(c *gin.Context, k db.OperationKey, kind, intent string, source *db.Certificate) (string, context.Context, func()) {
	if k.Scope == "" || h.db == nil {
		reason := "ca_issue"
		if kind == "csr" {
			reason = "ca_sign"
		}
		signingFailure(c, errors.New("missing account"), reason)
		return "", nil, nil
	}
	if source != nil && !trustedTarget(h.db.DB, source, db.RootID(h.stepClient.CARootFingerprint)) {
		c.Header(outcomeHeader, "rejected")
		c.JSON(409, gin.H{"error": "Cannot verify this record against the configured CA or uniquely identify its serial. Check with the original CA administrator."})
		return "", nil, nil
	}
	effectiveIntent := intent
	if k.Key == "" {
		// Legacy clients cannot correlate separate submissions.
		if k.Request == "" {
			k.Request = intent
		}
		k.Key = uuid.NewString()
		if kind != "revoke" {
			intent = digest("legacy", k.Key)
		}
	}
	k.OperationID = uuid.NewString()
	op := db.Operation{IntentVersion: 1, ID: k.OperationID, OriginalKey: k.Key, Scope: k.Scope, Kind: kind, Intent: intent, State: "started"}
	c.Header(outcomeHeader, "unknown")
	if kind == "renew" {
		op.PreviousID = source.ID
		op.PreviousSerial, _ = h.db.RevocationSerial(source)
	} else if kind == "revoke" {
		op.TargetID = source.ID
		op.Serial, _ = h.db.RevocationSerial(source)
		if op.Serial == "" {
			operationUnavailable(c)
			return "", nil, nil
		}
		guard := digest(db.RootID(h.stepClient.CARootFingerprint), op.Serial)
		op.RevokeGuard = &guard
	}
	unlock, lockErr := h.db.WorkLock(false)
	if lockErr != nil {
		operationUnavailable(c)
		return "", nil, nil
	}
	h.running.Store(op.ID, true)
	ctx := c.Request.Context()
	var release func()
	var rootErr error
	won, err := h.db.ReserveOperation(k, op, h.stepClient.CARootFingerprint, func() error {
		ctx, release, rootErr = h.stepClient.PrepareRoot(ctx)
		return rootErr
	})
	cleanup := func() {
		h.running.Delete(op.ID)
		unlock()
		if release != nil {
			release()
		}
	}
	if !won {
		cleanup()
		if kind == "revoke" && rootErr != nil {
			c.Header(outcomeHeader, "rejected")
			c.Set("certificateFailureReason", "ca_revoke")
			c.JSON(stepErrorStatus(rootErr, 502), gin.H{"serial": op.Serial, "error": "Revocation did not start. Verify CA configuration before a new request."})
		} else if kind == "revoke" {
			c.Set("skipOperationAudit", true)
			c.JSON(409, gin.H{"error": "Revocation blocked. Check Operations and verify with the CA. Do not retry."})
		} else if rootErr != nil {
			c.Header(outcomeHeader, "rejected")
			reason := "ca_issue"
			if kind == "csr" {
				reason = "ca_sign"
			}
			signingFailure(c, rootErr, reason)
		} else if errors.Is(err, db.ErrLegacyIP) {
			c.JSON(409, gin.H{"code": "unknown", "error": "An older unresolved request may match this IP address. Check Operations and verify with the CA. Do not retry."})
		} else if errors.Is(err, db.ErrAuthority) {
			c.Header(outcomeHeader, "rejected")
			c.JSON(503, gin.H{"error": db.ErrAuthority.Error()})
		} else if err != nil {
			operationUnavailable(c)
		} else {
			h.replay(c, k, true)
		}
		return "", nil, nil
	}
	c.Set("reserved", op)
	c.Set("effectiveIntent", effectiveIntent)
	c.Set("requestDigest", k.Request)
	return op.ID, ctx, cleanup
}

func (h *Handlers) signed(c *gin.Context, id string, bundle *step.CertBundle, err error, reason string, meta db.Certificate) bool {
	var invalid *step.UnverifiedLeaf
	if errors.As(err, &invalid) {
		_ = h.db.RecordSigning(id, "unknown", invalid.Serial)
		c.Header(outcomeHeader, "unknown")
		c.Set("certificateFailureReason", reason)
		c.JSON(502, gin.H{"code": "unknown", "serial": invalid.Serial, "error": "Unverified certificate. Check Operations and verify with the CA. Do not retry or revoke by this number."})
		return false
	}
	if bundle == nil {
		state := "rejected"
		var uncertain *step.UnconfirmedSigning
		if errors.As(err, &uncertain) {
			state = "unknown"
		}
		if h.db.RecordSigning(id, state, "") == nil {
			c.Header(outcomeHeader, state)
		}
		if state == "unknown" && c.GetHeader(keyHeader) != "" {
			// A CLI diagnostic alone is not a confirmed refusal.
			c.Set("certificateFailureReason", reason)
			c.JSON(stepErrorStatus(err, http.StatusInternalServerError), gin.H{
				"code": "unknown", "error": "Signing outcome unknown. Check status and verify with the CA.",
			})
			return false
		}
		signingFailure(c, err, reason)
		return false
	}
	c.Set("missingKey", meta.KeyStrategy == "server" && len(bundle.KeyPEM) == 0)
	meta.Serial = bundle.Serial
	meta.NotAfter = bundle.NotAfter
	meta.OwnerUser = administratorName(c)
	if h.confirm(c, meta, bundle.Evidence) != nil {
		inventoryFailure(c, bundle.Serial, nil)
		return false
	}
	return true
}

func inventoryFailure(c *gin.Context, serial string, err error) {
	if errors.Is(err, db.ErrSerialConflict) {
		c.JSON(500, gin.H{"code": "inventory_failed", "serial": serial, "serial_conflict": true, "error": "Serial conflict. Do not retry or revoke by serial. Ask the CA administrator to verify the certificates and keys."})
		return
	}
	c.JSON(500, gin.H{"code": "inventory_failed", "serial": serial,
		"error": "The CA issued the certificate, but Step UI could not save it in Inventory. Check Inventory → Operations and verify this serial with the CA. Do not retry."})
}

func issueIntent(r IssueRequest, previous string) string {
	r.SANs = slices.Clone(r.SANs)
	for i, name := range r.SANs {
		r.SANs[i] = step.CanonicalSAN(name)
	}
	return rawIssueIntent(r, previous)
}

// Keep S03's exact request comparison for an already allocated key.
func rawIssueIntent(r IssueRequest, previous string) string {
	names := slices.Clone(r.SANs)
	slices.Sort(names)
	return digest("issue", previous, r.CN, append([]string{}, slices.Compact(names)...), r.NotAfterDays, r.KeyType)
}
