package api

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"step-ca-webui/internal/db"
)

// Keep the existing action names for committed events. Only these fixed codes
// may cross the boundary from the historical free-text details column.
var failureReasons = map[string]string{
	"invalid_request": "Invalid request parameters",
	"invalid_csr":     "Invalid certificate signing request",
	"validity":        "Requested validity exceeds CA policy",
	"not_found":       "Certificate not found",
	"ineligible":      "Certificate is not eligible for this operation",
	"serial":          "Missing or invalid certificate serial",
	"ca_error":        "CA operation failed", // Historical entries.
	"ca_issue":        "Failed to issue certificate",
	"ca_sign":         "Failed to sign CSR",
	"ca_revoke":       "CA revocation failed",
	"inventory":       "Could not read or update inventory",
	"timeout":         "Operation timed out",
	"canceled":        "Operation canceled",
}

// Only reference a resolved inventory record. A URL parameter may contain
// arbitrary data and a database failure is different from a missing record.
func (h *Handlers) certificateForOperation(c *gin.Context) *db.Certificate {
	cert, err := h.db.GetCertificate(c.Param("id"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
		return nil
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not read certificate"})
		return nil
	}
	c.Set("auditCertificateID", cert.ID)
	return cert
}

// Called on return from an authenticated operation, after any transaction has
// finished. A failed attempt must never notify certificate event observers.
func (h *Handlers) auditCertificateFailure(c *gin.Context, action string) {
	status := c.Writer.Status()
	if status < 400 || c.GetBool("skipOperationAudit") || c.GetBool("certificateAuditRecorded") {
		return
	}
	user, ok := CurrentAdmin(c)
	if !ok || user.Role != db.RoleAdmin {
		return
	}
	reason := certificateFailureReason(status, c.GetString("certificateFailureReason"))
	if err := h.db.LogAuditEvent(&db.AuditEvent{
		Who: user.Username, Action: action, Timestamp: time.Now().UTC(),
		CertID: c.GetString("auditCertificateID"), Details: reason,
	}); err != nil {
		log.Printf("Could not record certificate audit event %s", action)
	}
}

func certificateFailureReason(status int, reason string) string {
	switch status {
	case http.StatusGatewayTimeout:
		return "timeout"
	case http.StatusRequestTimeout:
		return "canceled"
	}
	if _, ok := failureReasons[reason]; ok {
		return reason
	}
	switch status {
	case http.StatusBadRequest:
		return "invalid_request"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "ineligible"
	case http.StatusBadGateway:
		return "ca_error"
	default:
		return "inventory"
	}
}

// Legacy actions and expiry alerts with mixed results may have no reliable
// outcome. Only mark an event successful if its action is known to commit.
var auditActions = map[string]struct{ operation, result string }{
	"oidc.verification_unavailable": {"session", "failure"},
	"oidc.verification_recovered":   {"session", "success"},
	"oidc.role_changed":             {"session", "success"},
	"oidc.session_ended":            {"session", "success"},
	"reconciled":                    {"reconcile", "success"},
	"issued":                        {"issue", "success"},
	"issue_failed":                  {"issue", "failure"},
	"signed_csr":                    {"sign", "success"},
	"sign_failed":                   {"sign", "failure"},
	"renewed":                       {"renew", "success"},
	"renew_failed":                  {"renew", "failure"},
	"revoked":                       {"revoke", "success"},
	"revoke_failed":                 {"revoke", "failure"},
	"delivery_failed":               {"delivery", "failure"},
	"metadata_updated":              {"metadata", "success"},
	"archived":                      {"archive", "success"},
	"restored":                      {"restore", "success"},
	"admin.create":                  {"account", "success"},
	"admin.password_reset":          {"account", "success"},
	"account.create":                {"account", "success"},
	"account.update":                {"account", "success"},
	"account.delete":                {"account", "success"},
	"account.password_change":       {"account", "success"},
	"admin.login":                   {"session", "success"},
	"admin.logout":                  {"session", "success"},
	"oidc.login":                    {"session", "success"},
	"oidc.access_revoked":           {"session", "success"},
	"oidc.groups_unconfirmed":       {"session", "success"},
	"oidc.sessions_revoked":         {"session", "success"},
	"sso_settings_changed":          {"settings", "success"},
	"alerts_settings_changed":       {"settings", "success"},
	"ui_tls_validity_updated":       {"settings", "success"},
	"expiry_alert":                  {"alert", "recorded"},
}

var ssoReasons = map[string]string{
	"user_logout":         "User signed out of Step UI",
	"account_removed":     "Administrator removed the Step UI account",
	"grant_rejected":      "Provider rejected this session’s refresh grant",
	"grant_unreadable":    "Stored grant could not be verified",
	"unverified_identity": "Could not confirm the same provider identity",
	"admin_request":       "Administrator requested sign-out",
	"no_allowed_group":    "No allowed group remains",
	"groups_missing":      "Group membership missing",
	"groups_invalid":      "Invalid group data",
	"downgrade":           "Administrator changed to viewer",
	"downgrade_continued": "Administrator changed to viewer. One session continued as viewer.",
	"access_restored":     "Access restored on sign-in",
	"new_role":            "New role requires a fresh sign-in",
}

type auditEntry struct {
	TargetUsername string    `json:"target_username,omitempty"`
	SessionsEnded  *int64    `json:"sessions_ended,omitempty"`
	TargetUserID   uint64    `json:"target_user_id,omitempty"`
	ID             uint      `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	Who            string    `json:"who"`
	Action         string    `json:"action"`
	Result         string    `json:"result"`
	CertID         string    `json:"cert_id,omitempty"`
	Reason         string    `json:"reason,omitempty"`
}

func publicAuditEntry(event db.AuditEvent) auditEntry {
	entry := auditEntry{
		ID: event.ID, Timestamp: event.Timestamp.UTC(), Who: event.Who, CertID: event.CertID,
		Action: event.Action, Result: auditActions[event.Action].result,
	}
	if event.Action == "oidc.sessions_revoked" && event.TargetUserID == 0 {
		if id, err := strconv.ParseUint(event.Details, 10, 32); err == nil {
			entry.TargetUserID = id
		}
	}
	switch entry.Result {
	case "":
		entry.Action, entry.Result = "other", "recorded"
	case "failure":
		if entry.Action == "delivery_failed" {
			entry.Reason = deliveryFailureReason(event.Details)
		} else {
			entry.Reason = failureReasons[event.Details]
		}
	}
	switch event.Action {
	case "reconciled":
		reason, _, _ := strings.Cut(event.Details, " ")
		entry.Reason = map[string]string{"storage_failure": "Administrator reported a storage failure", "audit_failure": "Administrator reported an audit failure", "interrupted_write": "Administrator reported an interrupted write"}[reason]
	case "admin.logout", "oidc.sessions_revoked", "oidc.access_revoked", "oidc.groups_unconfirmed", "oidc.session_ended", "oidc.role_changed":
		if event.TargetUserID != 0 {
			entry.TargetUserID = uint64(event.TargetUserID)
			entry.TargetUsername = event.TargetUsername
			entry.SessionsEnded = event.SessionsEnded
			entry.Reason = ssoReasons[event.SSOReason]
		}
	case "oidc.verification_unavailable":
		entry.Reason = "Repeated provider failures for at least one minute"
	case "oidc.verification_recovered":
		entry.Reason = "Provider verification succeeded"
	}
	return entry
}

// Only translate known stages. Never return the stored serial, previous ID
// or free-form diagnostics from older versions.
func deliveryFailureReason(details string) string {
	_, stage, _ := strings.Cut(details, ", stage: ")
	stage, _, _ = strings.Cut(stage, ", previous certificate ID: ")
	switch stage {
	case "key_read":
		return "Could not read a matching private key"
	case "pfx_create":
		return "Could not create PFX"
	case "zip_pack":
		return "Could not package ZIP"
	default:
		return "Certificate delivery failed"
	}
}

func filterAudit(query *gorm.DB, action, result string) (*gorm.DB, bool) {
	var actions, successes, failures []string
	for name, info := range auditActions {
		if action == info.operation || action == name {
			actions = append(actions, name)
		}
		switch info.result {
		case "success":
			successes = append(successes, name)
		case "failure":
			failures = append(failures, name)
		}
	}
	if action != "" {
		if len(actions) == 0 {
			return nil, false
		}
		query = query.Where("action IN ?", actions)
	}
	switch result {
	case "":
		return query, true
	case "success":
		return query.Where("action IN ?", successes), true
	case "failure":
		return query.Where("action IN ?", failures), true
	case "recorded":
		return query.Where("action IS NULL OR action NOT IN ?", append(successes, failures...)), true
	default:
		return nil, false
	}
}

func (h *Handlers) ListAuditEvents(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	limit, limitErr := strconv.Atoi(c.DefaultQuery("limit", "25"))
	offset, offsetErr := strconv.ParseInt(c.DefaultQuery("offset", "0"), 10, 32)
	search := strings.TrimSpace(c.Query("q"))
	query, ok := filterAudit(h.db.DB.WithContext(c.Request.Context()), c.Query("action"), c.Query("result"))
	if !ok || limitErr != nil || limit < 1 || limit > 100 || offsetErr != nil || offset < 0 || utf8.RuneCountInString(search) > 128 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid audit filters or page"})
		return
	}
	if search != "" {
		query = query.Where("instr(lower(who), lower(?)) > 0 OR instr(lower(cert_id), lower(?)) > 0 OR instr(lower(target_username), lower(?)) > 0", search, search, search)
	}
	// Older timestamps include local offsets. Break ties deterministically.
	var events []db.AuditEvent
	if err := query.Order("julianday(timestamp) DESC, id DESC").Offset(int(offset)).Limit(limit + 1).Find(&events).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not load audit events"})
		return
	}
	entries := make([]auditEntry, 0, limit)
	for _, event := range events[:min(limit, len(events))] {
		entries = append(entries, publicAuditEntry(event))
	}
	c.JSON(http.StatusOK, gin.H{"events": entries, "has_more": len(events) > limit})
}
