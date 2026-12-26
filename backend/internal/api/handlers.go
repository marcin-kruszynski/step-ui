package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"step-ca-webui/internal/db"
	"step-ca-webui/internal/step"
	"step-ca-webui/internal/uitls"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
)

// Authority isolates operations with external side effects from local packaging.
type Authority interface {
	IssueCertificate(context.Context, string, []string, int, string) (*step.CertBundle, error)
	SignCSR(context.Context, string, int) (*step.CertBundle, error)
	RevokeCertificate(context.Context, string) error
}

type Handlers struct {
	issuer           issuerHealth
	authority        Authority
	running          sync.Map
	checks           oidcChecks
	oidcMu           sync.Mutex
	firstDenials     map[oidcIdentity]time.Time
	terminal         *terminalDownloads
	sso              *SSOManager
	uiTLS            *uitls.Manager
	plainHTTPSession bool
	db               *db.Database
	stepClient       *step.StepClient
}

func NewHandlers(database *db.Database, stepClient *step.StepClient) *Handlers {
	return &Handlers{
		db:         database,
		stepClient: stepClient,
		authority:  stepClient,
	}
}

type IssueRequest struct {
	TerminalDownload  bool     `json:"terminal_download"`
	CN                string   `json:"cn"` // checked by cleanCommonName
	SANs              []string `json:"sans"`
	NotAfterDays      int      `json:"not_after_days" binding:"gte=0,lte=106751"`
	KeyType           string   `json:"key_type"`
	Format            string   `json:"format"` // pem, pfx
	PFXPassword       string   `json:"pfx_password,omitempty"`
	RetainCertificate bool     `json:"retain_certificate"`
}

type SignCSRRequest struct {
	CSRPEM            string `json:"csr_pem" binding:"required"`
	NotAfterDays      int    `json:"not_after_days" binding:"gte=0,lte=106751"`
	RetainCertificate bool   `json:"retain_certificate"`
}

type CertResponse struct {
	RequestedValidityDays  int        `json:"requested_validity_days"`
	ID                     string     `json:"id"`
	CN                     string     `json:"cn"`
	SANs                   []string   `json:"sans"`
	NotAfter               time.Time  `json:"not_after"`
	Status                 string     `json:"status"`
	Owner                  string     `json:"owner"`
	KeyStrategy            string     `json:"key_strategy"`
	KeyType                string     `json:"key_type"`
	KeyDelivery            string     `json:"key_delivery,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
	Serial                 string     `json:"serial"`
	ArchivedAt             *time.Time `json:"archived_at"`
	HasRetainedCertificate bool       `json:"has_retained_certificate"`
	HasRetainedChain       bool       `json:"has_retained_chain"`
}

func certificateResponse(cert db.Certificate, availability db.ArtifactAvailability) CertResponse {
	var sans []string
	json.Unmarshal([]byte(cert.SANs), &sans)

	return CertResponse{
		ID:                     cert.ID,
		CN:                     cert.CN,
		SANs:                   sans,
		RequestedValidityDays:  cert.RequestedValidityDays,
		NotAfter:               cert.NotAfter,
		Status:                 cert.EffectiveStatus(time.Now()),
		Owner:                  cert.OwnerUser,
		KeyStrategy:            cert.KeyStrategy,
		KeyType:                cert.KeyType,
		KeyDelivery:            cert.KeyDelivery,
		CreatedAt:              cert.CreatedAt,
		UpdatedAt:              cert.UpdatedAt,
		Serial:                 cert.Serial,
		ArchivedAt:             cert.ArchivedAt,
		HasRetainedCertificate: availability.HasCertificate,
		HasRetainedChain:       availability.HasChain,
	}
}

type DownloadResponse struct {
	Data     []byte `json:"data"`
	Filename string `json:"filename"`
	MimeType string `json:"mime_type"`
}

func (h *Handlers) validDuration(c *gin.Context, days int) bool {
	max := h.stepClient.MaxDuration
	if max > 0 && days > int(max/(24*time.Hour)) {
		c.Set("certificateFailureReason", "validity")
		limit := step.FormatValidity(max)
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Requested %d days. The CA allows up to %s. Choose CA default or a shorter validity period.", days, limit)})
		return false
	}
	return true
}

func stepErrorStatus(err error, fallback int) int {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout
	case errors.Is(err, context.Canceled):
		return http.StatusRequestTimeout
	default:
		return fallback
	}
}

func stepInterrupted(c *gin.Context, err error) bool {
	status := stepErrorStatus(err, 0)
	if status == 0 {
		return false
	}
	c.JSON(status, gin.H{"error": failureReasons[certificateFailureReason(status, "")]})
	return true
}

func signingFailure(c *gin.Context, err error, reason string) {
	if stepInterrupted(c, err) {
		return
	}
	var input step.CSRInputError
	if errors.As(err, &input) {
		c.Set("certificateFailureReason", "invalid_csr")
		c.JSON(http.StatusBadRequest, gin.H{"error": input.Error()})
		return
	}
	var denied *step.ValidityError
	if errors.As(err, &denied) {
		c.Set("certificateFailureReason", "validity")
		c.JSON(http.StatusBadRequest, gin.H{"error": denied.Error()})
		return
	}
	c.Set("certificateFailureReason", reason)
	c.JSON(http.StatusInternalServerError, gin.H{"error": failureReasons[reason]})
}

// IssueCertificate issues a new certificate
func (h *Handlers) IssueCertificate(c *gin.Context) {
	defer h.auditCertificateFailure(c, "issue_failed")
	k, ok := h.operationKey(c)
	if !ok {
		return
	}
	c.Header(outcomeHeader, "rejected")
	var req IssueRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "Invalid certificate parameters"})
		return
	}

	cn, err := cleanCommonName(req.CN)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.CN = cn

	if req.Format == "" {
		req.Format = "pem"
	}
	if req.KeyType == "" {
		req.KeyType = step.DefaultKeyType
	}
	k.Request = digest(rawIssueIntent(req, ""), req.Format, req.RetainCertificate, req.TerminalDownload)
	if h.replay(c, k, false) {
		return
	}
	h.issueCertificate(c, req, nil, k)
}

func (h *Handlers) issueCertificate(c *gin.Context, req IssueRequest, source *db.Certificate, k db.OperationKey) {
	renewedFrom := ""
	if source != nil {
		renewedFrom = source.ID
	}

	if req.Format != "" && req.Format != "pem" && req.Format != "pfx" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Choose PEM or PFX"})
		return
	}
	if req.Format == "pfx" {
		// step trims trailing whitespace from password files and encodes PKCS#12 passwords as UCS-2.
		password := req.PFXPassword
		if password == "" || strings.ContainsAny(password, "\r\n\x00") || strings.TrimRightFunc(password, unicode.IsSpace) != password {
			c.JSON(http.StatusBadRequest, gin.H{"error": "PFX requires a nonempty, single-line password without trailing whitespace"})
			return
		}
		for _, r := range password {
			if r > 0xffff {
				c.JSON(http.StatusBadRequest, gin.H{"error": "PFX passwords cannot contain characters above U+FFFF, such as most emoji"})
				return
			}
		}
	}
	if req.KeyType == "" {
		req.KeyType = step.DefaultKeyType
	} else if !step.SupportedKeyType(req.KeyType) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported certificate key type"})
		return
	}

	if !h.validDuration(c, req.NotAfterDays) {
		return
	}
	kind := "issue"
	if renewedFrom != "" {
		kind = "renew"
	}
	for _, name := range req.SANs {
		if net.ParseIP(name) != nil {
			if k.Key != "" {
				k.LegacyIPIntent = rawIssueIntent(req, renewedFrom)
			}
			break
		}
	}
	id, signCtx, release := h.reserve(c, k, kind, issueIntent(req, renewedFrom), source)
	if id == "" {
		return
	}
	defer release()
	// A parsed leaf means issuance succeeded, even if step could not provide the key.
	ctx := c.Request.Context()
	bundle, deliveryErr := h.authority.IssueCertificate(signCtx, req.CN, req.SANs, req.NotAfterDays, req.KeyType)
	names, _ := json.Marshal(req.SANs)
	if !h.signed(c, id, bundle, deliveryErr, "ca_issue", db.Certificate{CN: req.CN, SANs: string(names), RequestedValidityDays: req.NotAfterDays, KeyType: req.KeyType, KeyStrategy: "server"}) {
		return
	}

	c.Header("Cache-Control", "no-store")
	var downloadData []byte
	if deliveryErr == nil {
		downloadData, deliveryErr = h.stepClient.CreateDownloadBundle(ctx, bundle, req.Format, req.PFXPassword)
	}

	// Generate unique ID for the certificate
	certID := uuid.New().String()

	// Store certificate metadata in database
	sansJSON, _ := json.Marshal(req.SANs)
	cert := &db.Certificate{
		ID:                    certID,
		CN:                    req.CN,
		SANs:                  string(sansJSON),
		Serial:                bundle.Serial,
		SerialFormat:          "decimal",
		RequestedValidityDays: req.NotAfterDays,
		NotAfter:              bundle.NotAfter,
		Status:                "active",
		KeyStrategy:           "server",
		KeyType:               req.KeyType,
		StorageRef:            "ephemeral",
		OwnerUser:             administratorName(c),
		CreatedAt:             time.Now(),
		UpdatedAt:             time.Now(),
	}

	var artifact *db.CertificateArtifact
	if req.RetainCertificate {
		artifact = &db.CertificateArtifact{
			CertificateID: certID,
			CertPEM:       string(bundle.CertPEM),
			ChainPEM:      string(bundle.ChainPEM),
		}
	}

	// Commit the CA result even if the request ended during packaging.
	if deliveryErr == nil {
		deliveryErr = ctx.Err()
	}
	var action, details string
	if deliveryErr != nil {
		cert.KeyDelivery = "failed"
		action = "delivery_failed"
		details = "Private key bundle unavailable for serial " + cert.Serial + ", stage: " + step.DeliveryStage(deliveryErr)
		if renewedFrom != "" {
			details += ", previous certificate ID: " + renewedFrom
		}
	} else {
		cert.KeyDelivery = "prepared"
		action = "issued"
		if renewedFrom != "" {
			action = "renewed"
			details = "Previous certificate ID: " + renewedFrom
		}
	}
	auditEvent := &db.AuditEvent{
		CertID:    certID,
		Who:       cert.OwnerUser,
		Action:    action,
		Details:   details,
		Timestamp: time.Now(),
	}
	if err := h.db.CommitOperation(id, cert, artifact, auditEvent); err != nil {
		inventoryFailure(c, cert.Serial, err)
		return
	}

	// The transaction recorded the outcome, including any delivery failure.
	c.Header(outcomeHeader, "completed")
	c.Set("certificateAuditRecorded", true)
	response := certificateResponse(*cert, db.ArtifactAvailability{
		HasCertificate: artifact != nil,
		HasChain:       artifact != nil && artifact.ChainPEM != "",
	})
	if deliveryErr != nil {
		c.Header(outcomeHeader, "delivery_failed")
		c.JSON(stepErrorStatus(deliveryErr, http.StatusInternalServerError), gin.H{
			"code":        "delivery_failed",
			"certificate": response,
			"error":       "The CA issued the certificate, but Step UI could not prepare the private key bundle. Revoke this serial in Inventory before trying again.",
		})
		return
	}

	if stepInterrupted(c, ctx.Err()) {
		return
	}
	download := gin.H{
		"data":      downloadData,
		"filename":  fmt.Sprintf("%s-cert-bundle.zip", req.CN),
		"mime_type": "application/zip",
	}
	if req.TerminalDownload && h.terminal != nil {
		ticket, err := h.terminal.offer(downloadData)
		if err != nil {
			// Issuance succeeded. Always deliver the original browser copy.
			log.Print("Terminal download unavailable")
		} else {
			download["terminal"] = ticket
		}
	}
	h.db.DB.Model(&db.Operation{}).Where("id=? AND state='completed'", id).Update("response_attempted", true)
	c.JSON(http.StatusOK, gin.H{"certificate": response, "download": download})
}

// SignCSR signs a certificate signing request
func (h *Handlers) SignCSR(c *gin.Context) {
	defer h.auditCertificateFailure(c, "sign_failed")
	k, ok := h.operationKey(c)
	if !ok {
		return
	}
	c.Header(outcomeHeader, "rejected")
	var req SignCSRRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "Invalid CSR parameters"})
		return
	}

	csr, err := step.ParseCSR(req.CSRPEM)
	if err != nil {
		signingFailure(c, err, "ca_sign")
		return
	}
	intent := digest("csr", csr.Raw, req.NotAfterDays)
	k.Request = digest(intent, req.RetainCertificate)
	if h.replay(c, k, false) {
		return
	}
	if !h.validDuration(c, req.NotAfterDays) {
		return
	}
	id, signCtx, release := h.reserve(c, k, "csr", intent, nil)
	if id == "" {
		return
	}
	defer release()
	// Sign CSR using step CLI
	bundle, err := h.authority.SignCSR(signCtx, req.CSRPEM, req.NotAfterDays)
	meta := db.Certificate{KeyStrategy: "csr", RequestedValidityDays: req.NotAfterDays}
	if bundle != nil {
		names, _ := json.Marshal(bundle.SANs)
		meta.CN = bundle.CN
		meta.SANs = string(names)
	}
	if !h.signed(c, id, bundle, err, "ca_sign", meta) {
		return
	}

	// Generate unique ID for the certificate
	certID := uuid.New().String()

	// Identity metadata is parsed and signature-validated from the CSR by StepClient.
	cn := bundle.CN
	sans := bundle.SANs

	// Store certificate metadata in database
	sansJSON, _ := json.Marshal(sans)
	cert := &db.Certificate{
		ID:                    certID,
		CN:                    cn,
		SANs:                  string(sansJSON),
		Serial:                bundle.Serial,
		SerialFormat:          "decimal",
		RequestedValidityDays: req.NotAfterDays,
		NotAfter:              bundle.NotAfter,
		Status:                "active",
		KeyStrategy:           "csr",
		StorageRef:            "ephemeral",
		OwnerUser:             administratorName(c),
		CreatedAt:             time.Now(),
		UpdatedAt:             time.Now(),
	}

	var artifact *db.CertificateArtifact
	if req.RetainCertificate {
		artifact = &db.CertificateArtifact{
			CertificateID: certID,
			CertPEM:       string(bundle.CertPEM),
			ChainPEM:      string(bundle.ChainPEM),
		}
	}

	// Log audit event
	auditEvent := &db.AuditEvent{
		CertID:    certID,
		Who:       cert.OwnerUser,
		Action:    "signed_csr",
		Timestamp: time.Now(),
	}
	if err := h.db.CommitOperation(id, cert, artifact, auditEvent); err != nil {
		inventoryFailure(c, cert.Serial, err)
		return
	}

	c.Header(outcomeHeader, "completed")
	c.Set("certificateAuditRecorded", true)
	if stepInterrupted(c, c.Request.Context().Err()) {
		return
	}

	// Return certificate info
	response := CertResponse{
		Serial:                cert.Serial,
		ID:                    certID,
		CN:                    cn,
		SANs:                  sans,
		RequestedValidityDays: req.NotAfterDays,
		NotAfter:              bundle.NotAfter,
		Status:                "active",
		Owner:                 cert.OwnerUser,
		KeyStrategy:           "csr",
		CreatedAt:             cert.CreatedAt,
		UpdatedAt:             cert.UpdatedAt,
	}

	c.JSON(http.StatusOK, gin.H{
		"certificate": response,
		"cert_pem":    string(bundle.CertPEM),
		"chain_pem":   string(bundle.ChainPEM),
	})
}

// RenewCertificate renews a certificate
func (h *Handlers) RenewCertificate(c *gin.Context) {
	defer h.auditCertificateFailure(c, "renew_failed")
	k, ok := h.operationKey(c)
	if !ok {
		return
	}
	c.Header(outcomeHeader, "rejected")
	if k.Key != "" {
		// Compare the supplied overrides before reading mutable predecessor defaults.
		body, err := io.ReadAll(c.Request.Body)
		var overrides struct {
			CN       *string
			SANs     json.RawMessage
			Days     int     `json:"not_after_days"`
			Key      *string `json:"key_type"`
			Format   *string
			Retain   *bool `json:"retain_certificate"`
			Terminal bool  `json:"terminal_download"`
		}
		if err != nil || (len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &overrides) != nil) {
			c.JSON(400, gin.H{"error": "Invalid renewal parameters"})
			return
		}
		// Missing inherits the original SANs. Explicit null clears them.
		if overrides.SANs != nil {
			var names []string
			if json.Unmarshal(overrides.SANs, &names) != nil {
				c.JSON(400, gin.H{"error": "Invalid renewal SANs"})
				return
			}
			overrides.SANs, _ = json.Marshal(append([]string{}, names...))
		}
		k.Request = digest("renew", c.Param("id"), overrides)
		if h.replay(c, k, false) {
			return
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(body))
	}
	cert := h.certificateForOperation(c)
	if cert == nil {
		return
	}

	if cert.ArchivedAt != nil || cert.EffectiveStatus(time.Now()) != "active" {
		c.JSON(http.StatusConflict, gin.H{"error": "Only active, unarchived certificates may be renewed"})
		return
	}
	if cert.KeyStrategy != "server" {
		c.JSON(http.StatusConflict, gin.H{"error": "Submit a new CSR to renew a client-managed key"})
		return
	}
	var sans []string
	if err := json.Unmarshal([]byte(cert.SANs), &sans); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid stored SANs"})
		return
	}
	var retained int64
	if err := h.db.DB.Model(&db.CertificateArtifact{}).Where("certificate_id = ?", cert.ID).Count(&retained).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read certificate retention status"})
		return
	}
	// Older records with no key type historically renewed as RSA-2048.
	keyType := cert.KeyType
	if keyType == "" {
		keyType = "rsa-2048"
	}
	// A bodyless renewal keeps the original API defaults. JSON may override
	// individual fields, including an explicit false retention preference.
	req := &IssueRequest{CN: cert.CN, SANs: sans, Format: "pem", KeyType: keyType, RetainCertificate: retained > 0}
	if err := json.NewDecoder(c.Request.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		message := "Invalid renewal parameters"
		if errors.Is(err, io.ErrUnexpectedEOF) {
			message = "unexpected EOF"
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": message})
		return
	}
	if req == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Expected renewal parameters as a JSON object"})
		return
	}
	if err := binding.Validator.ValidateStruct(req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// A certificate issued before these checks keeps renewing under its own
	// name; only a name supplied with the renewal is checked.
	if req.CN != cert.CN {
		cn, err := cleanCommonName(req.CN)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		req.CN = cn
	}
	h.issueCertificate(c, *req, cert, k)
}

// RevokeCertificate revokes a certificate
func (h *Handlers) RevokeCertificate(c *gin.Context) {
	defer h.auditCertificateFailure(c, "revoke_failed")
	k, ok := h.operationKey(c)
	if !ok {
		c.Set("skipOperationAudit", true)
		return
	}
	cert := h.certificateForOperation(c)
	if cert == nil {
		return
	}

	if cert.ArchivedAt != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Restore archived certificates before revoking them"})
		return
	}
	// Certificates issued before serial numbers were recorded can't be revoked
	// by serial; say so rather than silently marking them revoked.
	if cert.Serial == "" {
		c.Set("certificateFailureReason", "serial")
		c.JSON(http.StatusConflict, gin.H{"error": "No serial number on record for this certificate (issued before serial tracking); revoke it with the step CLI instead"})
		return
	}

	serial, err := h.db.RevocationSerial(cert)
	if err != nil {
		c.Set("certificateFailureReason", "serial")
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	k.Request = digest("revoke", cert.ID, serial)
	if h.replay(c, k, false) {
		return
	}
	if cert.Status == "revoked" {
		c.Set("skipOperationAudit", true)
		c.JSON(200, gin.H{"message": "Certificate already revoked"})
		return
	}
	id, ctx, release := h.reserve(c, k, "revoke", digest("revoke", serial), cert)
	if id == "" {
		return
	}
	defer release()
	op := c.MustGet("reserved").(db.Operation)
	if op.Serial != serial {
		operationUnavailable(c)
		return
	}
	evidence := targetEvidence(h.db.DB, cert, serial, db.RootID(h.stepClient.CARootFingerprint))
	if err := h.authority.RevokeCertificate(ctx, serial); err != nil {
		var uncertain *step.UnconfirmedRevocation
		c.Set("certificateFailureReason", "ca_revoke")
		status := stepErrorStatus(err, 502)
		if !errors.As(err, &uncertain) && h.db.RejectRevocation(id) {
			c.Header(outcomeHeader, "rejected")
			c.JSON(status, gin.H{"serial": serial, "error": "Revocation did not start. Resolve the preparation error before a new request."})
			return
		}
		_ = h.db.RecordSigning(id, "unknown", serial)
		c.JSON(status, gin.H{"error": "Revocation outcome unknown. Check Operations and verify with the CA. Do not retry.", "serial": serial})
		return
	}
	meta := *cert
	meta.Serial = serial
	if h.confirm(c, meta, evidence) != nil || h.db.CommitRevocation(id, cert, administratorName(c)) != nil {
		c.JSON(500, gin.H{"code": "revocation_inventory_failed", "serial": serial, "error": "CA confirmed revocation for serial " + serial + ". Check Inventory → Operations. Do not retry."})
		return
	}
	c.Header(outcomeHeader, "completed")
	c.Set("certificateAuditRecorded", true)
	if stepInterrupted(c, c.Request.Context().Err()) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Certificate revoked successfully"})
}

type UpdateCASettingsRequest struct {
	DefaultKeyType      *string `json:"default_key_type"`
	DefaultValidityDays *int    `json:"default_validity_days" binding:"omitempty,gte=0,lte=106751"`
	DefaultDNSSuffix    string  `json:"default_dns_suffix"`
	AppendDNSSuffix     bool    `json:"append_dns_suffix"`
	RetainCertificates  bool    `json:"retain_certificates"`
	RetainPrivateKeys   bool    `json:"retain_private_keys"`
}

// GetCASettings returns CA configuration and persisted UI preferences
func (h *Handlers) GetCASettings(c *gin.Context) {
	preferences, err := h.db.GetCASettings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load CA settings"})
		return
	}

	h.respondCASettings(c, preferences)
}

func (h *Handlers) respondCASettings(c *gin.Context, preferences *db.CASettings) {
	keyType := preferences.DefaultKeyType
	if keyType == "" {
		keyType = step.DefaultKeyType
	}
	settings := gin.H{
		"default_key_type":      keyType,
		"default_validity_days": preferences.DefaultValidityDays,
		"ca_url":                h.stepClient.PublicURL,
		"root_fingerprint":      h.stepClient.CARootFingerprint,
		"ca_available":          h.issuer.available.Load(),
		"default_dns_suffix":    preferences.DefaultDNSSuffix,
		"append_dns_suffix":     preferences.AppendDNSSuffix,
		"retain_certificates":   preferences.RetainCertificates,
		"retain_private_keys":   false,
	}

	if h.uiTLS != nil && c.Request.TLS != nil {
		settings["ui_tls"] = h.uiTLS.Status()
	}

	if h.stepClient.MaxDuration > 0 {
		maxDays := int(h.stepClient.MaxDuration / (24 * time.Hour))
		settings["max_validity_days"] = maxDays
		if preferences.DefaultValidityDays > maxDays {
			settings["default_validity_days"] = 0
		}
	}
	c.JSON(http.StatusOK, settings)
}

// UpdateCASettings persists UI preferences without changing CA configuration
func (h *Handlers) UpdateCASettings(c *gin.Context) {
	var request UpdateCASettingsRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid settings request"})
		return
	}

	if request.RetainPrivateKeys {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Only public certificates and intermediate chains can be retained"})
		return
	}

	preferences, err := h.db.GetCASettings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load CA settings"})
		return
	}

	if request.DefaultKeyType != nil {
		if !step.SupportedKeyType(*request.DefaultKeyType) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported default key type"})
			return
		}
		preferences.DefaultKeyType = *request.DefaultKeyType
	}
	if request.DefaultValidityDays != nil {
		if !h.validDuration(c, *request.DefaultValidityDays) {
			return
		}
		preferences.DefaultValidityDays = *request.DefaultValidityDays
	}
	preferences.DefaultDNSSuffix = strings.Trim(strings.TrimSpace(request.DefaultDNSSuffix), ".")
	preferences.AppendDNSSuffix = request.AppendDNSSuffix
	preferences.RetainCertificates = request.RetainCertificates
	preferences.RetainPrivateKeys = false

	if preferences.AppendDNSSuffix && preferences.DefaultDNSSuffix == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Default DNS suffix is required when automatic suffixing is enabled"})
		return
	}

	if err := h.db.SaveCASettings(preferences); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save CA settings"})
		return
	}

	h.respondCASettings(c, preferences)
}

// Health check endpoint
func (h *Handlers) Health(c *gin.Context) {
	if h.uiTLS != nil && c.Request.TLS != nil {
		if h.uiTLS.Managed() {
			// Public polling must not renew an idle OIDC session or expose policy.
			c.JSON(http.StatusOK, gin.H{"status": "healthy", "ca_available": h.issuer.available.Load(), "renewal": h.uiTLS.Renewal()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "healthy", "ca_available": h.issuer.available.Load(), "ui_tls": h.uiTLS.Status()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "healthy", "ca_available": h.issuer.available.Load(), "timestamp": time.Now().UTC(), "ca_root_fingerprint_configured": h.stepClient != nil && h.stepClient.CARootFingerprint != ""})
}

// 2026-10-24: List certificates manually moved into the archive.
func (h *Handlers) ListArchivedCertificates(c *gin.Context) {
	limit, err := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if err != nil || limit < 1 || limit > 500 {
		limit = 50
	}

	offset, err := strconv.Atoi(c.DefaultQuery("offset", "0"))
	if err != nil || offset < 0 {
		offset = 0
	}

	certs, err := h.db.ListArchivedCertificates(limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list archived certificates"})
		return
	}

	availability, err := h.db.GetArtifactAvailability()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve certificate availability"})
		return
	}

	responses := make([]CertResponse, 0, len(certs))

	for _, cert := range certs {
		responses = append(responses, certificateResponse(cert, availability[cert.ID]))
	}

	c.JSON(http.StatusOK, gin.H{"certificates": responses})
}

// 2026-10-24: Archive an expired or revoked certificate.
// The database enforces eligibility and records the audit event.
func (h *Handlers) ArchiveCertificate(c *gin.Context) {
	id := c.Param("id")

	cert, err := h.db.GetCertificate(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
		return
	}

	if cert.ArchivedAt != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Certificate is already archived"})
		return
	}

	if cert.Status != "revoked" && !cert.NotAfter.Before(time.Now()) {
		c.JSON(http.StatusConflict, gin.H{"error": "Only revoked or expired certificates can be archived"})
		return
	}

	if err := h.db.ArchiveCertificate(id, administratorName(c)); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Certificate archived", "id": id})
}

// 2026-10-24: Restore a certificate to the main inventory.
// This does not change certificate validity or CA revocation state.
func (h *Handlers) RestoreCertificate(c *gin.Context) {
	id := c.Param("id")

	cert, err := h.db.GetCertificate(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
		return
	}

	if cert.ArchivedAt == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Certificate is not archived"})
		return
	}

	if err := h.db.RestoreCertificate(id, administratorName(c)); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Certificate restored", "id": id})
}

func (h *Handlers) CertificateSummary(c *gin.Context) {
	var totals struct {
		Total    int64 `json:"total"`
		Active   int64 `json:"active"`
		Expired  int64 `json:"expired"`
		Expiring int64 `json:"expiring"`
	}
	now := time.Now().UTC()
	err := h.db.DB.Model(&db.Certificate{}).Where("archived_at IS NULL").
		Select(`COUNT(*) AS total,
			COUNT(CASE WHEN status = 'active' AND julianday(not_after) > julianday(?) THEN 1 END) AS active,
			COUNT(CASE WHEN status = 'expired' OR (status = 'active' AND julianday(not_after) <= julianday(?)) THEN 1 END) AS expired,
			COUNT(CASE WHEN status = 'active' AND julianday(not_after) > julianday(?) AND julianday(not_after) <= julianday(?) THEN 1 END) AS expiring`,
			now, now, now, now.Add(30*24*time.Hour)).Scan(&totals).Error
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not read certificate totals"})
		return
	}
	c.JSON(http.StatusOK, totals)
}
