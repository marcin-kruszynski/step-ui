package api

import (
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
	"time"

	"step-ca-webui/internal/db"
	"step-ca-webui/internal/step"
	"step-ca-webui/internal/uitls"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
)

type Handlers struct {
	terminal         *terminalDownloads
	sso              *SSOManager
	uiTLS            *uitls.Manager
	plainHTTPSession bool
	caddyIP          net.IP
	bearerToken      string
	db               *db.Database
	stepClient       *step.StepClient
}

func NewHandlers(database *db.Database, stepClient *step.StepClient) *Handlers {
	return &Handlers{
		db:         database,
		stepClient: stepClient,
	}
}

type IssueRequest struct {
	TerminalDownload  bool     `json:"terminal_download"`
	CN                string   `json:"cn" binding:"required"`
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
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
	Serial                 string     `json:"serial"`
	ArchivedAt             *time.Time `json:"archived_at"`
	HasRetainedCertificate bool       `json:"has_retained_certificate"`
	HasRetainedChain       bool       `json:"has_retained_chain"`
}

type DownloadResponse struct {
	Data     []byte `json:"data"`
	Filename string `json:"filename"`
	MimeType string `json:"mime_type"`
}

func (h *Handlers) validDuration(c *gin.Context, days int) bool {
	max := h.stepClient.MaxDuration
	if max > 0 && days > int(max/(24*time.Hour)) {
		limit := step.FormatValidity(max)
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Requested %d days. The CA allows up to %s. Choose CA default or a shorter validity period.", days, limit)})
		return false
	}
	return true
}

func stepInterrupted(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		c.JSON(http.StatusGatewayTimeout, gin.H{"error": "Certificate operation timed out."})
	case errors.Is(err, context.Canceled):
		c.JSON(http.StatusRequestTimeout, gin.H{"error": "Certificate operation canceled."})
	default:
		return false
	}
	return true
}

func signingFailure(c *gin.Context, err error, action string) {
	if stepInterrupted(c, err) {
		return
	}
	var input step.CSRInputError
	if errors.As(err, &input) {
		c.JSON(http.StatusBadRequest, gin.H{"error": input.Error()})
		return
	}
	var denied *step.ValidityError
	if errors.As(err, &denied) {
		c.JSON(http.StatusBadRequest, gin.H{"error": denied.Error()})
		return
	}
	log.Printf("Failed to %s: %v", action, err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to %s: %v", action, err)})
}

// IssueCertificate issues a new certificate
func (h *Handlers) IssueCertificate(c *gin.Context) {
	var req IssueRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	h.issueCertificate(c, req, "")
}

func (h *Handlers) issueCertificate(c *gin.Context, req IssueRequest, renewedFrom string) {

	if req.Format != "" && req.Format != "pem" && req.Format != "pfx" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Choose PEM or PFX"})
		return
	}
	if req.Format == "pfx" && (strings.TrimSpace(req.PFXPassword) == "" || strings.ContainsAny(req.PFXPassword, "\r\n\x00")) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "PFX requires a nonempty, single-line password"})
		return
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
	// Generate certificate using step CLI
	bundle, err := h.stepClient.IssueCertificate(c.Request.Context(), req.CN, req.SANs, req.NotAfterDays, req.KeyType)
	if err != nil {
		signingFailure(c, err, "issue certificate")
		return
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

	action := "issued"
	details := fmt.Sprintf("CN: %s, SANs: %v", req.CN, req.SANs)
	if renewedFrom != "" {
		action = "renewed"
		details += ", previous certificate ID: " + renewedFrom
	}
	auditEvent := &db.AuditEvent{
		CertID:    certID,
		Who:       cert.OwnerUser,
		Action:    action,
		Details:   details,
		Timestamp: time.Now(),
	}
	if err := h.db.CreateCertificateWithArtifact(cert, artifact, auditEvent); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to store certificate metadata"})
		return
	}

	// Record confirmed issuance even if the request was canceled before delivery.
	downloadData, err := h.stepClient.CreateDownloadBundle(c.Request.Context(), bundle, req.Format, req.PFXPassword)
	if err != nil {
		if stepInterrupted(c, err) {
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create download bundle"})
		return
	}

	if stepInterrupted(c, c.Request.Context().Err()) {
		return
	}
	c.Header("Cache-Control", "no-store")
	// Return certificate info and download data
	response := CertResponse{
		Serial:                cert.Serial,
		ID:                    certID,
		CN:                    req.CN,
		SANs:                  req.SANs,
		RequestedValidityDays: req.NotAfterDays,
		NotAfter:              bundle.NotAfter,
		Status:                "active",
		Owner:                 cert.OwnerUser,
		KeyStrategy:           "server",
		KeyType:               req.KeyType,
		CreatedAt:             cert.CreatedAt,
		UpdatedAt:             cert.UpdatedAt,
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
			log.Printf("Terminal download unavailable: %v", err)
		} else {
			download["terminal"] = ticket
		}
	}
	c.JSON(http.StatusOK, gin.H{"certificate": response, "download": download})
}

// SignCSR signs a certificate signing request
func (h *Handlers) SignCSR(c *gin.Context) {
	var req SignCSRRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if !h.validDuration(c, req.NotAfterDays) {
		return
	}
	// Sign CSR using step CLI
	bundle, err := h.stepClient.SignCSR(c.Request.Context(), req.CSRPEM, req.NotAfterDays)
	if err != nil {
		signingFailure(c, err, "sign CSR")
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
		Details:   fmt.Sprintf("CN: %s", cn),
		Timestamp: time.Now(),
	}
	if err := h.db.CreateCertificateWithArtifact(cert, artifact, auditEvent); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to store certificate metadata"})
		return
	}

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

// ListCertificates returns a list of certificates
func (h *Handlers) ListCertificates(c *gin.Context) {
	// Parse query parameters
	limitStr := c.DefaultQuery("limit", "50")
	offsetStr := c.DefaultQuery("offset", "0")
	status := c.Query("status")

	limit, err := strconv.Atoi(limitStr)
	if err != nil {
		limit = 50
	}

	offset, err := strconv.Atoi(offsetStr)
	if err != nil {
		offset = 0
	}

	// Get certificates from database
	certs, err := h.db.ListCertificates(limit, offset, status)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list certificates"})
		return
	}

	availability, err := h.db.GetArtifactAvailability()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve certificate availability"})
		return
	}

	// Convert to response format
	var responses []CertResponse
	for _, cert := range certs {
		var sans []string
		json.Unmarshal([]byte(cert.SANs), &sans)

		responses = append(responses, CertResponse{
			ID:                     cert.ID,
			CN:                     cert.CN,
			SANs:                   sans,
			RequestedValidityDays:  cert.RequestedValidityDays,
			NotAfter:               cert.NotAfter,
			Status:                 cert.EffectiveStatus(time.Now()),
			Owner:                  cert.OwnerUser,
			KeyStrategy:            cert.KeyStrategy,
			KeyType:                cert.KeyType,
			CreatedAt:              cert.CreatedAt,
			UpdatedAt:              cert.UpdatedAt,
			Serial:                 cert.Serial,
			ArchivedAt:             cert.ArchivedAt,
			HasRetainedCertificate: availability[cert.ID].HasCertificate,
			HasRetainedChain:       availability[cert.ID].HasChain,
		})
	}

	c.JSON(http.StatusOK, gin.H{"certificates": responses})
}

// GetCertificate returns a specific certificate
func (h *Handlers) GetCertificate(c *gin.Context) {
	certID := c.Param("id")

	cert, err := h.db.GetCertificate(certID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
		return
	}

	availability, err := h.db.GetArtifactAvailability()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve certificate availability"})
		return
	}

	var sans []string
	json.Unmarshal([]byte(cert.SANs), &sans)

	response := CertResponse{
		ID:                     cert.ID,
		CN:                     cert.CN,
		SANs:                   sans,
		RequestedValidityDays:  cert.RequestedValidityDays,
		NotAfter:               cert.NotAfter,
		Status:                 cert.EffectiveStatus(time.Now()),
		Owner:                  cert.OwnerUser,
		KeyStrategy:            cert.KeyStrategy,
		KeyType:                cert.KeyType,
		CreatedAt:              cert.CreatedAt,
		UpdatedAt:              cert.UpdatedAt,
		Serial:                 cert.Serial,
		ArchivedAt:             cert.ArchivedAt,
		HasRetainedCertificate: availability[cert.ID].HasCertificate,
		HasRetainedChain:       availability[cert.ID].HasChain,
	}

	c.JSON(http.StatusOK, gin.H{"certificate": response})
}

// RenewCertificate renews a certificate
func (h *Handlers) RenewCertificate(c *gin.Context) {
	certID := c.Param("id")

	// Get existing certificate
	cert, err := h.db.GetCertificate(certID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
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
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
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
	h.issueCertificate(c, *req, cert.ID)
}

// RevokeCertificate revokes a certificate
func (h *Handlers) RevokeCertificate(c *gin.Context) {
	certID := c.Param("id")

	// Get certificate
	cert, err := h.db.GetCertificate(certID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
		return
	}

	if cert.ArchivedAt != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Restore archived certificates before revoking them"})
		return
	}
	// Certificates issued before serial numbers were recorded can't be revoked
	// by serial; say so rather than silently marking them revoked.
	if cert.Serial == "" {
		c.JSON(http.StatusConflict, gin.H{"error": "No serial number on record for this certificate (issued before serial tracking); revoke it with the step CLI instead"})
		return
	}

	serial, err := h.db.RevocationSerial(cert)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if err := h.stepClient.RevokeCertificate(c.Request.Context(), serial); err != nil {
		if stepInterrupted(c, err) {
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": fmt.Sprintf("CA revocation failed: %v", err)})
		return
	}
	if err := h.db.ConfirmRevocation(cert, administratorName(c)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "CA confirmed revocation. Retry to update the inventory."})
		return
	}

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
		"acme_directories": []string{
			h.stepClient.PublicURL + "/acme/acme/directory",
		},
		"default_dns_suffix":  preferences.DefaultDNSSuffix,
		"append_dns_suffix":   preferences.AppendDNSSuffix,
		"retain_certificates": preferences.RetainCertificates,
		"retain_private_keys": false,
	}

	if h.managesRequestHTTPS(c) {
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
	c.JSON(http.StatusOK, gin.H{"status": "healthy", "timestamp": time.Now().UTC(), "ca_root_fingerprint_configured": h.stepClient != nil && h.stepClient.CARootFingerprint != ""})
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
		var sans []string
		_ = json.Unmarshal([]byte(cert.SANs), &sans)

		responses = append(responses, CertResponse{
			ID:                     cert.ID,
			CN:                     cert.CN,
			SANs:                   sans,
			RequestedValidityDays:  cert.RequestedValidityDays,
			NotAfter:               cert.NotAfter,
			Status:                 cert.EffectiveStatus(time.Now()),
			Owner:                  cert.OwnerUser,
			KeyStrategy:            cert.KeyStrategy,
			KeyType:                cert.KeyType,
			CreatedAt:              cert.CreatedAt,
			UpdatedAt:              cert.UpdatedAt,
			Serial:                 cert.Serial,
			ArchivedAt:             cert.ArchivedAt,
			HasRetainedCertificate: availability[cert.ID].HasCertificate,
			HasRetainedChain:       availability[cert.ID].HasChain,
		})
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
