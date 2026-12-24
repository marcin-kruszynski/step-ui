package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"step-ca-webui/internal/db"
)

type inventoryResponse struct {
	SerialConflict bool `json:"serial_conflict,omitempty"`
	CertResponse
	ExpiryMS         *int64     `json:"expiry_ms,omitempty"`
	UnmatchedFilters []string   `json:"unmatched_filters,omitempty"`
	SerialFormat     string     `json:"serial_format,omitempty"`
	InventoryOwner   string     `json:"inventory_owner"`
	Service          string     `json:"service"`
	Version          int64      `json:"version"`
	Source           string     `json:"source"`
	LastObservedAt   *time.Time `json:"last_observed_at"`
}

func inventoryCertificate(row db.InventoryRow) inventoryResponse {
	cert := certificateResponse(row.Certificate, db.ArtifactAvailability{HasCertificate: row.HasCertificate, HasChain: row.HasChain})
	cert.Status = row.Effective
	source := "unknown"
	if row.LastObservedAt != nil {
		source = "step_ui"
	}
	response := inventoryResponse{
		CertResponse: cert, InventoryOwner: row.InventoryOwner, Service: row.Service,
		Version: row.Version, Source: source, LastObservedAt: row.LastObservedAt, ExpiryMS: row.ExpiryMS,
	}
	if row.SerialFormat == "hex" || row.SerialFormat == "decimal" {
		response.SerialFormat = row.SerialFormat
	}
	return response
}

func (h *Handlers) inventoryResult(c *gin.Context, row db.InventoryRow) inventoryResponse {
	result := inventoryCertificate(row)
	if user, ok := CurrentAdmin(c); ok && user.Role == db.RoleAdmin && row.Serial != "" {
		if serial, err := row.Certificate.RevocationSerial(); err == nil {
			result.SerialConflict = db.CheckJournalSerial(h.db.DB, serial, row.ID, "") != nil
		}
	}
	return result
}

func sendInventoryDetail(c *gin.Context, cert inventoryResponse, conflict bool, err error) {
	c.Header("Cache-Control", "no-store")
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		c.JSON(404, gin.H{"error": "Certificate not found"})
	case err != nil:
		c.JSON(500, gin.H{"error": "Inventory operation failed"})
	case conflict:
		c.JSON(409, gin.H{"error": "Inventory record changed", "certificate": cert})
	default:
		c.JSON(200, gin.H{"certificate": cert})
	}
}

func (h *Handlers) GetCertificate(c *gin.Context) {
	row, err := h.db.InventoryDetail(c.Request.Context(), c.Param("id"))
	sendInventoryDetail(c, h.inventoryResult(c, row), false, err)
}

func validInventoryText(s string, max int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= max &&
		!strings.ContainsRune(s, '\uFEFF') && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (h *Handlers) UpdateMetadata(c *gin.Context) {
	var body struct {
		ExpectedAdminID *uint   `json:"expected_admin_id"`
		FilterOwner     string  `json:"filter_owner"`
		FilterService   string  `json:"filter_service"`
		Owner           *string `json:"inventory_owner"`
		Service         *string `json:"service"`
		Version         *int64  `json:"version"`
	}
	data, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, 8192))
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err != nil || !utf8.Valid(data) || decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF ||
		body.Owner == nil || body.Service == nil || body.Version == nil || *body.Version < 0 || *body.Version >= 1<<53-1 ||
		!validInventoryText(body.FilterOwner, 256) || !validInventoryText(body.FilterService, 256) ||
		!validInventoryText(*body.Owner, 256) || !validInventoryText(*body.Service, 256) {
		c.JSON(400, gin.H{"error": "Provide a version and both fields, each up to 256 characters without control characters or U+FEFF."})
		return
	}
	if body.ExpectedAdminID != nil {
		if admin, ok := CurrentAdmin(c); !ok || admin.ID != *body.ExpectedAdminID {
			c.JSON(412, gin.H{"error": "Account changed. Reload Inventory in the correct account before editing."})
			return
		}
	}
	m := db.InventoryMetadata{CertificateID: c.Param("id"), InventoryOwner: strings.TrimSpace(*body.Owner), Service: strings.TrimSpace(*body.Service), Version: *body.Version}
	row, conflict, err := h.db.SaveMetadata(c.Request.Context(), m, administratorName(c))
	cert := h.inventoryResult(c, row)
	// Use the same folded substring comparison as the list, also on conflict.
	matches := func(value, filter string) bool {
		return strings.Contains(db.InventoryFold(value), db.InventoryFold(strings.TrimSpace(filter)))
	}
	if !matches(row.InventoryOwner, body.FilterOwner) {
		cert.UnmatchedFilters = append(cert.UnmatchedFilters, "owner")
	}
	if !matches(row.Service, body.FilterService) {
		cert.UnmatchedFilters = append(cert.UnmatchedFilters, "service")
	}
	sendInventoryDetail(c, cert, conflict, err)
}

func (h *Handlers) ListCertificates(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	values, err := url.ParseQuery(c.Request.URL.RawQuery)
	for _, v := range values {
		if len(v) > 1 {
			c.JSON(400, gin.H{"error": "Duplicate inventory parameter"})
			return
		}
	}
	limit, limitErr := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, offsetErr := strconv.Atoi(c.DefaultQuery("offset", "0"))
	days, daysErr := strconv.Atoi(c.DefaultQuery("expires_in", "0"))
	f := db.InventoryFilter{
		Search:  strings.TrimSpace(values.Get("q")),
		Owner:   strings.TrimSpace(values.Get("owner")),
		Service: strings.TrimSpace(values.Get("service")),
		Status:  values.Get("status"), Source: values.Get("source"),
		Sort: c.DefaultQuery("sort", "created_at"), Order: c.DefaultQuery("order", "desc"),
		Limit: limit, Offset: offset, Days: days,
	}
	if err != nil || limitErr != nil || offsetErr != nil || daysErr != nil || !f.Valid() ||
		!validInventoryText(values.Get("q"), 1024) || !validInventoryText(values.Get("owner"), 256) ||
		!validInventoryText(values.Get("service"), 256) {
		c.JSON(400, gin.H{"error": "Invalid inventory filters or page"})
		return
	}
	rows, total, err := h.db.Inventory(c.Request.Context(), f)
	if err != nil {
		c.JSON(500, gin.H{"error": "Failed to list certificates"})
		return
	}
	responses := make([]inventoryResponse, len(rows))
	for i, row := range rows {
		responses[i] = h.inventoryResult(c, row)
	}
	c.JSON(200, gin.H{"certificates": responses, "total": total, "has_more": int64(offset) < total-int64(len(rows))})
}
