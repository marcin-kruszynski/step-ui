package api

import (
	"log"
	"net"
	"net/http"

	"step-ca-webui/internal/uitls"

	"github.com/gin-gonic/gin"
)

func (h *Handlers) SetUITLS(manager *uitls.Manager, caddyIP net.IP) {
	h.uiTLS = manager
	h.caddyIP = caddyIP
}

func (h *Handlers) managesRequestHTTPS(c *gin.Context) bool {
	// Only the built-in proxy can attest that it terminated TLS for this request.
	// ClientIP contains the forwarded client address, so use the TCP peer.
	return h.uiTLS != nil && h.caddyIP != nil &&
		h.caddyIP.Equal(net.ParseIP(c.RemoteIP())) &&
		c.GetHeader("X-Forwarded-Proto") == "https"
}

func (h *Handlers) UpdateUITLS(c *gin.Context) {
	if !h.managesRequestHTTPS(c) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Open Step UI through its managed HTTPS proxy to change certificate validity"})
		return
	}
	if !h.uiTLS.Status().CanEdit {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "The settings store is unavailable"})
		return
	}
	var request struct {
		Days *int `json:"days" binding:"required"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Choose a certificate validity"})
		return
	}
	if err := h.uiTLS.ValidateDays(*request.Days); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	user, _ := CurrentAdmin(c)
	if err := h.uiTLS.SetValidity(*request.Days, user.Username); err != nil {
		log.Printf("Save UI TLS validity: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not save HTTPS certificate validity"})
		return
	}
	c.JSON(http.StatusOK, h.uiTLS.Status())
}
