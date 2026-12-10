// 2026-11-14: REV01 - Add authenticated historical public certificate and chain download routes.
// Preserve existing production authentication, CSRF, certificate and settings routes.
package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func SetupRoutes(r *gin.Engine, handlers *Handlers, trustedOrigin string) {
	// The separate-port development UI and explicit API URL use credentialed CORS.
	// The CSRF middleware independently verifies the same origin on writes.
	r.Use(func(c *gin.Context) {
		c.Writer.Header().Add("Vary", "Origin")
		if c.GetHeader("Origin") == trustedOrigin {
			c.Header("Access-Control-Allow-Origin", trustedOrigin)
			c.Header("Access-Control-Allow-Credentials", "true")
		}
		c.Next()
	})
	r.OPTIONS("/api/*path", func(c *gin.Context) {
		if c.GetHeader("Origin") != trustedOrigin {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type")
		c.Status(http.StatusNoContent)
	})
	// Health check
	r.GET("/health", handlers.Health)

	// Every API request passes through the same-origin CSRF boundary.
	api := r.Group("/api")
	api.Use(RequireSameOrigin(trustedOrigin))

	// Login is public, but protected against excessive attempts.
	limiter := NewLoginLimiter()
	api.POST("/auth/login", limiter.Middleware(), handlers.LoginAdmin)

	// All remaining API routes require an authenticated administrator.
	protected := api.Group("")
	protected.Use(handlers.RequireAdmin())
	{
		protected.GET("/auth/me", handlers.GetCurrentAdmin)
		protected.POST("/auth/logout", handlers.LogoutAdmin)

		// Certificate operations
		protected.POST("/certs/issue", handlers.IssueCertificate)
		protected.POST("/certs/sign-csr", handlers.SignCSR)
		protected.GET("/certs", handlers.ListCertificates)

		// 2026-10-24: Manual certificate archive and restore.
		protected.GET("/certs/archived", handlers.ListArchivedCertificates)
		protected.GET("/certs/:id", handlers.GetCertificate)
		protected.GET("/certs/:id/download", handlers.DownloadRetainedCertificate)
		protected.GET("/certs/:id/chain", handlers.DownloadRetainedCertificateChain)
		protected.POST("/certs/:id/renew", handlers.RenewCertificate)
		protected.POST("/certs/:id/revoke", handlers.RevokeCertificate)
		protected.POST("/certs/:id/archive", handlers.ArchiveCertificate)
		protected.POST("/certs/:id/restore", handlers.RestoreCertificate)

		// Settings
		protected.GET("/settings/ca", handlers.GetCASettings)
		protected.PUT("/settings/ca", handlers.UpdateCASettings)
	}
}
