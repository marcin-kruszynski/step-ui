// 2026-11-14: REV01 - Add authenticated historical public certificate and chain download routes.
// Preserve existing production authentication, CSRF, certificate and settings routes.
package api

import (
	"net/http"
	"net/url"
	"strings"

	"step-ca-webui/internal/config"

	"github.com/gin-gonic/gin"
)

type RouteExtension func(loggedIn, admin *gin.RouterGroup)

func SetupRoutes(r *gin.Engine, handlers *Handlers, trustedOrigin string, extensions ...RouteExtension) {
	// The separate-port development UI and explicit API URL use credentialed CORS.
	// The CSRF middleware independently verifies the same origin on writes.
	r.Use(func(c *gin.Context) {
		c.Writer.Header().Add("Vary", "Origin")
		if c.GetHeader("Origin") == trustedOrigin {
			c.Header("Access-Control-Allow-Origin", trustedOrigin)
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Access-Control-Expose-Headers", "X-Step-UI-Role, Retry-After, X-Step-Operation")
		}
		c.Next()
	})
	// Bound memory before any handler reads a body. Registered after CORS so a
	// 413 still carries the trusted origin's Access-Control-Allow-* headers --
	// otherwise a browser-based UI on a different origin can't read it.
	r.Use(LimitRequestBody(MaxRequestBodyBytes))
	r.OPTIONS("/api/*path", func(c *gin.Context) {
		if c.GetHeader("Origin") != trustedOrigin {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization, Idempotency-Key, X-Step-Session")
		c.Status(http.StatusNoContent)
	})
	// Health check
	r.GET("/health", handlers.Health)

	// Every API request passes through the same-origin CSRF boundary.
	api := r.Group("/api")
	api.Use(RequireSameOrigin(trustedOrigin))
	origin, _ := url.Parse(trustedOrigin)
	handlers.plainHTTPSession = origin.Scheme == "http" && !config.IsLoopbackHost(origin.Hostname())

	// Only enabled for deployments with an HTTPS browser origin. A terminal
	// presents its one-time key instead of the administrator's session.
	if strings.HasPrefix(trustedOrigin, "https://") {
		handlers.terminal = newTerminalDownloads(terminalLifetime)
		api.GET("/terminal-download", handlers.terminal.download)
	}

	// OIDC uses browser redirects, with state, nonce and PKCE checked at callback.
	api.GET("/auth/oidc/login", handlers.OIDCLogin)
	api.GET("/auth/oidc/callback", handlers.OIDCCallback)
	api.POST("/auth/login", NewLoginLimiter().Middleware(), handlers.LoginAdmin)
	api.GET("/auth/config", handlers.AuthConfig)

	signed := api.Group("")
	signed.Use(handlers.sessionWithRole(""))
	signed.GET("/auth/me", handlers.GetCurrentAdmin)
	signed.POST("/auth/logout", handlers.LogoutAdmin)
	signed.POST("/auth/change-password", NewLoginLimiter().Middleware(), handlers.ChangeOwnPassword)
	signed.GET("/certs", handlers.ListCertificates)
	signed.GET("/certs/summary", handlers.CertificateSummary)
	signed.GET("/certs/archived", handlers.ListArchivedCertificates)
	signed.GET("/certs/:id", handlers.GetCertificate)
	signed.GET("/certs/:id/download", handlers.DownloadRetainedCertificate)
	signed.GET("/certs/:id/chain", handlers.DownloadRetainedCertificateChain)
	signed.GET("/settings/ca", handlers.GetCASettings)
	signed.GET("/version", handlers.Version)

	admin := signed.Group("")
	admin.Use(adminOnly)
	admin.GET("/operations", handlers.Operations)
	admin.GET("/operations/:id", handlers.Operations)
	admin.POST("/operations/:id/reconcile", handlers.Reconcile)
	admin.GET("/operations/status", func(c *gin.Context) {
		if origin := c.GetHeader("Origin"); origin != "" && origin != trustedOrigin {
			c.AbortWithStatus(403)
			return
		}
		handlers.OperationStatus(c)
	})
	admin.PUT("/certs/:id/metadata", handlers.UpdateMetadata)
	admin.POST("/certs/issue", handlers.IssueCertificate)
	admin.POST("/certs/sign-csr", handlers.SignCSR)
	admin.POST("/certs/:id/renew", handlers.RenewCertificate)
	admin.POST("/certs/:id/revoke", handlers.RevokeCertificate)
	admin.POST("/certs/:id/archive", handlers.ArchiveCertificate)
	admin.POST("/certs/:id/restore", handlers.RestoreCertificate)
	admin.PUT("/settings/ca", handlers.UpdateCASettings)
	admin.PUT("/settings/ui-tls", handlers.UpdateUITLS)
	admin.GET("/audit", handlers.ListAuditEvents)
	admin.GET("/users", handlers.ListUsers)
	admin.POST("/users", handlers.CreateUser)
	admin.PUT("/users/:id", handlers.ChangeUser)
	admin.DELETE("/users/:id", handlers.ChangeUser)
	admin.POST("/users/:id/revoke-sessions", handlers.RevokeSSOSessions)
	admin.GET("/settings/sso", handlers.GetSSOSettings)
	admin.PUT("/settings/sso", handlers.PutSSOSettings)
	admin.POST("/settings/sso/test", handlers.TestSSOSettings)
	for _, extend := range extensions {
		extend(signed, admin)
	}
}
