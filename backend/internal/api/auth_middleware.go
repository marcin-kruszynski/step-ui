package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

const authenticatedAdminKey = "authenticatedAdmin"

// A blank role admits any signed-in account. Role checks use the current database record.
func (h *Handlers) sessionWithRole(role db.Role) gin.HandlerFunc {
	return func(c *gin.Context) {
		cookie, err := c.Request.Cookie(h.sessionCookieName())
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "Authentication required",
			})
			return
		}

		admin, err := auth.ValidateSession(h.db.DB, cookie.Value)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid or expired session",
			})
			return
		}

		if role != "" && admin.Role != role {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Insufficient permissions"})
			return
		}
		c.Set(authenticatedAdminKey, admin)
		c.Next()
	}
}

// CurrentAdmin retrieves the administrator authenticated
// by RequireAdmin middleware.
func CurrentAdmin(c *gin.Context) (*db.AdminUser, bool) {
	value, exists := c.Get(authenticatedAdminKey)
	if !exists {
		return nil, false
	}

	admin, ok := value.(*db.AdminUser)
	return admin, ok && admin != nil
}

func administratorName(c *gin.Context) string {
	admin, ok := CurrentAdmin(c)
	if !ok {
		return "unknown"
	}
	return admin.Username
}

// RequireAdmin also serves callers that install this middleware directly.
func (h *Handlers) RequireAdmin() gin.HandlerFunc { return h.sessionWithRole(db.RoleAdmin) }
func adminOnly(c *gin.Context) {
	user, ok := CurrentAdmin(c)
	if !ok || user.Role != db.RoleAdmin {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Administrator access required"})
		return
	}
	c.Next()
}
