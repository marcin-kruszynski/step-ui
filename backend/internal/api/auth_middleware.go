package api

import (
	"net/http"
	"strconv"
	"time"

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

		state, err := auth.LookupSession(h.db.DB, cookie.Value)
		logout := c.Request.Method == http.MethodPost && c.FullPath() == "/api/auth/logout"
		if err == nil && !state.User.IsLocal() && !logout {
			o := h.ssoAuth()
			if o == nil || !state.Renewable || o.policy() != state.Policy || o.opts.IssuerURL != state.User.OIDCIssuer {
				err = auth.ErrInvalidSession
			} else if !state.Current() {
				h.checkOIDC(state.SessionID)
				state, err = auth.LookupSession(h.db.DB, cookie.Value)
				if err == nil && (o != h.ssoAuth() || !state.Current()) {
					c.Header("Retry-After", strconv.Itoa(int(oidcRetryDelay/time.Second)))
					c.Header("Cache-Control", "no-store")
					c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"code": "sso_unavailable", "error": "SSO verification temporarily unavailable"})
					return
				}
			} else {
				h.scheduleCheck(state, o)
			}
		}
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid or expired session",
			})
			return
		}

		admin := &state.User
		if !admin.IsLocal() {
			c.Header("X-Step-UI-Role", string(admin.Role))
		}
		if role != "" && admin.Role != role {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Insufficient permissions"})
			return
		}
		c.Set(authenticatedAdminKey, admin)
		c.Set("sessionID", state.SessionID)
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
