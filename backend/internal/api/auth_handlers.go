package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

const sessionCookieName = "__Host-step_ui_session"
const plainHTTPSessionCookieName = "step_ui_http_session"

type loginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

// LoginAdmin authenticates an administrator and issues a host-only session cookie.
func (h *Handlers) LoginAdmin(c *gin.Context) {
	var request loginRequest

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid login request",
		})
		return
	}

	request.Username = strings.TrimSpace(request.Username)

	if request.Username == "" || request.Password == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid login request",
		})
		return
	}

	token, err := auth.LoginWithDuration(h.db.DB, request.Username, request.Password, h.db.SessionLifetime)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid username or password",
			})
			return
		}

		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Authentication temporarily unavailable",
		})
		return
	}

	user, err := auth.ValidateSession(h.db.DB, token)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not load signed-in account"})
		return
	}
	h.setSessionCookie(c, token, int(h.db.SessionLifetime.Seconds()))
	respondIdentity(c, user)
}

func (h *Handlers) sessionCookieName() string {
	if h.plainHTTPSession {
		return plainHTTPSessionCookieName
	}
	return sessionCookieName
}

func (h *Handlers) setSessionCookie(c *gin.Context, token string, age int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name: h.sessionCookieName(), Value: token, Path: "/", MaxAge: age,
		Secure: !h.plainHTTPSession, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func respondIdentity(c *gin.Context, user *db.AdminUser) {
	c.JSON(http.StatusOK, gin.H{"authenticated": true, "admin": user, "username": user.Username, "role": user.Role, "auth_source": user.AuthSource})
}

// GetCurrentAdmin returns the authenticated administrator's
// public identity. RequireAdmin must run before this handler.
func (h *Handlers) GetCurrentAdmin(c *gin.Context) {
	admin, ok := CurrentAdmin(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Authentication required",
		})
		return
	}

	scope, marker := h.operationContext(c)
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"authenticated": true, "admin": admin, "username": admin.Username, "role": admin.Role, "auth_source": admin.AuthSource, "operation_scope": scope, "operation_session": marker})
}

// LogoutAdmin revokes the authenticated session and clears its cookie.
// RequireAdmin must run before this handler.
func (h *Handlers) LogoutAdmin(c *gin.Context) {
	admin, ok := CurrentAdmin(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Authentication required",
		})
		return
	}

	token, err := c.Cookie(h.sessionCookieName())
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Authentication required",
		})
		return
	}

	err = h.db.DB.Transaction(func(tx *gorm.DB) error {
		ended, err := auth.RevokeSessionCount(tx, token)
		if err != nil {
			return err
		}
		if !admin.IsLocal() {
			return auditSSOSessions(tx, admin.Username, admin, "admin.logout", "user_logout", ended)
		}

		return tx.Create(&db.AuditEvent{
			Who:       admin.Username,
			Action:    "admin.logout",
			Details:   "Administrator logged out",
			Timestamp: time.Now().UTC(),
		}).Error
	})

	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Logout temporarily unavailable",
		})
		return
	}

	h.setSessionCookie(c, "", -1)

	c.JSON(http.StatusOK, gin.H{
		"authenticated": false,
	})
}

func (h *Handlers) ChangeOwnPassword(c *gin.Context) {
	user, ok := CurrentAdmin(c)
	token, err := c.Cookie(h.sessionCookieName())
	if !ok || err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Sign in again to change your password."})
		return
	}
	var request struct {
		Current string `json:"current_password" binding:"required"`
		New     string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enter your current and new passwords."})
		return
	}
	err = auth.ChangeOwnPassword(h.db.DB, user, token, request.Current, request.New)
	switch {
	case err == nil:
		c.Status(http.StatusNoContent)
	case errors.Is(err, auth.ErrInvalidCredentials):
		c.JSON(http.StatusBadRequest, gin.H{"error": "Your current password is incorrect."})
	case errors.Is(err, auth.ErrPasswordTooShort), errors.Is(err, auth.ErrPasswordReuse):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, auth.ErrExternalAccount):
		c.JSON(http.StatusForbidden, gin.H{"error": "Manage your password with your identity provider."})
	case errors.Is(err, auth.ErrInvalidSession):
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Sign in again to change your password."})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not change your password."})
	}
}
