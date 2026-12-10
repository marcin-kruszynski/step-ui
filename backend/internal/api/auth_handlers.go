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

type loginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

// LoginAdmin authenticates an administrator and issues a secure,
// host-only session cookie.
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
	setSessionCookie(c, token, int(h.db.SessionLifetime.Seconds()))
	respondIdentity(c, user)
}

func setSessionCookie(c *gin.Context, token string, age int) {
	http.SetCookie(c.Writer, &http.Cookie{Name: sessionCookieName, Value: token, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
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

	respondIdentity(c, admin)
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

	token, err := c.Cookie(sessionCookieName)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Authentication required",
		})
		return
	}

	err = h.db.DB.Transaction(func(tx *gorm.DB) error {
		if err := auth.RevokeSession(tx, token); err != nil {
			return err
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

	setSessionCookie(c, "", -1)

	c.JSON(http.StatusOK, gin.H{
		"authenticated": false,
	})
}
