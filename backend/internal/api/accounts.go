package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mattn/go-sqlite3"
	"gorm.io/gorm"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

type accountInput struct {
	Username string  `json:"username"`
	Password string  `json:"password"`
	Role     db.Role `json:"role"`
}

type accountError string

func (e accountError) Error() string { return string(e) }

func accountFailure(c *gin.Context, err error) {
	var invalid accountError
	var sqliteErr sqlite3.Error
	switch {
	case errors.As(err, &invalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": invalid.Error()})
	case errors.Is(err, gorm.ErrRecordNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Account not found"})
	case errors.As(err, &sqliteErr) && sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique:
		c.JSON(http.StatusConflict, gin.H{"error": "Username is already in use"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not update account"})
	}
}

func (h *Handlers) ListUsers(c *gin.Context) {
	var users []db.AdminUser
	if err := h.db.DB.Order("username").Find(&users).Error; err != nil {
		accountFailure(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

func (h *Handlers) CreateUser(c *gin.Context) {
	var input accountInput
	if err := c.ShouldBindJSON(&input); err != nil {
		accountFailure(c, accountError("Invalid account"))
		return
	}
	input.Username = strings.TrimSpace(input.Username)
	if input.Username == "" || len(input.Username) > 128 || (input.Role != db.RoleAdmin && input.Role != db.RoleViewer) {
		accountFailure(c, accountError("Choose a username and an admin or viewer role"))
		return
	}
	if len(input.Password) < 12 {
		accountFailure(c, accountError("New passwords must contain at least 12 characters"))
		return
	}
	hash, err := auth.HashPassword(input.Password)
	if err != nil {
		accountFailure(c, err)
		return
	}
	user := db.AdminUser{Username: input.Username, PasswordHash: hash, Role: input.Role, AuthSource: db.AuthSourceLocal}
	err = h.db.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&user).Error; err != nil {
			return err
		}
		return accountAudit(tx, c, "account.create", user.Username)
	})
	if err != nil {
		accountFailure(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": user})
}

func accountAudit(tx *gorm.DB, c *gin.Context, action, subject string) error {
	return tx.Create(&db.AuditEvent{Who: administratorName(c), Action: action, Details: subject, Timestamp: time.Now().UTC()}).Error
}

func (h *Handlers) ChangeUser(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		accountFailure(c, accountError("Invalid user ID"))
		return
	}
	remove := c.Request.Method == http.MethodDelete
	var input accountInput
	if !remove {
		if err := c.ShouldBindJSON(&input); err != nil {
			accountFailure(c, accountError("Invalid account change"))
			return
		}
		if input.Role != "" && input.Role != db.RoleAdmin && input.Role != db.RoleViewer {
			accountFailure(c, accountError("Unknown role"))
			return
		}
		if input.Password != "" && len(input.Password) < 12 {
			accountFailure(c, accountError("New passwords must contain at least 12 characters"))
			return
		}
	}
	var hash string
	if input.Password != "" {
		hash, err = auth.HashPassword(input.Password)
		if err != nil {
			accountFailure(c, err)
			return
		}
	}
	var user db.AdminUser
	err = h.db.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.First(&user, id).Error; err != nil {
			return err
		}
		actor, _ := CurrentAdmin(c)
		if remove && actor.ID == user.ID {
			return accountError("You cannot delete your own account")
		}
		if !remove && !user.IsLocal() && (hash != "" || (input.Role != "" && input.Role != user.Role)) {
			return accountError("This account is managed by its identity provider")
		}
		if user.IsLocal() && user.Role == db.RoleAdmin && (remove || input.Role == db.RoleViewer) {
			var count int64
			if err := tx.Model(&db.AdminUser{}).Where("role = ? AND auth_source = ?", db.RoleAdmin, db.AuthSourceLocal).Count(&count).Error; err != nil {
				return err
			}
			if count <= 1 {
				return accountError("Keep at least one local administrator")
			}
		}
		if remove && user.AuthSource == db.AuthSourceOIDC {
			ended, err := endOIDCSessions(tx, &user, 0)
			if err != nil {
				return err
			}
			if err := auditSSOSessions(tx, actor.Username, &user, "oidc.sessions_revoked", "account_removed", ended); err != nil {
				return err
			}
		} else if remove || hash != "" || (input.Role != "" && input.Role != user.Role) {
			if err := tx.Where("admin_id = ?", user.ID).Delete(&db.AdminSession{}).Error; err != nil {
				return err
			}
		}
		if remove {
			if err := tx.Delete(&user).Error; err != nil {
				return err
			}
			return accountAudit(tx, c, "account.delete", user.Username)
		}
		if hash != "" {
			user.PasswordHash = hash
		}
		if input.Role != "" {
			user.Role = input.Role
		}
		if err := tx.Save(&user).Error; err != nil {
			return err
		}
		return accountAudit(tx, c, "account.update", user.Username)
	})
	if err != nil {
		accountFailure(c, err)
		return
	}
	if remove {
		c.JSON(http.StatusOK, gin.H{"message": "User deleted"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": user})
}
