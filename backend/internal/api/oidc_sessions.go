package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

var (
	errUsernameTaken = errors.New("username already taken")
	errStaleLogin    = errors.New("stale OIDC login")
)

type oidcLogin struct {
	issuer, subject, username string
	role                      db.Role // Empty for inconclusive groups, RoleNone for confirmed loss.
	started, deadline         time.Time
	refresh, nonce, policy    string
	groupError                string
}

type oidcIdentity struct{ issuer, subject string }

// Before first provisioning there is no account to hold OIDCNotBefore.
// Keep only a short-lived cutoff, like pending logins themselves. A restart
// discards both. Call with oidcMu held.
func (h *Handlers) rememberFirstDenial(id oidcIdentity, now time.Time) {
	if h.firstDenials == nil {
		h.firstDenials = make(map[oidcIdentity]time.Time)
	}
	h.firstDenials[id] = now
	time.AfterFunc(oidcPendingLifetime, func() {
		h.oidcMu.Lock()
		defer h.oidcMu.Unlock()
		if h.firstDenials[id] == now {
			delete(h.firstDenials, id)
		}
	})
}

// Serialize only the short database decisions, never network calls. SQLite
// deferred transactions otherwise race when upgrading a read to a write.
func (h *Handlers) oidcTransaction(fn func(*gorm.DB) error) error {
	h.oidcMu.Lock()
	defer h.oidcMu.Unlock()
	return h.db.DB.Transaction(fn)
}

// Count live sessions, including those awaiting verification. Remove expired
// records too, without inflating the count. Only a verified downgrade can keep one.
func endOIDCSessions(tx *gorm.DB, user *db.AdminUser, keep uint) (int64, error) {
	now := time.Now().UTC()
	user.OIDCNotBefore = &now
	if err := tx.Model(user).Update("oidc_not_before", now).Error; err != nil {
		return 0, err
	}
	var n int64
	sessions := tx.Model(&db.AdminSession{}).Where("admin_id = ? AND id <> ?", user.ID, keep).Session(&gorm.Session{})
	if err := sessions.Where("expires_at > ?", now).Count(&n).Error; err != nil {
		return 0, err
	}
	return n, sessions.Delete(&db.AdminSession{}).Error
}

func auditSSOSessions(tx *gorm.DB, actor string, user *db.AdminUser, action, reason string, ended int64) error {
	return tx.Create(&db.AuditEvent{Who: actor, TargetUserID: user.ID, TargetUsername: user.Username,
		Action: action, SSOReason: reason, SessionsEnded: &ended, Timestamp: time.Now().UTC()}).Error
}

func applyOIDCChange(tx *gorm.DB, user *db.AdminUser, role db.Role, reason string, keep uint) error {
	ended, err := endOIDCSessions(tx, user, keep)
	if err != nil {
		return err
	}
	action := "oidc.groups_unconfirmed"
	switch role {
	case "":
		if reason != ssoErrGroupsInvalid {
			reason = ssoErrGroupsMissing
		}
	case db.RoleNone:
		action, reason = "oidc.access_revoked", "no_allowed_group"
	case db.RoleViewer, db.RoleAdmin:
		action = "oidc.role_changed"
		switch {
		case keep != 0:
			reason = "downgrade_continued"
		case user.Role == db.RoleAdmin && role == db.RoleViewer:
			reason = "downgrade"
		case user.Role == db.RoleNone:
			reason = "access_restored"
		default:
			reason = "new_role"
		}
	}
	if role != "" {
		if err := tx.Model(user).Update("role", role).Error; err != nil {
			return err
		}
	}
	return auditSSOSessions(tx, "system", user, action, reason, ended)
}

// The verified identity, role transition, sessions and audit must commit
// together. Never look up an account by the provider's mutable username.
func (h *Handlers) finishOIDCLogin(login oidcLogin) (*db.AdminUser, string, error) {
	var user db.AdminUser
	var session string
	err := h.oidcTransaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()
		if !now.Before(login.deadline) || login.started.After(now) ||
			login.deadline.After(login.started.Add(auth.MaxOIDCCheckInterval)) {
			return errStaleLogin
		}
		err := tx.Where("auth_source = ? AND oidc_issuer = ? AND oidc_subject = ?",
			db.AuthSourceOIDC, login.issuer, login.subject).First(&user).Error
		isNew := errors.Is(err, gorm.ErrRecordNotFound)
		if err != nil && !isNew {
			return err
		}
		id := oidcIdentity{login.issuer, login.subject}
		if (isNew && !login.started.After(h.firstDenials[id])) ||
			(user.OIDCNotBefore != nil && !login.started.After(*user.OIDCNotBefore)) {
			return errStaleLogin
		}
		if login.role == db.RoleNone || login.role == "" {
			if isNew {
				h.rememberFirstDenial(id, now)
				return nil
			}
			return applyOIDCChange(tx, &user, login.role, login.groupError, 0)
		}
		if login.refresh == "" {
			// A missing grant cannot create a session or preserve an old admin role.
			if !isNew && user.Role == db.RoleAdmin && login.role == db.RoleViewer {
				return applyOIDCChange(tx, &user, db.RoleViewer, "", 0)
			}
			return nil
		}
		var taken int64
		if err := tx.Model(&db.AdminUser{}).Where("username = ? AND id <> ?", login.username, user.ID).Count(&taken).Error; err != nil {
			return err
		}
		if isNew {
			if taken != 0 {
				return errUsernameTaken
			}
			user = db.AdminUser{AuthSource: db.AuthSourceOIDC, OIDCIssuer: login.issuer, OIDCSubject: &login.subject, OIDCNotBefore: &login.started}
		} else if user.Role != login.role {
			if err := applyOIDCChange(tx, &user, login.role, "", 0); err != nil {
				return err
			}
		} else if user.OIDCNotBefore == nil {
			if _, err := endOIDCSessions(tx, &user, 0); err != nil {
				return err
			}
		}
		if taken == 0 {
			user.Username = login.username
		}
		user.Role = login.role
		if err := tx.Save(&user).Error; err != nil {
			return err
		}
		record, raw, err := auth.NewSession(user.ID, now.Add(h.db.SessionLifetime))
		if err != nil {
			return err
		}
		record.OIDCDueAt = &login.deadline
		record.OIDCPolicy = login.policy
		record.OIDCCheckedAt = &record.CreatedAt
		grant := refreshGrant{Token: login.refresh, Nonce: login.nonce, Binding: record.TokenHash}
		record.OIDCRefresh, err = grant.seal(h.sso.store)
		if err != nil {
			return err
		}
		session = raw
		err = tx.Create(&record).Error
		if err != nil {
			return err
		}
		return tx.Create(&db.AuditEvent{Who: user.Username, Action: "oidc.login", Timestamp: now}).Error
	})
	if err != nil {
		return nil, "", err
	}
	return &user, session, nil
}

func (h *Handlers) RevokeSSOSessions(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		accountFailure(c, accountError("Invalid user ID"))
		return
	}
	cookie, err := c.Request.Cookie(h.sessionCookieName())
	if err != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	err = h.oidcTransaction(func(tx *gorm.DB) error {
		actor, err := auth.ValidateSession(tx, cookie.Value)
		if err != nil || actor.Role != db.RoleAdmin {
			return auth.ErrInvalidSession
		}
		var user db.AdminUser
		if err := tx.First(&user, id).Error; err != nil {
			return err
		}
		if user.AuthSource != db.AuthSourceOIDC {
			return accountError("Select an SSO account")
		}
		n, err := endOIDCSessions(tx, &user, 0)
		if err != nil {
			return err
		}
		return auditSSOSessions(tx, actor.Username, &user, "oidc.sessions_revoked", "admin_request", n)
	})
	if errors.Is(err, auth.ErrInvalidSession) {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	if err != nil {
		accountFailure(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
