package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"gorm.io/gorm"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/settings"
)

const (
	oidcRetryDelay     = 20 * time.Second
	oidcRefreshTimeout = 12 * time.Second
)

// Never present an old grant to a different issuer, client or mapping.
func (o *OIDCAuth) policy() string {
	p := o.opts
	data, _ := json.Marshal([]any{p.IssuerURL, p.ClientID, p.GroupsClaim, p.AdminGroup, p.ViewerGroup, p.Scopes, p.CheckInterval})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Only this sealed envelope survives a request. Bind it to one session,
// including when the provider does not return a replacement refresh token.
type refreshGrant struct{ Token, Nonce, Binding string }

func (g refreshGrant) seal(store *settings.Store) (string, error) {
	data, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	return store.Seal(string(data))
}

type oidcChecks struct {
	mu        sync.Mutex
	scheduled map[uint]bool
	running   map[uint]chan struct{}
}

// A recent protected request arms one check at the deadline. The check
// itself never rearms the timer, so idle clients do not keep an IdP alive.
func (h *Handlers) scheduleCheck(state *auth.SessionState, o *OIDCAuth) {
	delay := time.Until(*state.DueAt)
	if !state.Renewable || delay > min(time.Minute, o.opts.CheckInterval/3) {
		return
	}
	id := state.SessionID
	q := &h.checks
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.scheduled[id] {
		return
	}
	if q.scheduled == nil {
		q.scheduled = make(map[uint]bool)
	}
	q.scheduled[id] = true
	time.AfterFunc(delay, func() {
		q.mu.Lock()
		delete(q.scheduled, id)
		q.mu.Unlock()
		h.checkOIDC(id)
	})
}

// Share a rotation across the timer and concurrent requests. Every waiter
// must re-read the session after this returns, even on a successful exchange.
func (h *Handlers) checkOIDC(id uint) {
	q := &h.checks
	q.mu.Lock()
	if done := q.running[id]; done != nil {
		q.mu.Unlock()
		<-done
		return
	}
	if q.running == nil {
		q.running = make(map[uint]chan struct{})
	}
	done := make(chan struct{})
	q.running[id] = done
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		delete(q.running, id)
		close(done)
		q.mu.Unlock()
	}()
	h.refreshOIDC(id)
}

// Keep the network outside write transactions. A conditional lease also
// bounds retries across restarts. A lost browser connection must not discard
// a rotating grant already accepted by the provider.
func (h *Handlers) refreshOIDC(id uint) {
	o := h.ssoAuth()
	if o == nil || h.sso.store == nil {
		return
	}
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), oidcRefreshTimeout)
	defer cancel()
	var row db.AdminSession
	var user db.AdminUser
	lease := now.Add(oidcRetryDelay)
	err := h.oidcTransaction(func(tx *gorm.DB) error {
		claim := tx.Model(&db.AdminSession{}).
			Where("id = ? AND oidc_policy = ? AND expires_at > ? AND oidc_due_at <= ? AND (oidc_retry_at IS NULL OR oidc_retry_at <= ?)", id, o.policy(), now, now, now).
			Update("oidc_retry_at", lease)
		if claim.Error != nil {
			return claim.Error
		}
		if claim.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		if err := tx.First(&row, id).Error; err != nil {
			return err
		}
		return tx.Where("auth_source = ? AND oidc_issuer = ? AND oidc_subject IS NOT NULL AND oidc_not_before <= ?",
			db.AuthSourceOIDC, o.opts.IssuerURL, row.OIDCCheckedAt).First(&user, row.AdminID).Error
	})
	if err != nil {
		return
	}

	var grant refreshGrant
	plain, err := h.sso.store.Open(row.OIDCRefresh)
	if err != nil || json.Unmarshal([]byte(plain), &grant) != nil || grant.Binding != row.TokenHash || grant.Token == "" {
		h.finishCheck(row, lease, checkResult{endSession: true, reason: "grant_unreadable"})
		return
	}
	rt, err := o.ensureRuntime(ctx)
	if err != nil {
		h.providerError(o, err)
		return
	}
	ctx = oidc.ClientContext(ctx, rt.client)
	fresh, err := rt.oauth2.TokenSource(ctx, &oauth2.Token{RefreshToken: grant.Token}).Token()
	if err != nil {
		h.providerError(o, err)
		var rejected *oauth2.RetrieveError
		if errors.As(err, &rejected) && rejected.ErrorCode == "invalid_grant" && rejected.Response != nil &&
			(rejected.Response.StatusCode == http.StatusBadRequest || rejected.Response.StatusCode == http.StatusUnauthorized) {
			h.finishCheck(row, lease, checkResult{endSession: true, reason: "grant_rejected"})
		}
		return
	}

	// Save rotation before UserInfo or JWKS can fail. The old authorization
	// deadline remains expired until fresh evidence has been committed.
	if fresh.RefreshToken != "" && fresh.RefreshToken != grant.Token {
		grant.Token = fresh.RefreshToken
		sealed, err := grant.seal(h.sso.store)
		if err != nil {
			return
		}
		// Serialize this write with other sessions' read-then-write decisions
		// too. A separate SQLite writer can prevent a deferred transaction
		// from upgrading to a write lock.
		err = h.oidcTransaction(func(tx *gorm.DB) error {
			updated := checkRow(tx, row, lease).Update("oidc_refresh", sealed)
			if updated.Error != nil {
				return updated.Error
			}
			if updated.RowsAffected != 1 {
				return auth.ErrInvalidSession
			}
			return nil
		})
		if err != nil {
			return
		}
	}
	result, err := o.refreshedGroups(ctx, rt, fresh, *user.OIDCSubject, grant.Nonce, now)
	if err != nil {
		h.providerError(o, err)
		return
	}
	if result.role != "" {
		h.observeSSO(o, true, time.Now().UTC())
	}
	result.next = now.Add(o.opts.CheckInterval)
	h.finishCheck(row, lease, result)
}

type checkResult struct {
	endSession bool
	reason     string
	role       db.Role // Empty means a verified subject supplied inconclusive groups.
	next       time.Time
}

// A refresh response need not include an ID token. Prefer UserInfo fetched
// with this exchange's access token. Never consult the original token's claims.
func (o *OIDCAuth) refreshedGroups(ctx context.Context, rt *oidcRuntime, token *oauth2.Token, subject, nonce string, started time.Time) (checkResult, error) {
	reject := checkResult{endSession: true, reason: "unverified_identity"}
	if token.AccessToken == "" || !token.Expiry.IsZero() && !token.Expiry.After(time.Now()) {
		return reject, nil
	}
	var claims map[string]any
	if raw := token.Extra("id_token"); raw != nil {
		encoded, ok := raw.(string)
		if !ok || encoded == "" {
			return reject, nil
		}
		id, err := rt.verifier.Verify(ctx, encoded)
		if err != nil {
			return checkResult{}, errors.New("cannot verify refreshed identity")
		}
		if id.Issuer != o.opts.IssuerURL || id.Subject != subject || id.Nonce != "" && id.Nonce != nonce ||
			id.IssuedAt.After(time.Now().Add(time.Minute)) || id.Claims(&claims) != nil {
			return reject, nil
		}
		if azp, ok := claims["azp"]; ok && azp != o.opts.ClientID {
			return reject, nil
		}
		if id.IssuedAt.Before(started.Truncate(time.Second)) {
			claims = nil
		}
	}
	userInfo := rt.userInfo(ctx, token)
	if claims == nil && userInfo == nil {
		return reject, nil
	}
	groups, code := o.loginGroups(claims, subject, userInfo)
	switch code {
	case ssoErrUnavailable:
		return checkResult{}, errProviderUnavailable
	case ssoErrFailed:
		return reject, nil
	case ssoErrGroupsInvalid, ssoErrGroupsMissing:
		return checkResult{reason: code}, nil
	}
	return checkResult{role: o.roleFor(groups)}, nil
}

func checkRow(tx *gorm.DB, row db.AdminSession, lease time.Time) *gorm.DB {
	return tx.Model(&db.AdminSession{}).Where("id = ? AND token_hash = ? AND oidc_retry_at = ? AND expires_at > ?", row.ID, row.TokenHash, lease, time.Now().UTC())
}

// No Save/upsert of the session here. Logout, an administrative revocation,
// or another role decision can delete it while the network call is in flight.
func (h *Handlers) finishCheck(row db.AdminSession, lease time.Time, result checkResult) {
	h.sso.mu.RLock()
	defer h.sso.mu.RUnlock()
	o := h.sso.current
	if o == nil || row.OIDCPolicy != o.policy() {
		return
	}
	// On any database error the previous deadline remains in the past.
	_ = h.oidcTransaction(func(tx *gorm.DB) error {
		var n int64
		if err := checkRow(tx, row, lease).Count(&n).Error; err != nil || n != 1 {
			return err
		}
		var user db.AdminUser
		if err := tx.First(&user, row.AdminID).Error; err != nil {
			return err
		}
		if result.endSession {
			removed := checkRow(tx, row, lease).Delete(&db.AdminSession{})
			if removed.Error != nil || removed.RowsAffected != 1 {
				return removed.Error
			}
			return auditSSOSessions(tx, "system", &user, "oidc.session_ended", result.reason, 1)
		}
		if result.role != user.Role {
			if result.role != db.RoleViewer || user.Role != db.RoleAdmin {
				return applyOIDCChange(tx, &user, result.role, result.reason, 0)
			}
			if err := applyOIDCChange(tx, &user, db.RoleViewer, "", row.ID); err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		updated := checkRow(tx, row, lease).Updates(map[string]any{"oidc_checked_at": now, "oidc_due_at": result.next, "oidc_retry_at": nil})
		if updated.RowsAffected != 1 {
			return auth.ErrInvalidSession
		}
		return updated.Error
	})
}
