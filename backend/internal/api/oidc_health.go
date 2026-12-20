package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"gorm.io/gorm"

	"step-ca-webui/internal/db"
)

const (
	outageThreshold = time.Minute
	observationGap  = 10 * time.Minute
)

var errProviderUnavailable = errors.New("SSO provider unavailable")

// Classify at the HTTP boundary, before provider libraries turn status codes
// and arbitrary response bodies into error strings. A rejected grant, bad
// signature or bad group mapping is not an availability observation.
type providerTransport struct{ base http.RoundTripper }

func (t providerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r, err := t.base.RoundTrip(req)
	if err != nil {
		if errors.Is(req.Context().Err(), context.Canceled) {
			return nil, err
		}
		return nil, errProviderUnavailable
	}
	if r.StatusCode >= 500 || r.StatusCode == http.StatusRequestTimeout {
		r.Body.Close()
		return nil, errProviderUnavailable
	}
	return r, nil
}

func unavailable(err error) bool {
	return errors.Is(err, errProviderUnavailable) || errors.Is(err, context.DeadlineExceeded)
}

func (h *Handlers) providerError(o *OIDCAuth, err error) {
	if unavailable(err) {
		h.observeSSO(o, false, time.Now().UTC())
	}
}

// Failures must span a minute with no verified success. Ignore long gaps
// between samples before an incident opens. There is no independent polling.
func (h *Handlers) observeSSO(o *OIDCAuth, verified bool, at time.Time) {
	h.sso.mu.RLock()
	defer h.sso.mu.RUnlock()
	if h.sso.current != o {
		return
	}
	h.oidcMu.Lock()
	defer h.oidcMu.Unlock()
	var change *db.SSOAvailability
	err := h.db.DB.Transaction(func(tx *gorm.DB) error {
		var state db.SSOHealth
		if err := tx.Where("id = ?", 1).Take(&state).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		policy := o.policy()
		if state.Policy != policy {
			if state.ID != 0 && verified {
				// Do not report the replacement provider as a recovery of the previous one.
				return tx.Delete(&state).Error
			}
			state = db.SSOHealth{ID: 1, Policy: policy}
		}
		if at.Before(state.LastObservation) {
			return nil
		}
		wasDown := state.Unavailable
		if verified {
			if state.FirstFailure.IsZero() && !wasDown {
				return nil
			}
			state.FirstFailure = time.Time{}
			state.Unavailable = false
		} else if wasDown {
			return nil
		} else {
			if state.FirstFailure.IsZero() || at.Sub(state.LastObservation) > observationGap {
				state.FirstFailure = at
			}
			state.Unavailable = at.Sub(state.FirstFailure) >= outageThreshold
		}
		state.LastObservation = at
		if err := tx.Save(&state).Error; err != nil {
			return err
		}
		if wasDown == state.Unavailable {
			return nil
		}
		change = &db.SSOAvailability{Available: verified, Timestamp: at}
		action := "oidc.verification_unavailable"
		if verified {
			action = "oidc.verification_recovered"
		}
		return tx.Create(&db.AuditEvent{Who: "system", Action: action, Timestamp: at}).Error
	})
	if err != nil {
		log.Print("SSO verification status could not be recorded")
		return
	}
	if change != nil && h.db.OnSSOAvailability != nil {
		h.db.OnSSOAvailability(*change)
	}
}
