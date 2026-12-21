package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

func TestOIDCOutageLifecycleSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.db")
	transitions := make(chan db.SSOAvailability, 128)
	open := func() (*Handlers, func()) {
		d, err := db.NewDatabase(path)
		if err != nil {
			t.Fatal(err)
		}
		d.OnSSOAvailability = func(e db.SSOAvailability) { transitions <- e }
		h := NewHandlers(d, nil)
		h.SetSSO(&SSOManager{current: testOIDC()})
		conn, _ := d.DB.DB()
		return h, func() { conn.Close() }
	}
	now := time.Now().UTC()
	h, closeDB := open()
	observe := func(ok bool, offset time.Duration) { h.observeSSO(h.ssoAuth(), ok, now.Add(offset)) }
	burst := func(ok bool, offset time.Duration) {
		var wg sync.WaitGroup
		for range 24 {
			wg.Go(func() { observe(ok, offset) })
		}
		wg.Wait()
	}
	burst(false, 0)
	observe(false, 59*time.Second)
	if len(transitions) != 0 {
		t.Fatal("premature outage")
	}
	closeDB()
	h, closeDB = open()
	burst(false, time.Minute)
	burst(false, 2*time.Minute)
	if len(transitions) != 1 || (<-transitions).Available {
		t.Fatal("expected exactly one outage")
	}
	closeDB()
	h, closeDB = open()
	defer closeDB()
	burst(false, 3*time.Minute)
	burst(true, 4*time.Minute)
	if len(transitions) != 1 || !(<-transitions).Available {
		t.Fatal("expected one recovery")
	}
	observe(false, 5*time.Minute)
	observe(true, 5*time.Minute+time.Second)
	observe(false, 7*time.Minute)
	observe(false, 20*time.Minute)
	if len(transitions) != 0 {
		t.Fatal("unrelated samples formed a new incident")
	}
	var history []db.AuditEvent
	if h.db.DB.Order("id").Find(&history).Error != nil || len(history) != 2 {
		t.Fatal("wrong number of transitions")
	}
	for i, action := range []string{"oidc.verification_unavailable", "oidc.verification_recovered"} {
		event := history[i]
		entry := publicAuditEntry(event)
		if event.Action != action || event.Who != "system" || event.Details != "" || event.TargetUserID != 0 || entry.Reason == "" {
			t.Fatal("unsafe or missing audit entry")
		}
	}
}

func TestOIDCOutageRequiresCommittedAudit(t *testing.T) {
	f := newRefreshFixture(t)
	d := f.h.db
	hits := 0
	d.OnSSOAvailability = func(db.SSOAvailability) { hits++ }
	record := func(ok bool, offset int) { f.h.observeSSO(f.h.ssoAuth(), ok, time.Unix(int64(100+offset), 0).UTC()) }
	record(false, 0)
	if d.DB.Exec("CREATE TRIGGER reject_outage BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'rollback'); END").Error != nil {
		t.Fatal("trigger")
	}
	record(false, 60)
	if hits != 0 {
		t.Fatal("alert escaped rollback")
	}
	if d.DB.Exec("DROP TRIGGER reject_outage").Error != nil {
		t.Fatal("drop trigger")
	}
	record(false, 61)
	if hits != 1 {
		t.Fatal("transition lost after rollback")
	}
}

func TestOIDCProviderSignalsAndSessionAudit(t *testing.T) {
	for _, test := range []struct {
		mode, action, reason string
		ended                int64
		status               int
	}{
		{"invalid_grant", "oidc.session_ended", "grant_rejected", 1, 401},
		{"mismatch", "oidc.session_ended", "unverified_identity", 1, 401},
		{"viewer", "oidc.role_changed", "downgrade_continued", 1, 200},
		{"empty", "oidc.access_revoked", "no_allowed_group", 2, 401},
		{"missing", "oidc.groups_unconfirmed", "groups_missing", 2, 401},
		{"bad", "oidc.groups_unconfirmed", "groups_invalid", 2, 401},
	} {
		t.Run(test.mode, func(t *testing.T) {
			f := newRefreshFixture(t)
			token, row := f.login(t)
			f.login(t)
			// Exclude expired sessions even though the cleanup deletes their rows.
			if _, err := auth.CreateSessionWithDuration(f.h.db.DB, row.AdminID, -time.Hour); err != nil {
				t.Fatal(err)
			}
			f.mode.Store(test.mode)
			f.due(t, row)
			f.check(t, token, test.status)
			var event db.AuditEvent
			d := f.h.db.DB
			if d.Where("action = ?", test.action).Take(&event).Error != nil {
				t.Fatal("missing event")
			}
			if event.Who != "system" || event.TargetUserID != row.AdminID || event.TargetUsername != "synthetic" || event.SSOReason != test.reason || event.SessionsEnded == nil || *event.SessionsEnded != test.ended || event.Details != "" {
				t.Fatal("incorrect audit")
			}
			var outage int64
			if err := d.Model(&db.SSOHealth{}).Where("unavailable = ? OR first_failure > ?", true, time.Time{}).Count(&outage).Error; err != nil || outage != 0 {
				t.Fatal("identity event counted as outage")
			}
			var local db.AdminUser
			if d.Where("auth_source = ?", db.AuthSourceLocal).First(&local).Error != nil {
				t.Fatal("operator")
			}
			admin, err := auth.CreateSession(d, local.ID)
			if err != nil {
				t.Fatal(err)
			}
			res := f.request(admin, http.MethodGet, "/api/audit?action=session&q=synthetic")
			var list struct {
				Events []auditEntry `json:"events"`
			}
			if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &list) != nil || len(list.Events) == 0 || list.Events[0].TargetUsername != "synthetic" || list.Events[0].Reason == "" {
				t.Fatal("not visible in audit")
			}
			for _, bad := range []string{"private provider diagnostic", token, f.first, f.second, f.access, "enc:v1:"} {
				if strings.Contains(res.Body.String(), bad) {
					t.Fatal("sensitive audit output")
				}
			}
		})
	}
}

func TestOIDCHealthSignalsThroughMiddleware(t *testing.T) {
	f := newRefreshFixture(t)
	token, row := f.login(t)
	var changes []bool
	f.h.db.OnSSOAvailability = func(ev db.SSOAvailability) { changes = append(changes, ev.Available) }
	f.h.observeSSO(f.h.ssoAuth(), false, time.Now().UTC().Add(-65*time.Second))
	f.mode.Store("unavailable")
	f.due(t, row)
	f.check(t, token, 503)
	f.check(t, token, 503)
	if len(changes) != 1 || changes[0] {
		t.Fatal("expected outage on HTTP 503 after threshold")
	}
	f.mode.Store("ok")
	f.due(t, row)
	f.check(t, token, 200)
	if len(changes) != 2 || !changes[1] {
		t.Fatal("expected verified recovery")
	}
}

func TestSSOAuditUsesFixedReasons(t *testing.T) {
	n := int64(0)
	e := publicAuditEntry(db.AuditEvent{Action: "oidc.sessions_revoked", TargetUserID: 11, SSOReason: "private diagnostic", Details: "private diagnostic", SessionsEnded: &n})
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "private") || e.Reason != "" || e.SessionsEnded == nil || *e.SessionsEnded != 0 {
		t.Fatal("untrusted detail or missing zero count")
	}
}

func TestOIDCSelfLogoutAndAccountRemovalAudit(t *testing.T) {
	f := newRefreshFixture(t)
	first, row := f.login(t)
	f.login(t)
	if res := f.request(first, "POST", "/api/auth/logout"); res.Code != http.StatusOK {
		t.Fatalf("logout status %d", res.Code)
	}
	d := f.h.db.DB
	var event db.AuditEvent
	if err := d.Where("action = ?", "admin.logout").Take(&event).Error; err != nil ||
		event.Who != "synthetic" || event.TargetUserID != row.AdminID || event.SessionsEnded == nil ||
		*event.SessionsEnded != 1 || event.SSOReason != "user_logout" {
		t.Fatal("missing or inaccurate self-logout event")
	}
	var admin db.AdminUser
	if d.Where("auth_source = ?", db.AuthSourceLocal).First(&admin).Error != nil {
		t.Fatal("missing local operator")
	}
	operator, err := auth.CreateSession(d, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r := f.request(operator, "DELETE", fmt.Sprintf("/api/users/%d", row.AdminID)); r.Code != 200 {
		t.Fatalf("removal status %d", r.Code)
	}
	var deleted db.AuditEvent
	if err := d.Where("action = ?", "oidc.sessions_revoked").Take(&deleted).Error; err != nil ||
		deleted.Who != admin.Username || deleted.TargetUsername != "synthetic" || deleted.SessionsEnded == nil ||
		*deleted.SessionsEnded != 1 || deleted.SSOReason != "account_removed" {
		t.Fatal("missing or inaccurate removal event")
	}
}
