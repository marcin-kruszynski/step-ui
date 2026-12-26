package api

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/settings"
	"step-ca-webui/internal/web"
)

func TestOIDCGroupEvidence(t *testing.T) {
	o := NewOIDCAuth(OIDCOptions{AdminGroup: "ops", ViewerGroup: "read"}, "", nil)
	for _, test := range []struct {
		name  string
		claim any
		role  db.Role
		code  string
	}{
		{"empty list", []any{}, db.RoleNone, ""},
		{"unrelated", []any{"other"}, db.RoleNone, ""},
		{"single", "read", db.RoleViewer, ""},
		{"both", []any{"read", "ops"}, db.RoleAdmin, ""},
		{"blank", " ", "", ssoErrGroupsInvalid},
		{"null", nil, "", ssoErrGroupsInvalid},
		{"object", map[string]any{}, "", ssoErrGroupsInvalid},
		{"mixed", []any{"ops", 1}, "", ssoErrGroupsInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			groups, code := o.loginGroups(map[string]any{"groups": test.claim}, "alice", nil)
			if code != test.code || (code == "" && o.roleFor(groups) != test.role) {
				t.Fatal("unexpected mapping", code)
			}
		})
	}
	for _, test := range []struct {
		name string
		info map[string]any
		err  error
		code string
	}{
		{"missing", map[string]any{"sub": "alice"}, nil, ssoErrGroupsMissing},
		{"wrong subject", map[string]any{"sub": "bob", "groups": []any{}}, nil, ssoErrFailed},
		{"unavailable", nil, errProviderUnavailable, ssoErrUnavailable},
		{"matching", map[string]any{"sub": "alice", "groups": []any{"read"}}, nil, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			groups, code := o.loginGroups(map[string]any{"groups": []any{"ops"}}, "alice", func() (map[string]any, error) { return test.info, test.err })
			if code != test.code || (code == "" && o.roleFor(groups) != db.RoleViewer) {
				t.Fatal("unexpected UserInfo result", code)
			}
		})
	}
}

// Exercise the public routes and actual ID token verifier. Each client owns
// its cookie jar throughout the test, including subsequent identity reads.
func TestOIDCCallbackLifecycle(t *testing.T) {
	_, d := setupAuthHTTPTest(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "test", Algorithm: oidc.RS256}}}
	responses := make(chan map[string]any, 1)
	nonces := make(chan string, 1)
	mux := http.NewServeMux()
	mux.Handle("/", keys)
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		nonces <- q.Get("nonce")
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"state": {q.Get("state")}, "code": {"test"}}.Encode(), http.StatusFound)
	})
	provider := httptest.NewServer(mux)
	defer provider.Close()
	keys.SetIssuer(provider.URL)
	var offline atomic.Bool
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		claims := <-responses
		now := time.Now()
		claims["iss"], claims["nonce"] = provider.URL, <-nonces
		if _, ok := claims["aud"]; !ok {
			claims["aud"] = "ui"
		}
		claims["exp"] = now.Add(time.Hour).Unix()
		if _, ok := claims["iat"]; !ok {
			claims["iat"] = now.Unix()
		}
		data, _ := json.Marshal(claims)
		raw := oidctest.SignIDToken(key, "test", oidc.RS256, string(data))
		w.Header().Set("Content-Type", "application/json")
		response := map[string]any{"access_token": "test", "token_type": "Bearer", "id_token": raw}
		if claims["sub"] != "no-grant" {
			response["refresh_token"], _ = auth.GenerateSessionToken()
		}
		json.NewEncoder(w).Encode(response)
	})
	router := gin.New()
	app := httptest.NewUnstartedServer(router)
	origin := "http://" + app.Listener.Addr().String()
	h := ssoTestHandler(t, d)
	mgr := h.sso
	secret, err := auth.GenerateSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	mgr.set(NewOIDCAuth(OIDCOptions{IssuerURL: provider.URL, ClientID: "ui", ClientSecret: secret,
		RedirectURL: origin + "/api/auth/oidc/callback", AdminGroup: "ops", ViewerGroup: "read"}, origin, catrust.New("", "")))
	h.SetSSO(mgr)
	SetupRoutes(router, h, origin)
	web.Register(router, nil, nil)
	app.Start()
	defer app.Close()

	signIn := func(subject string, extra map[string]any, want string) *http.Client {
		t.Helper()
		extra["sub"], extra["preferred_username"] = subject, "sso-user"
		responses <- extra
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, Timeout: 5 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Path == "/" || req.URL.Path == "/login" {
				return http.ErrUseLastResponse
			}
			if len(via) > 4 {
				return errors.New("redirect loop")
			}
			return nil
		}}
		resp, err := c.Get(origin + "/api/auth/oidc/login")
		if err != nil {
			t.Fatal("login failed")
		}
		defer resp.Body.Close()
		target := origin + "/"
		if want != "" {
			target = origin + "/login?sso_error=" + want
		}
		if resp.StatusCode != 302 || resp.Header.Get("Location") != target {
			t.Fatalf("expected login result %q", want)
		}
		if want != "" {
			redirect, err := c.Get(target)
			if err != nil {
				t.Fatal("login error redirect failed")
			}
			redirect.Body.Close()
			if redirect.StatusCode != 302 || redirect.Header.Get("Location") != "/?sso_error="+url.QueryEscape(want) {
				t.Fatal("incorrect return to local login")
			}
		}
		return c
	}
	check := func(c *http.Client, role db.Role) {
		t.Helper()
		resp, err := c.Get(origin + "/api/auth/me")
		if err != nil {
			t.Fatal("identity request failed")
		}
		defer resp.Body.Close()
		if role == "" {
			if resp.StatusCode != 401 {
				t.Fatalf("expected sign-out, got %d", resp.StatusCode)
			}
			return
		}
		var user struct{ Role db.Role }
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&user) != nil || user.Role != role {
			t.Fatalf("expected %s", role)
		}
	}
	// Without UserInfo only a newly issued, verified ID token can confirm groups.
	o := mgr.Current()
	rt, err := o.ensureRuntime(t.Context())
	if err != nil {
		t.Fatal("test discovery")
	}
	now := time.Now().UTC()
	for _, tc := range []struct {
		sub, nonce string
		age        time.Duration
		rejected   bool
	}{
		{"one", "", 0, false},
		{"one", "original", 0, false},
		{"one", "different", 0, true},
		{"two", "", 0, true},
		{"one", "", time.Minute, true},
	} {
		claims, _ := json.Marshal(map[string]any{"iss": provider.URL, "aud": "ui", "sub": tc.sub, "nonce": tc.nonce,
			"iat": now.Add(-tc.age).Unix(), "exp": now.Add(time.Hour).Unix(), "groups": []string{"read"}})
		signed := oidctest.SignIDToken(key, "test", oidc.RS256, string(claims))
		fresh := (&oauth2.Token{AccessToken: "test"}).WithExtra(map[string]any{"id_token": signed})
		result, err := o.refreshedGroups(t.Context(), rt, fresh, "one", "original", now)
		if err != nil || result.endSession != tc.rejected || !tc.rejected && result.role != db.RoleViewer {
			t.Fatal("unexpected refreshed identity")
		}
	}
	check(signIn("no-grant", map[string]any{"groups": "ops"}, ssoErrRefreshMissing), "")
	check(signIn("new", map[string]any{"groups": []string{}}, ssoErrNotAuthorized), "")
	var n int64
	if err := d.DB.Model(&db.AdminUser{}).Where("auth_source = ?", db.AuthSourceOIDC).Count(&n).Error; err != nil || n != 0 {
		t.Fatal("denial created an account")
	}
	a := signIn("one", map[string]any{"groups": []string{"ops"}}, "")
	b := signIn("one", map[string]any{"groups": "ops"}, "")
	check(a, db.RoleAdmin)
	check(b, db.RoleAdmin)
	for _, tc := range []struct {
		claims map[string]any
		code   string
	}{
		{map[string]any{}, ssoErrGroupsMissing},
		{map[string]any{"groups": []any{nil, "read"}}, ssoErrGroupsInvalid},
	} {
		check(signIn("one", tc.claims, tc.code), "")
		check(a, "")
		check(b, "")
		var retained db.AdminUser
		if d.DB.Where("oidc_subject = ?", "one").First(&retained).Error != nil || retained.Role != db.RoleAdmin {
			t.Fatal("unconfirmed groups changed role")
		}
		a = signIn("one", map[string]any{"groups": "ops"}, "")
		b = signIn("one", map[string]any{"groups": "ops"}, "")
		check(a, db.RoleAdmin)
		check(b, db.RoleAdmin)
	}
	check(signIn("one", map[string]any{"groups": "ops", "iat": time.Now().Add(-time.Hour).Unix()}, ssoErrExpired), "")
	check(signIn("one", map[string]any{"aud": "another-client"}, ssoErrFailed), "")
	check(signIn("other", map[string]any{"groups": []string{}}, ssoErrNotAuthorized), "")
	check(a, db.RoleAdmin)
	check(b, db.RoleAdmin)
	check(signIn("one", map[string]any{"groups": []string{}}, ssoErrNotAuthorized), "")
	check(a, "")
	check(b, "")
	var user db.AdminUser
	if d.DB.Where("oidc_subject = ?", "one").First(&user).Error != nil || user.Role != db.RoleNone {
		t.Fatal("expected retained identity without access")
	}
	c := signIn("one", map[string]any{"groups": "ops"}, "")
	check(c, db.RoleAdmin)
	check(a, "")
	viewer := signIn("one", map[string]any{"groups": "read"}, "")
	check(c, "")
	check(viewer, db.RoleViewer)
	check(signIn("one", map[string]any{"groups": []string{"unrelated"}}, ssoErrNotAuthorized), "")
	check(viewer, "")
	if d.DB.First(&user, user.ID).Error != nil || user.Role != db.RoleNone {
		t.Fatal("recovery did not preserve the account")
	}
	recovered := signIn("one", map[string]any{"groups": "read"}, "")
	check(recovered, db.RoleViewer)
	// Discovery is cached. An outage at the code exchange cannot identify a
	// user, invalidate the existing session or extend it.
	var before, after db.AdminSession
	if d.DB.Where("admin_id = ?", user.ID).First(&before).Error != nil {
		t.Fatal("missing recovery session")
	}
	offline.Store(true)
	check(signIn("one", map[string]any{}, ssoErrUnavailable), "")
	check(recovered, db.RoleViewer)
	if d.DB.First(&after, before.ID).Error != nil || !before.ExpiresAt.Equal(after.ExpiresAt) {
		t.Fatal("outage changed session expiry")
	}
}

func testOIDC() *OIDCAuth {
	return NewOIDCAuth(OIDCOptions{IssuerURL: "https://issuer.example.test", ClientID: "app", AdminGroup: "ops", ViewerGroup: "read"}, "https://step-ui.example.test", nil)
}

func ssoTestHandler(t *testing.T, d *db.Database) *Handlers {
	t.Helper()
	store, err := settings.Open(d.DB, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlers(d, nil)
	h.SetSSO(&SSOManager{store: store, current: testOIDC()})
	return h
}

func verifiedLogin(role db.Role) oidcLogin {
	now := time.Now().UTC()
	grant, _ := auth.GenerateSessionToken()
	return oidcLogin{refresh: grant, policy: testOIDC().policy(), issuer: "https://issuer.example.test", subject: "subject", username: "synthetic", role: role,
		started: now, deadline: now.Add(auth.MaxOIDCCheckInterval)}
}

func TestOIDCDenialBeforeFirstProvisioning(t *testing.T) {
	_, d := setupAuthHTTPTest(t)
	h := ssoTestHandler(t, d)
	for _, role := range []db.Role{"", db.RoleNone} {
		pending := verifiedLogin(db.RoleAdmin)
		pending.subject += string(role)
		pending.username += string(role)
		deny := verifiedLogin(role)
		deny.subject = pending.subject
		if _, session, err := h.finishOIDCLogin(deny); err != nil || session != "" {
			t.Fatal("expected a refusal without a session")
		}
		if _, _, err := h.finishOIDCLogin(pending); !errors.Is(err, errStaleLogin) {
			t.Fatal("an earlier sign-in created an account after denial")
		}
		var count int64
		if d.DB.Model(&db.AdminUser{}).Where("oidc_subject = ?", pending.subject).Count(&count).Error != nil || count != 0 {
			t.Fatal("denial created an account")
		}
		fresh := verifiedLogin(db.RoleViewer)
		fresh.subject, fresh.username = pending.subject, pending.username
		if _, session, err := h.finishOIDCLogin(fresh); err != nil || session == "" {
			t.Fatal("fresh confirmation did not restore sign-in")
		}
	}
}

func TestOIDCSessionDeadlineAndRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "private.db")
		d, err := db.NewDatabase(path)
		if err != nil {
			t.Fatal(err)
		}
		h := ssoTestHandler(t, d)
		login := verifiedLogin(db.RoleViewer)
		time.Sleep(15 * time.Second)
		_, token, err := h.finishOIDCLogin(login)
		if err != nil {
			t.Fatal(err)
		}
		check := func(valid bool) {
			t.Helper()
			_, err := auth.ValidateSession(d.DB, token)
			if (err == nil) != valid {
				t.Fatalf("expected valid=%t", valid)
			}
		}
		check(true)
		conn, _ := d.DB.DB()
		conn.Close()
		d, err = db.NewDatabase(path)
		if err != nil {
			t.Fatal(err)
		}
		conn, _ = d.DB.DB()
		defer conn.Close()
		time.Sleep(5*time.Minute - 16*time.Second)
		check(true)
		time.Sleep(time.Second)
		check(false)
		if _, _, err := NewHandlers(d, nil).finishOIDCLogin(login); !errors.Is(err, errStaleLogin) {
			t.Fatal("expired callback accepted")
		}
	})
}

func TestOIDCIdentityIsolationAndConcurrentRevocation(t *testing.T) {
	_, d := setupAuthHTTPTest(t)
	h := ssoTestHandler(t, d)
	otherIssuer := verifiedLogin(db.RoleViewer)
	otherIssuer.issuer, otherIssuer.username = "https://second.example.test", "second"
	_, unrelated, err := h.finishOIDCLogin(otherIssuer)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []db.Role{db.RoleNone, "", db.RoleViewer} {
		user, first, err := h.finishOIDCLogin(verifiedLogin(db.RoleAdmin))
		if err != nil {
			t.Fatal(err)
		}
		pending := verifiedLogin(db.RoleAdmin)
		decision := verifiedLogin(role)
		decision.username = otherIssuer.username
		start := make(chan struct{})
		var wg sync.WaitGroup
		var results [2]error
		var sessions [2]string
		for i, attempt := range []oidcLogin{pending, decision} {
			wg.Go(func() {
				<-start
				_, sessions[i], results[i] = h.finishOIDCLogin(attempt)
			})
		}
		close(start)
		wg.Wait()
		if results[1] != nil || (results[0] != nil && !errors.Is(results[0], errStaleLogin)) {
			t.Fatal("concurrent decision", results)
		}
		if _, _, err = h.finishOIDCLogin(pending); !errors.Is(err, errStaleLogin) {
			t.Fatal("late grant restored access")
		}
		for _, token := range []string{first, sessions[0]} {
			if _, err := auth.ValidateSession(d.DB, token); !errors.Is(err, auth.ErrInvalidSession) {
				t.Fatal("old session survived")
			}
		}
		if _, err := auth.ValidateSession(d.DB, unrelated); err != nil {
			t.Fatal("different issuer affected")
		}
		want := role
		if role == "" {
			want = db.RoleAdmin
		}
		var stored db.AdminUser
		if d.DB.First(&stored, user.ID).Error != nil || stored.Role != want || stored.Username != "synthetic" {
			t.Fatal("wrong identity or role")
		}
		if role == db.RoleViewer {
			if current, err := auth.ValidateSession(d.DB, sessions[1]); err != nil || current.Role != db.RoleViewer {
				t.Fatal("downgrade failed")
			}
		} else if sessions[1] != "" {
			t.Fatal("denial issued a session")
		}
	}
}

func TestRevokeSSOSessionsAuthorizationAndRollback(t *testing.T) {
	_, d := setupAuthHTTPTest(t)
	h := ssoTestHandler(t, d)
	const origin = "https://step-ui.example.test"
	router := gin.New()
	SetupRoutes(router, h, origin)
	var local db.AdminUser
	if d.DB.First(&local).Error != nil {
		t.Fatal("missing local account")
	}
	operator, err := auth.CreateSession(d.DB, local.ID)
	if err != nil {
		t.Fatal(err)
	}
	target, first, err := h.finishOIDCLogin(verifiedLogin(db.RoleViewer))
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := h.finishOIDCLogin(verifiedLogin(db.RoleViewer))
	if err != nil {
		t.Fatal(err)
	}
	revoke := func(id uint, token, from string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/users/%d/revoke-sessions", id), nil)
		if from != "" {
			req.Header.Set("Origin", from)
		}
		if token != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("HTTP %d, want %d", rec.Code, want)
		}
	}
	revoke(target.ID, "", origin, 401)
	revoke(target.ID, first, origin, 403)
	revoke(target.ID, operator, "", 403)
	revoke(target.ID, operator, "https://other.example.test", 403)
	revoke(local.ID, operator, origin, 400)
	revoke(0, operator, origin, 400)
	revoke(target.ID+999, operator, origin, 404)
	if err := d.DB.Exec("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'test rollback'); END").Error; err != nil {
		t.Fatal(err)
	}
	revoke(target.ID, operator, origin, 500)
	for _, role := range []db.Role{db.RoleAdmin, db.RoleNone, ""} {
		if _, token, err := h.finishOIDCLogin(verifiedLogin(role)); err == nil || token != "" {
			t.Fatal("audit rollback failed")
		}
	}
	if err := d.DB.Exec("DROP TRIGGER reject_audit").Error; err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{first, second} {
		if user, err := auth.ValidateSession(d.DB, token); err != nil || user.Role != db.RoleViewer {
			t.Fatal("failed transaction changed membership")
		}
	}
	pending := verifiedLogin(db.RoleViewer)
	revoke(target.ID, operator, origin, 204)
	if _, _, err = h.finishOIDCLogin(pending); !errors.Is(err, errStaleLogin) {
		t.Fatal("late callback after manual revocation")
	}
	for _, token := range []string{first, second} {
		if _, err := auth.ValidateSession(d.DB, token); !errors.Is(err, auth.ErrInvalidSession) {
			t.Fatal("previous session still active")
		}
	}
	if _, err := auth.ValidateSession(d.DB, operator); err != nil {
		t.Fatal("operator signed out")
	}
	var events []db.AuditEvent
	if err := d.DB.Where("action = ?", "oidc.sessions_revoked").Find(&events).Error; err != nil || len(events) != 1 ||
		events[0].Who != local.Username || events[0].TargetUsername != target.Username || events[0].SessionsEnded == nil || *events[0].SessionsEnded != 2 || events[0].SSOReason != "admin_request" || publicAuditEntry(events[0]).TargetUserID != uint64(target.ID) {
		t.Fatal("unexpected session audit")
	}
	again, _, err := h.finishOIDCLogin(verifiedLogin(db.RoleViewer))
	if err != nil || again.ID != target.ID {
		t.Fatal("account was not retained")
	}
}
