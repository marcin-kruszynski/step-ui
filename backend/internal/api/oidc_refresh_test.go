package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/settings"
)

// A refresh-only issuer. Intentionally omit the ID token and require the
// newly issued access token at UserInfo. All keys and grants are disposable.
type refreshFixture struct {
	h                     *Handlers
	router                *gin.Engine
	issuer                string
	calls                 atomic.Int32
	infos                 atomic.Int32
	mode                  atomic.Value
	gate                  chan struct{}
	entered               chan struct{}
	first, second, access string
	dir                   string
}

func newRefreshFixture(t *testing.T) *refreshFixture {
	t.Helper()
	_, d := setupAuthHTTPTest(t)
	f := &refreshFixture{h: NewHandlers(d, nil), gate: make(chan struct{}), entered: make(chan struct{}), dir: t.TempDir()}
	f.mode.Store("ok")
	f.first, _ = auth.GenerateSessionToken()
	f.second, _ = auth.GenerateSessionToken()
	f.access, _ = auth.GenerateSessionToken()
	server := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.issuer = "http://" + server.Listener.Addr().String()
	server.Start()
	t.Cleanup(server.Close)
	f.restart(t)
	return f
}

func (f *refreshFixture) restart(t *testing.T) {
	t.Helper()
	store, err := settings.Open(f.h.db.DB, "", f.dir)
	if err != nil {
		t.Fatal(err)
	}
	o := NewOIDCAuth(OIDCOptions{IssuerURL: f.issuer, ClientID: "app", AdminGroup: "ops", ViewerGroup: "read", CheckInterval: 30 * time.Second}, "https://ui.example.test", catrust.New("", ""))
	f.h = NewHandlers(f.h.db, nil)
	f.h.SetSSO(&SSOManager{store: store, current: o})
	f.router = gin.New()
	SetupRoutes(f.router, f.h, "https://ui.example.test")
}

func (f *refreshFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	mode := f.mode.Load().(string)
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		json.NewEncoder(w).Encode(map[string]any{"issuer": f.issuer, "authorization_endpoint": f.issuer + "/auth", "token_endpoint": f.issuer + "/token", "userinfo_endpoint": f.issuer + "/info", "jwks_uri": f.issuer + "/keys"})
	case "/token":
		n := f.calls.Add(1)
		if mode == "unavailable" {
			w.WriteHeader(503)
			return
		}
		want := f.first
		if n > 1 && mode == "require-rotated" {
			want = f.second
		}
		if r.Method != "POST" || r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != want || mode == "invalid_grant" {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "private provider diagnostic"})
			return
		}
		response := map[string]any{"access_token": f.access, "token_type": "Bearer", "expires_in": 120}
		if mode != "no-rotation" {
			response["refresh_token"] = f.second
		}
		json.NewEncoder(w).Encode(response)
	case "/info":
		f.infos.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+f.access {
			w.WriteHeader(401)
			return
		}
		claims := map[string]any{"sub": "subject", "groups": []string{"ops"}}
		switch mode {
		case "pause":
			close(f.entered)
			select {
			case <-f.gate:
			case <-time.After(5 * time.Second):
				w.WriteHeader(503)
				return
			}
			claims["groups"] = []string{}
		case "info-unavailable":
			w.WriteHeader(503)
			return
		case "mismatch":
			claims["sub"] = "different"
		case "issuer":
			claims["iss"] = "https://different.example.test"
		case "empty":
			claims["groups"] = []string{}
		case "missing":
			delete(claims, "groups")
		case "bad":
			claims["groups"] = []any{"ops", 42}
		case "viewer":
			claims["groups"] = []string{"read"}
		}
		json.NewEncoder(w).Encode(claims)
	default:
		w.WriteHeader(404)
	}
}

func (f *refreshFixture) login(t *testing.T) (string, db.AdminSession) {
	t.Helper()
	login := verifiedLogin(db.RoleAdmin)
	login.issuer = f.issuer
	login.policy = f.h.ssoAuth().policy()
	login.refresh = f.first
	login.deadline = login.started.Add(30 * time.Second)
	user, session, err := f.h.finishOIDCLogin(login)
	if err != nil {
		t.Fatal(err)
	}
	var row db.AdminSession
	if err = f.h.db.DB.Where("admin_id = ?", user.ID).Last(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.OIDCRefresh == "" || strings.Contains(row.OIDCRefresh, f.first) {
		t.Fatal("unprotected grant")
	}
	raw, err := json.Marshal(row)
	if err != nil || strings.Contains(string(raw), row.OIDCRefresh) || strings.Contains(string(raw), row.TokenHash) {
		t.Fatal("exposed grant metadata")
	}
	return session, row
}

func (f *refreshFixture) due(t *testing.T, row db.AdminSession) {
	t.Helper()
	if err := f.h.db.DB.Model(&row).Updates(map[string]any{"oidc_due_at": time.Now().UTC().Add(-time.Second), "oidc_retry_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *refreshFixture) request(token, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	r.Header.Set("Origin", "https://ui.example.test")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	return rec
}

func (f *refreshFixture) check(t *testing.T, token string, want int) {
	t.Helper()
	rec := f.request(token, "GET", "/api/auth/me")
	if rec.Code != want {
		t.Fatalf("identity status %d, want %d", rec.Code, want)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("unexpected session replacement")
	}
	for _, secret := range []string{f.first, f.second, f.access, token, "private provider diagnostic", "enc:v1:"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatal("sensitive data in identity response")
		}
	}
}

func TestOIDCRotationAndConcurrentRequests(t *testing.T) {
	f := newRefreshFixture(t)
	token, row := f.login(t)
	f.check(t, token, 200)
	if f.calls.Load() != 0 {
		t.Fatal("early refresh")
	}
	f.due(t, row)
	if _, err := auth.ValidateSession(f.h.db.DB, token); err == nil {
		t.Fatal("overdue direct validation authorized")
	}
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			res := f.request(token, "GET", "/api/auth/me")
			if res.Code != 200 || res.Header().Get("Set-Cookie") != "" {
				t.Errorf("concurrent result %d", res.Code)
			}
		})
	}
	wg.Wait()
	if f.calls.Load() != 1 || f.infos.Load() != 1 {
		t.Fatal("shared refresh failed")
	}
	var after db.AdminSession
	if f.h.db.DB.First(&after, row.ID).Error != nil || after.OIDCRefresh == row.OIDCRefresh || after.TokenHash != row.TokenHash || !after.ExpiresAt.Equal(row.ExpiresAt) {
		t.Fatal("rotation changed the session or skipped grant replacement")
	}
	f.restart(t)
	f.mode.Store("require-rotated")
	f.due(t, row)
	f.check(t, token, 200)
	if f.calls.Load() != 2 {
		t.Fatal("expected second refresh after restart")
	}
}

func TestOIDCVerificationOutcomes(t *testing.T) {
	for _, test := range []struct {
		mode          string
		status, other int
		role          db.Role
	}{
		{"invalid_grant", 401, 200, db.RoleAdmin},
		{"mismatch", 401, 200, db.RoleAdmin},
		{"issuer", 401, 200, db.RoleAdmin},
		{"empty", 401, 401, db.RoleNone},
		{"missing", 401, 401, db.RoleAdmin},
		{"bad", 401, 401, db.RoleAdmin},
		{"viewer", 200, 401, db.RoleViewer},
		{"no-rotation", 200, 200, db.RoleAdmin},
	} {
		t.Run(test.mode, func(t *testing.T) {
			f := newRefreshFixture(t)
			token, row := f.login(t)
			other, _ := f.login(t)
			f.mode.Store(test.mode)
			f.due(t, row)
			if test.mode == "viewer" {
				res := f.request(token, "GET", "/api/users")
				if res.Code != 403 || res.Header().Get("X-Step-UI-Role") != "viewer" {
					t.Fatal("admin request reached handler after downgrade")
				}
			}
			f.check(t, token, test.status)
			f.check(t, other, test.other)
			var owner db.AdminUser
			if f.h.db.DB.First(&owner, row.AdminID).Error != nil || owner.Role != test.role {
				t.Fatal("wrong role")
			}
			if f.calls.Load() != 1 {
				t.Fatal("unexpected retries")
			}
			if test.mode == "no-rotation" || test.mode == "viewer" {
				f.due(t, row)
				f.mode.Store("require-rotated")
				if test.mode == "no-rotation" {
					f.mode.Store("no-rotation")
					f.check(t, token, 200)
				} else {
					f.check(t, token, 401) // a later promotion requires a new sign-in
				}
			}
		})
	}
}

func TestOIDCFailureDoesNotExtendSessionOrLoseRotation(t *testing.T) {
	for _, mode := range []string{"unavailable", "info-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f := newRefreshFixture(t)
			token, row := f.login(t)
			f.mode.Store(mode)
			f.due(t, row)
			for range 3 {
				res := f.request(token, "GET", "/api/users")
				if res.Code != 503 || res.Header().Get("Retry-After") != "20" {
					t.Fatal("operation should be blocked")
				}
			}
			if f.calls.Load() != 1 {
				t.Fatal("repeated exchange during backoff")
			}
			if _, err := auth.ValidateSession(f.h.db.DB, token); err == nil {
				t.Fatal("access extended on error")
			}
			f.restart(t)
			f.check(t, token, 503)
			if f.calls.Load() != 1 {
				t.Fatal("restart skipped backoff")
			}
			f.due(t, row)
			if mode == "info-unavailable" {
				f.mode.Store("require-rotated")
			} else {
				f.mode.Store("ok")
			}
			f.check(t, token, 200)
		})
	}
}

func TestOIDCInFlightRefreshCannotUndoLogout(t *testing.T) {
	for _, admin := range []bool{false, true} {
		t.Run(fmt.Sprintf("admin=%t", admin), func(t *testing.T) {
			f := newRefreshFixture(t)
			token, row := f.login(t)
			actor, _ := f.login(t)
			f.mode.Store("pause")
			f.due(t, row)
			result := make(chan int, 1)
			go func() { result <- f.request(token, "GET", "/api/auth/me").Code }()
			select {
			case <-f.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("no refresh")
			}
			if admin {
				if f.request(actor, "POST", fmt.Sprintf("/api/users/%d/revoke-sessions", row.AdminID)).Code != 204 {
					t.Fatal("admin revocation")
				}
			} else if f.request(token, "POST", "/api/auth/logout").Code != 200 {
				t.Fatal("logout during check")
			}
			current, _ := f.login(t)
			close(f.gate)
			if <-result != 401 {
				t.Fatal("old session restored")
			}
			f.check(t, current, 200)
		})
	}
}

func TestOIDCIntervalSettingsAndLocalRecovery(t *testing.T) {
	f := newRefreshFixture(t)
	var admin db.AdminUser
	if f.h.db.DB.Where("auth_source = ?", db.AuthSourceLocal).First(&admin).Error != nil {
		t.Fatal("local account")
	}
	token, err := auth.CreateSession(f.h.db.DB, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	put := func(body string, status, interval int) {
		t.Helper()
		req := httptest.NewRequest("PUT", "/api/settings/sso", strings.NewReader(body))
		req.Header.Set("Origin", "https://ui.example.test")
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("HTTP %d, want %d", response.Code, status)
		}
		s, _, err := f.h.sso.load()
		if err != nil || s.CheckSeconds != interval {
			t.Fatalf("unexpected interval %d", s.CheckSeconds)
		}
	}
	put("{}", 200, 300)
	for _, n := range []int{-1, 0, 29, 301} {
		put(fmt.Sprintf(`{"check_seconds":%d}`, n), 400, 300)
	}
	put(`{"check_seconds":30}`, 200, 30)
	put(`{"provider_name":"Example"}`, 200, 30)
	put(`{"check_seconds":300}`, 200, 300)
	f.check(t, token, 200)
	if f.calls.Load() != 0 {
		t.Fatal("local sign-in must never refresh")
	}
}

func TestOIDCGrantBindingAndAbsoluteExpiry(t *testing.T) {
	f := newRefreshFixture(t)
	token, row := f.login(t)
	other, sibling := f.login(t)
	if err := f.h.db.DB.Model(&row).Update("oidc_refresh", sibling.OIDCRefresh).Error; err != nil {
		t.Fatal(err)
	}
	f.due(t, row)
	f.check(t, token, 401)
	f.check(t, other, 200)
	if err := f.h.db.DB.Model(&sibling).Update("expires_at", time.Now().UTC().Add(-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	f.due(t, sibling)
	f.check(t, other, 401)
	if f.calls.Load() != 0 {
		t.Fatal("unexpected exchange for an invalid or expired session")
	}
}

func TestOIDCReconfigurationDoesNotForwardGrant(t *testing.T) {
	f := newRefreshFixture(t)
	token, row := f.login(t)
	f.due(t, row)
	changed := f.h.ssoAuth().opts
	changed.ClientID = "replacement"
	f.h.sso.set(NewOIDCAuth(changed, "https://ui.example.test", nil))
	f.check(t, token, 401)
	if f.calls.Load() != 0 {
		t.Fatal("sent grant to a different client")
	}
}

func TestOIDCDistinctSessionsRotateIndependently(t *testing.T) {
	f := newRefreshFixture(t)
	const devices = 8
	var tokens [devices]string
	for i := range tokens {
		token, row := f.login(t)
		f.due(t, row)
		tokens[i] = token
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, token := range tokens {
		wg.Go(func() {
			<-start
			r := f.request(token, "GET", "/api/auth/me")
			if r.Code != 200 {
				t.Errorf("independent refresh returned HTTP %d", r.Code)
			}
		})
	}
	close(start)
	wg.Wait()
	if f.calls.Load() != devices || f.infos.Load() != devices {
		t.Fatal("expected one independent refresh per session")
	}
}

// In-memory HTTP transport for the test clock. No wall-clock sleeps or
// network polling are needed to exercise the real background timer.
func (f *refreshFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	f.serve(rec, r)
	return rec.Result(), nil
}

func TestOIDCActiveTimerAndIdleBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, d := setupAuthHTTPTest(t)
		h := ssoTestHandler(t, d)
		o := h.ssoAuth()
		f := &refreshFixture{h: h, router: gin.New(), issuer: o.opts.IssuerURL}
		f.first, _ = auth.GenerateSessionToken()
		f.second, _ = auth.GenerateSessionToken()
		f.access, _ = auth.GenerateSessionToken()
		f.mode.Store("no-rotation")
		conf := oidc.ProviderConfig{IssuerURL: f.issuer, TokenURL: f.issuer + "/token", UserInfoURL: f.issuer + "/info"}
		provider := conf.NewProvider(t.Context())
		o.runtime = &oidcRuntime{provider: provider, client: &http.Client{Transport: f}, oauth2: oauth2.Config{Endpoint: provider.Endpoint()}}
		SetupRoutes(f.router, h, "https://ui.example.test")
		signIn := func() string {
			login := verifiedLogin(db.RoleAdmin)
			login.refresh = f.first
			_, token, err := h.finishOIDCLogin(login)
			if err != nil {
				t.Fatal(err)
			}
			return token
		}
		active := signIn()
		time.Sleep(time.Millisecond)
		idle := signIn()
		f.check(t, idle, 200)
		time.Sleep(4*time.Minute + time.Second)
		f.check(t, active, 200)
		f.check(t, active, 200)
		if f.calls.Load() != 0 {
			t.Fatal("premature refresh")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if f.calls.Load() != 1 {
			t.Fatal("expected a single scheduled check")
		}
		if _, err := auth.ValidateSession(d.DB, active); err != nil {
			t.Fatal("active session lost")
		}
		if _, err := auth.ValidateSession(d.DB, idle); err == nil {
			t.Fatal("idle session was renewed")
		}
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if f.calls.Load() != 1 {
			t.Fatal("timer rearmed itself without user activity")
		}
		f.check(t, idle, 200)
		if f.calls.Load() != 2 {
			t.Fatal("first idle request did not check the provider")
		}
		time.Sleep(12 * time.Hour)
		f.check(t, idle, 401)
		if f.calls.Load() != 2 {
			t.Fatal("provider contacted after absolute expiry")
		}
	})
}
