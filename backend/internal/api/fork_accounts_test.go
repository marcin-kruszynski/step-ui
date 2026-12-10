package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

func TestForkLoginAndRoles(t *testing.T) {
	_, database := setupAuthHTTPTest(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("old-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	reader := db.AdminUser{Username: "legacy", PasswordHash: string(hash), Role: db.RoleViewer}
	if err := database.DB.Create(&reader).Error; err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	const origin = "https://ui.example.test"
	h := NewHandlers(database, nil)
	h.SetBearerToken("test-operator-token")
	SetupRoutes(router, h, origin)
	call := func(method, path, body, bearer string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("Authorization", "Bearer "+bearer)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		r := httptest.NewRecorder()
		router.ServeHTTP(r, req)
		return r
	}
	login := `{"username":"legacy","password":"old-pass"}`
	if r := call("POST", "/api/auth/login", login, "incorrect", nil); r.Code != 401 {
		t.Fatal(r.Code)
	}
	exp := fmt.Sprint(time.Now().Add(4 * time.Minute).Unix())
	mac := hmac.New(sha256.New, []byte("test-operator-token"))
	fmt.Fprint(mac, "step-ui/browser/v1\n"+origin+"\n"+exp)
	ticket := "ui1." + exp + "." + hex.EncodeToString(mac.Sum(nil))
	r := call("POST", "/api/auth/login", login, ticket, nil)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	cookie := r.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.Name != sessionCookieName {
		t.Fatal("expected a protected upstream session")
	}
	if err := database.DB.First(&reader, reader.ID).Error; err != nil || !strings.HasPrefix(reader.PasswordHash, "$argon2id$") || !auth.VerifyPassword("old-pass", reader.PasswordHash) {
		t.Fatal("old password not upgraded", err)
	}
	for _, test := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/api/auth/me", 200}, {"GET", "/api/certs", 200}, {"GET", "/api/certs/summary", 200}, {"GET", "/api/certs/archived", 200}, {"GET", "/api/version", 200},
		{"GET", "/api/users", 403}, {"GET", "/api/settings/sso", 403}, {"PUT", "/api/settings/ca", 403},
		{"POST", "/api/certs/issue", 403}, {"POST", "/api/certs/sign-csr", 403}, {"POST", "/api/certs/x/renew", 403}, {"POST", "/api/certs/x/revoke", 403}, {"POST", "/api/certs/x/archive", 403}, {"POST", "/api/certs/x/restore", 403},
	} {
		if r := call(test.method, test.path, "{}", ticket, cookie); r.Code != test.code {
			t.Fatalf("%s: HTTP %d", test.path, r.Code)
		}
	}
}

func TestOIDCIdentityBindsProviderAndSubject(t *testing.T) {
	_, database := setupAuthHTTPTest(t)
	h := NewHandlers(database, nil)
	a, err := h.provisionOIDCUser("https://a.example", "sub", "alice", db.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.provisionOIDCUser("https://b.example", "sub", "alice", db.RoleViewer); err == nil {
		t.Fatal("two providers shared an account")
	}
	b, err := h.provisionOIDCUser("https://b.example", "sub", "bob", db.RoleViewer)
	if err != nil || b.ID == a.ID {
		t.Fatal("different providers should get separate accounts", err)
	}
	again, err := h.provisionOIDCUser("https://a.example", "sub", "renamed", db.RoleViewer)
	if err != nil || a.ID != again.ID || again.Role != db.RoleViewer {
		t.Fatal("same provider did not retain the account", err)
	}
}

func TestInventoryCountsUseEffectiveStatusAcrossPages(t *testing.T) {
	_, database := setupAuthHTTPTest(t)
	now := time.Now().UTC()
	rows := []db.Certificate{
		{ID: "fresh", Status: "active", NotAfter: now.Add(24 * time.Hour)},
		{ID: "past", Status: "active", NotAfter: now.Add(-48 * time.Hour)},
		{ID: "revoked", Status: "revoked", Serial: "44", NotAfter: now.Add(-time.Hour)},
		{ID: "archived", Status: "active", NotAfter: now.Add(-time.Hour), ArchivedAt: &now},
		{ID: "unknown", Status: "unverified", NotAfter: now.Add(-time.Hour)},
	}
	for i := 0; i < 101; i++ {
		rows = append(rows, db.Certificate{ID: fmt.Sprintf("long-%d", i), Status: "active", NotAfter: now.Add(60 * 24 * time.Hour)})
	}
	if err := database.DB.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
	found, err := database.ListCertificates(10, 0, "expired")
	if err != nil || len(found) != 1 || found[0].ID != "past" {
		t.Fatal("expiry filter", found, err)
	}
	if rows[2].EffectiveStatus(now) != "revoked" {
		t.Fatal("revocation overwritten by expiry")
	}
	if rows[4].EffectiveStatus(now) != "unverified" {
		t.Fatal("legacy status overwritten")
	}
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	NewHandlers(database, nil).CertificateSummary(ctx)
	var counts map[string]int
	if err := json.Unmarshal(w.Body.Bytes(), &counts); err != nil {
		t.Fatal(err)
	}
	if counts["total"] != 105 || counts["active"] != 102 || counts["expiring"] != 1 || counts["expired"] != 1 {
		t.Fatal(counts)
	}
}

func TestManageAccountsProtectsRecoveryAndRevokesSessions(t *testing.T) {
	_, database := setupAuthHTTPTest(t)
	var owner db.AdminUser
	if err := database.DB.First(&owner).Error; err != nil {
		t.Fatal(err)
	}
	token, err := auth.CreateSession(database.DB, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	const origin = "https://ui.example.test"
	SetupRoutes(router, NewHandlers(database, nil), origin)
	request := func(method, path, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, response.Code, response.Body)
		}
	}
	ownerPath := fmt.Sprintf("/api/users/%d", owner.ID)
	request("PUT", ownerPath, `{"role":"viewer"}`, 400)
	request("DELETE", ownerPath, "", 400)
	request("POST", "/api/users", `{"username":"teammate","role":"viewer","password":"testing-password-1"}`, 200)
	var teammate db.AdminUser
	if err := database.DB.Where("username = ?", "teammate").First(&teammate).Error; err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/users/%d", teammate.ID)
	oldSession, err := auth.Login(database.DB, "teammate", "testing-password-1")
	if err != nil {
		t.Fatal(err)
	}
	request("PUT", path, `{"password":"testing-password-2","role":"admin"}`, 200)
	if _, err := auth.ValidateSession(database.DB, oldSession); err == nil {
		t.Fatal("old session survived account update")
	}
	newSession, err := auth.Login(database.DB, "teammate", "testing-password-2")
	if err != nil {
		t.Fatal(err)
	}
	actual, err := auth.ValidateSession(database.DB, newSession)
	if err != nil || actual.Role != db.RoleAdmin {
		t.Fatal("promotion not applied", err)
	}
	request("DELETE", path, "", 200)
	if _, err := auth.ValidateSession(database.DB, newSession); err == nil {
		t.Fatal("deleted account kept a session")
	}
	var events int64
	if err := database.DB.Model(&db.AuditEvent{}).Where("who = ? AND action IN ?", owner.Username, []string{"account.create", "account.update", "account.delete"}).Count(&events).Error; err != nil || events != 3 {
		t.Fatalf("account audit events %d, %v", events, err)
	}
}
