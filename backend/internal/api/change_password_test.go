package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

func TestLocalPasswordChange(t *testing.T) {
	_, database := setupAuthHTTPTest(t)
	const old = "CorrectPassword123!"
	const replacement = "My new local password!"
	const origin = "https://step-ui.example.test"
	router := gin.New()
	SetupRoutes(router, NewHandlers(database, nil), origin)

	session := func(id uint) string {
		t.Helper()
		token, err := auth.CreateSession(database.DB, id)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	checkSession := func(token string, wantValid bool) {
		t.Helper()
		_, err := auth.ValidateSession(database.DB, token)
		if (err == nil) != wantValid {
			t.Fatalf("unexpected session validity: %v", err)
		}
	}
	change := func(token, browserOrigin, current, next string, want int) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"current_password": current, "new_password": next})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", browserOrigin)
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		if response.Code != want {
			t.Fatalf("HTTP %d, want %d: %s", response.Code, want, response.Body)
		}
	}

	var admin db.AdminUser
	if err := database.DB.First(&admin).Error; err != nil {
		t.Fatal(err)
	}
	viewer := db.AdminUser{Username: "viewer", Role: db.RoleViewer, PasswordHash: admin.PasswordHash}
	if err := database.DB.Create(&viewer).Error; err != nil {
		t.Fatal(err)
	}
	adminSession := session(admin.ID)
	current, other := session(viewer.ID), session(viewer.ID)

	change("", origin, old, replacement, 401)
	change(current, "https://other.example.test", old, replacement, 403)
	change(current, origin, "wrong", replacement, 400)
	change(current, origin, old, old, 400)
	change(current, origin, old, "short", 400)
	checkSession(other, true)
	change(current, origin, old, replacement, 204)
	checkSession(current, true)
	checkSession(other, false)
	checkSession(adminSession, true)
	if _, err := auth.Login(database.DB, viewer.Username, old); err != auth.ErrInvalidCredentials {
		t.Fatalf("old password: %v", err)
	}
	if _, err := auth.Login(database.DB, viewer.Username, replacement); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Login(database.DB, admin.Username, old); err != nil {
		t.Fatal(err)
	}
	var events []db.AuditEvent
	if err := database.DB.Where("action = ?", "account.password_change").Find(&events).Error; err != nil || len(events) != 1 || events[0].Who != viewer.Username {
		t.Fatalf("audit: %v, %v", events, err)
	}

	oidc := db.AdminUser{Username: "sso", Role: db.RoleViewer, AuthSource: db.AuthSourceOIDC}
	if err := database.DB.Create(&oidc).Error; err != nil {
		t.Fatal(err)
	}
	change(session(oidc.ID), origin, "wrong", replacement, 403)
	change(adminSession, origin, old, replacement, 204)
	checkSession(adminSession, true)
}

func TestPasswordChangeRevalidatesSessionAndRollsBackOnAuditFailure(t *testing.T) {
	_, database := setupAuthHTTPTest(t)
	var user db.AdminUser
	if err := database.DB.First(&user).Error; err != nil {
		t.Fatal(err)
	}
	session, err := auth.CreateSession(database.DB, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	another, err := auth.CreateSession(database.DB, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := auth.CreateSession(database.DB, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.RevokeSession(database.DB, revoked); err != nil {
		t.Fatal(err)
	}
	const old = "CorrectPassword123!"
	const next = "Replacement-password!"
	if err := auth.ChangeOwnPassword(database.DB, &user, revoked, old, next); err != auth.ErrInvalidSession {
		t.Fatalf("stale authorization: %v", err)
	}
	if err := database.DB.Exec("DROP TABLE audit_events").Error; err != nil {
		t.Fatal(err)
	}
	if err := auth.ChangeOwnPassword(database.DB, &user, session, old, next); err == nil {
		t.Fatal("expected audit failure")
	}
	for _, token := range []string{session, another} {
		stored, err := auth.ValidateSession(database.DB, token)
		if err != nil || stored.PasswordHash != user.PasswordHash {
			t.Fatal("account or sessions changed despite rollback", err)
		}
	}
}
