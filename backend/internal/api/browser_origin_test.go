package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestLocalBrowserPreflight(t *testing.T) {
	const trusted = "http://localhost:3000"
	router := gin.New()
	SetupRoutes(router, &Handlers{}, trusted)

	for _, tc := range []struct {
		origin string
		want   int
	}{
		{trusted, http.StatusNoContent},
		{"http://localhost:3001", http.StatusForbidden},
	} {
		request := httptest.NewRequest(http.MethodOptions, "/api/auth/login", nil)
		request.Header.Set("Origin", tc.origin)
		request.Header.Set("Access-Control-Request-Method", "POST")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Fatalf("%s: %d", tc.origin, response.Code)
		}
		headers := response.Header()
		if tc.want == http.StatusNoContent {
			if headers.Get("Access-Control-Allow-Origin") != trusted || headers.Get("Access-Control-Allow-Credentials") != "true" {
				t.Fatalf("unexpected credentialed CORS headers: %v", headers)
			}
		} else if headers.Get("Access-Control-Allow-Origin") != "" {
			t.Fatal("foreign origin received CORS permission")
		}
	}
}

func TestLANHTTPSession(t *testing.T) {
	const origin = "http://step-ui.example.test:3000"
	_, database := setupAuthHTTPTest(t)
	router := gin.New()
	SetupRoutes(router, NewHandlers(database, nil), origin)
	call := func(method, path, from, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Origin", from)
		request.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	body := `{"username":"testadmin","password":"CorrectPassword123!"}`
	if wrong := call("POST", "/api/auth/login", "http://other.example.test:3000", body, nil); wrong.Code != http.StatusForbidden {
		t.Fatalf("cross-origin login = %d, want 403", wrong.Code)
	}
	login := call("POST", "/api/auth/login", origin, body, nil)
	if login.Code != http.StatusOK {
		t.Fatalf("login = %d: %s", login.Code, login.Body)
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != plainHTTPSessionCookieName || cookies[0].Secure ||
		!cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Domain != "" {
		t.Fatal("unexpected LAN HTTP session cookie attributes")
	}
	cookie := cookies[0]
	if me := call("GET", "/api/auth/me", origin, "", cookie); me.Code != http.StatusOK {
		t.Fatalf("signed-in request = %d, want 200", me.Code)
	}
	logout := call("POST", "/api/auth/logout", origin, "", cookie)
	cleared := logout.Result().Cookies()
	if logout.Code != http.StatusOK || len(cleared) != 1 || cleared[0].Name != cookie.Name || cleared[0].MaxAge >= 0 {
		t.Fatalf("logout did not clear the LAN HTTP cookie: status %d", logout.Code)
	}
	if me := call("GET", "/api/auth/me", origin, "", cookie); me.Code != http.StatusUnauthorized {
		t.Fatalf("logged-out request = %d, want 401", me.Code)
	}
}
