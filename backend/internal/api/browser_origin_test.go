package api

import (
	"net/http"
	"net/http/httptest"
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

func TestRemoteHTTPOriginRejected(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("remote HTTP origin accepted")
		}
	}()
	RequireSameOrigin("http://step-ui.example.test")
}
