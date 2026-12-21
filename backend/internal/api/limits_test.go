package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func limitTestRouter(max int64, reached *bool) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(LimitRequestBody(max))
	r.POST("/echo", func(c *gin.Context) {
		*reached = true
		b, err := io.ReadAll(c.Request.Body)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"bytes": len(b)})
	})
	return r
}

func TestLimitRequestBody(t *testing.T) {
	const max = 100
	body := func(n int) string { return strings.Repeat("a", n) }

	t.Run("at the limit is accepted", func(t *testing.T) {
		var reached bool
		w := httptest.NewRecorder()
		limitTestRouter(max, &reached).ServeHTTP(w, httptest.NewRequest("POST", "/echo", strings.NewReader(body(max))))
		if w.Code != http.StatusOK || !reached {
			t.Fatalf("got %d %s", w.Code, w.Body)
		}
	})

	t.Run("declared size over the limit is refused before the handler runs", func(t *testing.T) {
		var reached bool
		w := httptest.NewRecorder()
		limitTestRouter(max, &reached).ServeHTTP(w, httptest.NewRequest("POST", "/echo", strings.NewReader(body(max+1))))
		if w.Code != http.StatusRequestEntityTooLarge || reached {
			t.Fatalf("got %d (handler reached: %v) %s", w.Code, reached, w.Body)
		}
		if !strings.Contains(w.Body.String(), "Request body too large") {
			t.Fatalf("unclear message: %s", w.Body)
		}
	})

	t.Run("undeclared size is cut off at the limit", func(t *testing.T) {
		var reached bool
		req := httptest.NewRequest("POST", "/echo", strings.NewReader(body(10*max)))
		req.ContentLength = -1 // chunked: size not known up front
		w := httptest.NewRecorder()
		limitTestRouter(max, &reached).ServeHTTP(w, req)
		if !reached || w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "too large") {
			t.Fatalf("got %d (handler reached: %v) %s", w.Code, reached, w.Body)
		}
	})
}

// The production router applies the limit to the real endpoints, ahead of
// the CSRF check and the handlers.
func TestProductionRouterRefusesOversizedBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	_, database := setupAuthHTTPTest(t)
	router := gin.New()
	if err := router.SetTrustedProxies(nil); err != nil {
		t.Fatal(err)
	}
	const origin = "https://step-ui.mjm.internal"
	SetupRoutes(router, NewHandlers(database, nil), origin)

	post := func(body, requestOrigin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", requestOrigin)
		req.RemoteAddr = "192.0.2.10:12345"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	huge := `{"username":"testadmin","password":"` + strings.Repeat("x", int(MaxRequestBodyBytes)) + `"}`
	normal := `{"username":"testadmin","password":"wrong"}`

	// The trusted origin must still be able to read the 413 -- the CORS
	// headers it depends on come from middleware registered ahead of the
	// body limiter, not from the limiter itself.
	w := post(huge, origin)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized login: got %d, want 413", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Fatalf("oversized login from the trusted origin: Access-Control-Allow-Origin = %q, want %q", got, origin)
	}
	if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("oversized login from the trusted origin: Access-Control-Allow-Credentials = %q, want \"true\"", got)
	}

	if w := post(normal, origin); w.Code == http.StatusRequestEntityTooLarge {
		t.Fatal("a normal login body was refused as too large")
	}

	// An untrusted origin gets the same 413 (the limit doesn't depend on
	// origin) but none of the trusted origin's CORS headers.
	const untrusted = "https://evil.example"
	w = post(huge, untrusted)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized login from an untrusted origin: got %d, want 413", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("oversized login from an untrusted origin: Access-Control-Allow-Origin = %q, want none", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("oversized login from an untrusted origin: Access-Control-Allow-Credentials = %q, want none", got)
	}
}
