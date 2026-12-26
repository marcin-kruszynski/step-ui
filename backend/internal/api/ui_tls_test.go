package api

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"step-ca-webui/internal/uitls"

	"github.com/gin-gonic/gin"
)

func TestManagedHTTPSRequiresNativeTLS(t *testing.T) {
	proxyIP := net.ParseIP("10.241.10.2")
	for _, tc := range []struct {
		name, peer, proto string
		managed, want     bool
	}{
		{"native HTTPS", "10.241.10.2:40000", "https", true, true},
		{"direct HTTP with forged forwarding headers", "10.241.10.3:40000", "https", true, false},
		{"plain HTTP through proxy", "10.241.10.2:40000", "http", true, false},
		{"supplied certificate or no HTTPS overlay", "10.241.10.2:40000", "https", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h Handlers
			if tc.managed {
				h.SetUITLS(&uitls.Manager{})
			}
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequest(http.MethodPut, "/api/settings/ui-tls", nil)
			c.Request.RemoteAddr = tc.peer
			if tc.name == "native HTTPS" {
				c.Request.TLS = &tls.ConnectionState{}
			}
			c.Request.Header.Set("X-Forwarded-Proto", tc.proto)
			c.Request.Header.Set("X-Forwarded-For", proxyIP.String())

			if got := h.managesRequestHTTPS(c); got != tc.want {
				t.Fatalf("managed HTTPS = %v, want %v", got, tc.want)
			}
			if !tc.want {
				h.UpdateUITLS(c)
				if recorder.Code != http.StatusNotFound {
					t.Fatalf("update status = %d, want %d", recorder.Code, http.StatusNotFound)
				}
			}
		})
	}
}
