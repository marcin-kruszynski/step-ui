package api

import (
	"net"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
)

// RequireSameOrigin rejects state-changing browser requests unless
// Origin or Referer matches the configured browser origin. Plain HTTP is limited to loopback development.
//
// This middleware must be applied to all state-changing API routes,
// including login and logout.
func RequireSameOrigin(trustedOrigin string) gin.HandlerFunc {
	expected, err := url.Parse(trustedOrigin)
	if err != nil ||
		!(expected.Scheme == "https" || expected.Scheme == "http" &&
			(expected.Hostname() == "localhost" || net.ParseIP(expected.Hostname()).IsLoopback())) ||
		expected.Host == "" ||
		expected.User != nil ||
		expected.Path != "" ||
		expected.ForceQuery ||
		expected.RawQuery != "" ||
		expected.Fragment != "" {
		panic("STEP_UI_ORIGIN must be an HTTPS origin or an HTTP loopback origin")
	}

	matches := func(raw string, isOrigin bool) bool {
		parsed, err := url.Parse(raw)
		if err != nil {
			return false
		}

		if parsed.Scheme != expected.Scheme ||
			parsed.Host != expected.Host ||
			parsed.User != nil ||
			parsed.Opaque != "" ||
			parsed.Fragment != "" {
			return false
		}

		// Origin must contain only scheme and authority.
		if isOrigin && (parsed.Path != "" ||
			parsed.RawPath != "" ||
			parsed.RawQuery != "" ||
			parsed.ForceQuery) {
			return false
		}

		return true
	}

	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}

		origin := c.GetHeader("Origin")

		if origin != "" {
			if !matches(origin, true) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error": "Cross-origin request rejected",
				})
				return
			}
		} else {
			referer := c.GetHeader("Referer")

			if referer == "" || !matches(referer, false) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error": "Request origin verification required",
				})
				return
			}
		}

		c.Next()
	}
}
