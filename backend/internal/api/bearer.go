package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

func (h *Handlers) SetBearerToken(token string) { h.bearerToken = token }

// The frontend server signs short-lived tickets, keeping the operator's
// original API token server-side. Both mechanisms still require a user session
// for protected routes and the existing CSRF checks for every write.
func bearerGate(secret, origin string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if secret == "" {
			c.Next()
			return
		}
		token, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
		if ok && (subtle.ConstantTimeCompare([]byte(token), []byte(secret)) == 1 || validBrowserTicket(token, secret, origin, time.Now())) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Valid API bearer token required"})
	}
}
func validBrowserTicket(token, secret, origin string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "ui1" {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || exp <= now.Unix() || exp > now.Unix()+330 {
		return false
	}
	signature, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("step-ui/browser/v1\n" + origin + "\n" + parts[1]))
	return hmac.Equal(signature, mac.Sum(nil))
}
