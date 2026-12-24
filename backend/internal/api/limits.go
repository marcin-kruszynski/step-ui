package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// MaxRequestBodyBytes caps every request body. All API requests are small
// JSON documents (the largest realistic ones are a CSR or a pasted CA
// bundle, a few tens of kilobytes), so 1 MiB leaves a wide margin.
const MaxRequestBodyBytes int64 = 1 << 20

// LimitRequestBody rejects request bodies larger than max. A request that
// declares its size is refused with 413 before anything is read; one that
// doesn't (chunked) is cut off when it reaches the limit, and the handler's
// read fails with "http: request body too large".
func LimitRequestBody(max int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.ContentLength > max {
			switch c.FullPath() {
			case "/api/certs/issue", "/api/certs/:id/renew", "/api/certs/sign-csr":
				c.Header(outcomeHeader, "rejected")
				c.Header("Cache-Control", "no-store")
			}
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Request body too large"})
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, max)
		c.Next()
	}
}
