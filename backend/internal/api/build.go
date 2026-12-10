package api

import (
	"net/http"
	"os"
	"runtime"

	"github.com/gin-gonic/gin"
)

func (h *Handlers) Version(c *gin.Context) {
	info := gin.H{"go_version": runtime.Version()}
	for field, env := range map[string]string{"version": "APP_VERSION", "commit": "GIT_SHA", "build_date": "BUILD_DATE"} {
		value := os.Getenv(env)
		if value == "" {
			value = "unknown"
		}
		info[field] = value
	}
	c.JSON(http.StatusOK, info)
}
