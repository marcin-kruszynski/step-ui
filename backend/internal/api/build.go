package api

import (
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/gin-gonic/gin"
)

func (h *Handlers) Version(c *gin.Context) {
	info := gin.H{"go_version": runtime.Version()}
	for field, env := range map[string]string{"version": "APP_VERSION", "commit": "GIT_SHA", "build_date": "BUILD_DATE"} {
		value := os.Getenv(env)
		if field == "commit" && value == "uncommitted" {
			value = "tree:" + os.Getenv("SOURCE_TREE")
		}
		if value == "" {
			data, _ := os.ReadFile("/app/build-info/" + field)
			value = strings.TrimSpace(string(data))
		}
		if value == "" {
			value = "development"
		}
		info[field] = value
	}
	c.JSON(http.StatusOK, info)
}
