// Package web serves an immutable snapshot of the verified Next export.
package web

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

var pages = strings.Fields("index alerts archive audit inventory inventory/operations issue root-ca settings sign-csr")
var assets = regexp.MustCompile(`(?:src|href)="/(_next/static/[^"?]+)`)
var hashed = regexp.MustCompile(`^_next/static/.*/[a-zA-Z0-9_-]*[0-9a-f]{12,}\.(js|css|woff2)$`)

type Export map[string][]byte

// The manifest lives outside the document root. Read once before accepting
// traffic so subsequent file replacements cannot bypass integrity checks.
func Load(dir, manifest, inventory string) (Export, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := os.Open(manifest)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	out := Export{}
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		digest, name, ok := strings.Cut(scan.Text(), "  ./")
		if !ok || !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") || strings.HasPrefix(name, ".") || strings.Contains(name, "/.") {
			return nil, errors.New("invalid web manifest")
		}
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("missing export file")
		}
		data, err := root.ReadFile(name)
		sum := sha256.Sum256(data)
		if err != nil || digest != hex.EncodeToString(sum[:]) {
			return nil, errors.New("damaged web export")
		}
		if public(name) {
			out[name] = data
		}
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if err := out.verifyBuild(inventory); err != nil {
		return nil, err
	}
	for _, p := range pages {
		html := out[p+".html"]
		if !bytes.Contains(html, []byte("</html>")) || len(out[p+".txt"]) == 0 {
			return nil, errors.New("incomplete page: " + p)
		}
		script := false
		for _, match := range assets.FindAllSubmatch(html, -1) {
			name := string(match[1])
			if len(out[name]) == 0 {
				return nil, errors.New("missing page asset: " + name)
			}
			script = script || strings.HasSuffix(name, ".js")
		}
		if !script {
			return nil, errors.New("missing scripts: " + p)
		}
	}
	return out, nil
}

// This inventory comes from .next, independently of the export checksums.
func (out Export) verifyBuild(inventory string) error {
	file, err := os.Open(inventory)
	if err != nil {
		return err
	}
	defer file.Close()
	required := map[string]bool{}
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		digest, name, ok := strings.Cut(scan.Text(), "  ./")
		data := out[name]
		sum := sha256.Sum256(data)
		if !ok || len(data) == 0 || digest != hex.EncodeToString(sum[:]) {
			return errors.New("missing or mismatched build asset: " + name)
		}
		required[name] = true
	}
	if err := scan.Err(); err != nil {
		return err
	}
	for _, p := range pages {
		dir, prefix := p+"/", strings.ReplaceAll(p, "/", ".")+"."
		if p == "index" {
			dir, prefix = "", ""
		}
		if !required[p+".txt"] || !required[dir+"__next._tree.txt"] || !required[dir+"__next."+prefix+"__PAGE__.txt"] {
			return errors.New("incomplete navigation inventory: " + p)
		}
	}
	for name := range out {
		if strings.HasPrefix(name, "_next/static/") && !required[name] {
			return errors.New("unexpected static asset")
		}
	}
	return nil
}

func public(name string) bool {
	if strings.HasPrefix(name, "_next/static/") {
		switch path.Ext(name) {
		case ".css", ".js", ".woff2", ".woff", ".png", ".svg", ".webp", ".jpg":
			return true
		}
	}
	if strings.HasSuffix(name, ".txt") && strings.HasPrefix(path.Base(name), "__next.") {
		return true
	}
	for _, p := range pages {
		if name == p+".html" || name == p+".txt" {
			return true
		}
	}
	return false
}

func Register(r *gin.Engine, out Export, ping func() error) {
	r.GET("/config", func(c *gin.Context) { c.JSON(200, gin.H{"apiUrl": "/"}) })
	r.GET("/login", func(c *gin.Context) {
		dest := "/"
		if code := c.Query("sso_error"); code != "" {
			dest += "?sso_error=" + url.QueryEscape(code)
		}
		c.Redirect(http.StatusFound, dest)
	})
	r.GET("/readyz", func(c *gin.Context) {
		if out == nil || ping() != nil {
			c.Status(503)
			return
		}
		c.Status(200)
	})
	r.NoRoute(func(c *gin.Context) {
		req := c.Request
		name := strings.TrimPrefix(req.URL.Path, "/")
		if req.URL.EscapedPath() != req.URL.Path || strings.HasSuffix(name, ".html") ||
			name == "index" || name == "index/" || name == "api" || strings.HasPrefix(name, "api/") {
			c.Status(404)
			c.Writer.WriteHeaderNow()
			return
		}
		route := strings.TrimSuffix(name, "/")
		if route == "" && name == "" {
			route = "index"
		}
		for _, p := range pages {
			if route == p {
				name = p + ".html"
				break
			}
		}
		data, ok := out[name]
		if !ok {
			c.Status(404)
			c.Writer.WriteHeaderNow()
			return
		}
		if req.Method != "GET" && req.Method != "HEAD" {
			c.Header("Allow", "GET, HEAD")
			c.Status(405)
			return
		}
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Cache-Control", "no-cache")
		if hashed.MatchString(name) {
			c.Header("Cache-Control", "public, max-age=31536000, immutable")
		}
		if typ := mime.TypeByExtension(path.Ext(name)); typ != "" {
			c.Header("Content-Type", typ)
		}
		http.ServeContent(c.Writer, req, name, time.Time{}, bytes.NewReader(data))
	})
}
