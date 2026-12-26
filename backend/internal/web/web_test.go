package web

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestVerifiedExport(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(t.TempDir(), "manifest")
	var lines strings.Builder
	put := func(name, value string) {
		filename := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&lines, "%x  ./%s\n", sha256.Sum256([]byte(value)), name)
	}
	const html = `<html><script src="/_next/static/chunks/1234567890ab.js"></script></html>`

	for _, p := range pages {
		dir, prefix := p+"/", strings.ReplaceAll(p, "/", ".")+"."
		if p == "index" {
			dir, prefix = "", ""
		}
		put(dir+"__next._tree.txt", "tree")
		put(dir+"__next."+prefix+"__PAGE__.txt", "page")
		put(p+".txt", "navigation")
	}
	const script = "_next/static/chunks/1234567890ab.js"
	put(script, "ok")
	const lazy = "_next/static/chunks/lazy.js"
	put(lazy, "lazy")
	inventory := manifest + ".required"
	if err := os.WriteFile(inventory, []byte(lines.String()), 0644); err != nil {
		t.Fatal(err)
	}
	put("private.txt", "hidden")
	for _, p := range pages {
		put(p+".html", p+html)
	}
	if err := os.WriteFile(manifest, []byte(lines.String()), 0644); err != nil {
		t.Fatal(err)
	}
	out, err := Load(dir, manifest, inventory)
	if err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	Register(r, out, func() error { return nil })
	for _, tc := range []struct {
		method, url string
		code        int
		body        string
	}{
		{"GET", "/", 200, "index" + html}, {"GET", "/index", 404, ""},
		{"GET", "/issue.html?renew=x", 404, ""}, {"HEAD", "/sign-csr.html", 404, ""},
		{"GET", "/%69ssue", 404, ""}, {"GET", "/issue%2F", 404, ""}, {"GET", "/issue//", 404, ""},
		{"GET", "/inventory%2Foperations", 404, ""}, {"GET", "/sign-csr/?x=%2F", 200, "sign-csr" + html},
		{"GET", "/inventory/?record=1", 200, "inventory" + html},
		{"GET", "/inventory/operations", 200, "inventory/operations" + html},
		{"HEAD", "/issue", 200, ""}, {"GET", "/inventory.txt?_rsc=x", 200, "navigation"},
		{"GET", "/" + script, 200, "ok"}, {"GET", "/readyz", 200, ""},
		{"GET", "/config", 200, `{"apiUrl":"/"}`},
		{"POST", "/issue", 405, ""}, {"GET", "/api/missing", 404, ""},
		{"GET", "/private.txt", 404, ""}, {"GET", "/etc/passwd", 404, ""}, {"GET", "/_next/static/", 404, ""},
		{"GET", "/../index.html", 404, ""}, {"GET", "/_next/static/old.js", 404, ""},
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(tc.method, tc.url, nil))
		if w.Code != tc.code || w.Body.String() != tc.body {
			t.Errorf("%s %d", tc.url, w.Code)
		}
	}
	for _, lost := range []string{lazy, "inventory/operations/__next.inventory.operations.__PAGE__.txt", "issue/__next._tree.txt"} {
		t.Run("removed-"+lost, func(t *testing.T) {
			file := filepath.Join(dir, lost)
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Remove(file); err != nil {
				t.Fatal(err)
			}
			line := fmt.Sprintf("%x  ./%s\n", sha256.Sum256(data), lost)
			reduced := strings.Replace(lines.String(), line, "", 1)
			if reduced == lines.String() {
				t.Fatal("fixture missing")
			}
			if err = os.WriteFile(manifest, []byte(reduced), 0644); err != nil {
				t.Fatal(err)
			}
			if _, err = Load(dir, manifest, inventory); err == nil || !strings.Contains(err.Error(), "build asset") {
				t.Fatal("rebuilt manifest concealed loss")
			}
			if err = os.WriteFile(file, data, 0644); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err = os.WriteFile(manifest, []byte(lines.String()), 0644); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, script)
	if err := os.WriteFile(file, []byte("no"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, manifest, inventory); err == nil {
		t.Fatal("corrupt script")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, manifest, inventory); err == nil {
		t.Fatal("missing script")
	}
	for _, target := range []string{filepath.Join(t.TempDir(), "script.js"), "copy.js"} {
		path := target
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(file), target)
		}
		if err := os.WriteFile(path, []byte("ok"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, file); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir, manifest, inventory); err == nil || err.Error() != "missing export file" {
			t.Fatalf("link %q: %v", target, err)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRedirectAndReadiness(t *testing.T) {
	for _, tc := range []struct {
		out  Export
		ping error
		want int
	}{
		{nil, nil, 503}, {Export{"index.html": []byte("document")}, os.ErrClosed, 503},
	} {
		r := gin.New()
		Register(r, tc.out, func() error { return tc.ping })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
		if w.Code != tc.want {
			t.Fatal("false readiness")
		}
		w = httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/login?sso_error=%2F%2Fexample.test%26next%3D%23&next=https://example.test", nil))
		if w.Code != 302 || w.Header().Get("Location") != "/?sso_error=%2F%2Fexample.test%26next%3D%23" {
			t.Fatal("unsafe login redirect")
		}
	}
}
