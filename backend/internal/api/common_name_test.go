package api

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// post sends a request with the fixture's admin session and returns the raw
// response, for tests that check the message and not just the status.
func (f *deliveryTest) post(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.AddCookie(f.cookie)
	f.router.ServeHTTP(w, req)
	return w
}

func TestCleanCommonName(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string // expected result when accepted
		wantErr string // substring of the error; empty means accepted
	}{
		{"plain host name", "host.example.com", "host.example.com", ""},
		{"surrounding spaces trimmed", "  host.example.com \t", "host.example.com", ""},
		{"wildcard", "*.example.com", "*.example.com", ""},
		{"inner space kept", "Front Desk Printer", "Front Desk Printer", ""},
		{"hyphen inside", "web-01.example.com", "web-01.example.com", ""},
		{"non-ASCII letters", "büro.example.com", "büro.example.com", ""},
		{"exactly 64", strings.Repeat("a", 64), strings.Repeat("a", 64), ""},
		{"64 multibyte characters", strings.Repeat("é", 64), strings.Repeat("é", 64), ""},

		{"empty", "", "", "Enter a common name"},
		{"spaces only", "   ", "", "Enter a common name"},
		{"line breaks and tabs only", " \t\r\n ", "", "Enter a common name"},
		{"leading hyphen", "-test", "", "can't start with a hyphen"},
		{"leading hyphen after spaces", "  --flag", "", "can't start with a hyphen"},
		{"newline inside", "host\nexample.com", "", "control characters"},
		{"tab inside", "host\texample.com", "", "control characters"},
		{"NUL inside", "host\x00.example.com", "", "control characters"},
		{"DEL inside", "host\x7f.example.com", "", "control characters"},
		{"C1 control inside", "host\u0085.example.com", "", "control characters"},
		{"65 characters", strings.Repeat("a", 65), "", "at most 64 characters (this one is 65)"},
		{"300 characters", strings.Repeat("a", 300), "", "at most 64 characters (this one is 300)"},
		{"65 multibyte characters", strings.Repeat("é", 65), "", "at most 64"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := cleanCommonName(c.in)
			if c.wantErr == "" {
				if err != nil || got != c.want {
					t.Fatalf("cleanCommonName(%q) = %q, %v; want %q", c.in, got, err, c.want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("cleanCommonName(%q): want an error containing %q, got %q, %v", c.in, c.wantErr, got, err)
			}
		})
	}
}

// Bad names are refused with a clear message before step is ever run.
func TestIssueRejectsBadCommonNameBeforeCA(t *testing.T) {
	f := setupDelivery(t)
	for _, tc := range []struct{ body, message string }{
		{`{"cn":""}`, "Enter a common name"},
		{`{}`, "Enter a common name"},
		{`{"cn":"   "}`, "Enter a common name"},
		{`{"cn":"-test"}`, "can't start with a hyphen"},
		{`{"cn":"host\nname"}`, "control characters"},
		{`{"cn":"` + strings.Repeat("a", 65) + `"}`, "at most 64 characters"},
	} {
		w := f.post(t, "/issue", tc.body)
		if w.Code != 400 || !strings.Contains(w.Body.String(), tc.message) {
			t.Errorf("issue %.40s: got %d %s, want 400 containing %q", tc.body, w.Code, w.Body.String(), tc.message)
		}
	}
	if _, err := os.Stat(f.calls); !os.IsNotExist(err) {
		t.Fatal("a rejected common name reached step")
	}
}
