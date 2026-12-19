package config

import "testing"

func TestBrowserOrigin(t *testing.T) {
	clearRetiredTokenOptions(t)
	// Container secret mounts may be unavailable on the test host.
	for _, name := range []string{"PROVISIONER_PASSWORD", "INITIAL_ADMIN_PASSWORD", "OIDC_CLIENT_SECRET"} {
		t.Setenv(name+"_FILE", "")
	}
	for _, tc := range []struct {
		name, origin, bind, want string
		explicit                 bool
	}{
		{name: "native default", want: "http://localhost:3000"},
		{name: "published HTTP", origin: "http://localhost:3737", want: "http://localhost:3737"},
		{name: "default HTTP port", origin: "http://localhost:80", want: "http://localhost"},
		{name: "serialized HTTP port", origin: "http://localhost:08181", want: "http://localhost:8181"},
		{name: "default TLS", origin: "https://UI.example.test", bind: "443", want: "https://ui.example.test"},
		{name: "published TLS", origin: "https://ui.example.test", bind: "8443", want: "https://ui.example.test:8443"},
		{name: "legacy bind", origin: "https://ui.example.test", bind: "127.0.0.1:8443", want: "https://ui.example.test:8443"},
		{name: "IPv6 bind", origin: "https://[::1]", bind: "[::1]:9443", want: "https://[::1]:9443"},
		{name: "explicit override", origin: "https://other.example:443", explicit: true, bind: "9443", want: "https://other.example"},
		{name: "invalid published port", origin: "https://ui.example.test", bind: "65536"},
		{name: "random port requires explicit origin", origin: "https://ui.example.test", bind: "0"},
		{name: "invalid host", origin: "https://https://example.test", bind: "443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CORS_ALLOWED_ORIGIN", "")
			t.Setenv("STEP_UI_ORIGIN", tc.origin)
			t.Setenv("STEP_UI_ORIGIN_EXPLICIT", "")
			if tc.explicit {
				t.Setenv("STEP_UI_ORIGIN_EXPLICIT", "1")
			}
			t.Setenv("STEP_UI_PUBLISHED_HTTPS", tc.bind)
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			got, err := cfg.BrowserOrigin()
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
