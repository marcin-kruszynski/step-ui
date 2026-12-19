package alerts

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateMQTTBrokerURL(t *testing.T) {
	cases := []struct {
		name    string
		broker  string
		wantErr string // substring; empty means the URL must be accepted
	}{
		{"plain tcp", "tcp://broker.example:1883", ""},
		{"tls", "ssl://broker.example:8883", ""},
		{"mqtt scheme", "mqtt://broker.example:1883", ""},
		{"username and password", "tcp://user:secret@broker.example:1883", "Username and Password fields"},
		{"username only", "tcp://user@broker.example:1883", "Username and Password fields"},
		{"empty password", "tcp://user:@broker.example:1883", "Username and Password fields"},
		{"no host", "tcp://", "broker URL must look like"},
		{"bad scheme", "http://broker.example:1883", "isn't supported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := Destination{Type: "mqtt", Settings: map[string]string{"broker": c.broker}}
			err := validateDestination(d)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("expected %q to be accepted, got: %v", c.broker, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("expected error containing %q for %q, got: %v", c.wantErr, c.broker, err)
			}
			// The rejection must not echo the credentials back.
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatalf("error message leaks the password: %v", err)
			}
		})
	}
}

func TestRedactBroker(t *testing.T) {
	cases := map[string]string{
		"tcp://broker.example:1883":                  "tcp://broker.example:1883",
		"tcp://user:secret@broker.example:1883":      "tcp://broker.example:1883",
		"ssl://user@broker.example:8883":             "ssl://broker.example:8883",
		"tcp://user:@broker.example:1883":            "tcp://broker.example:1883",
		"tcp://user:p@ss:w0rd@broker.example:1883":   "tcp://broker.example:1883",
		"tcp://user:bad%zz@broker.example:1883":      "tcp://broker.example:1883", // doesn't parse as a URL
		"mqtt://u:p@broker.example/path@notuserinfo": "mqtt://broker.example/path@notuserinfo",
		"": "",
	}
	for in, want := range cases {
		if got := redactBroker(in); got != want {
			t.Errorf("redactBroker(%q) = %q, want %q", in, got, want)
		}
	}
}

// A broker URL saved before credentials were refused must not come back out
// through the config API.
func TestViewRedactsStoredBrokerCredentials(t *testing.T) {
	h := newHarness(t)
	cfg := Config{Destinations: []Destination{{
		ID: "d1", Name: "MQTT", Type: "mqtt",
		Settings: map[string]string{"broker": "tcp://nodered:s3cretpw@broker.invalid:1883", "username": "nodered"},
	}}}
	b, err := json.Marshal(toView(cfg, h.store))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "s3cretpw") {
		t.Fatalf("view leaks the stored password: %s", b)
	}
	if !strings.Contains(string(b), "tcp://broker.invalid:1883") {
		t.Fatalf("view should still show the host: %s", b)
	}
}

// Connection errors are stored in the history and returned by the API.
func TestMQTTErrorsDoNotLeakBrokerCredentials(t *testing.T) {
	d := Destination{Type: "mqtt", Settings: map[string]string{
		"broker": "tcp://nodered:s3cretpw@127.0.0.1:1", // nothing listens on port 1
	}}
	env := sendEnv{secret: func(string) (string, error) { return "", nil }}
	err := sendMQTT(context.Background(), d, Message{}, env)
	if err == nil {
		t.Fatal("expected a connection error")
	}
	if strings.Contains(err.Error(), "s3cretpw") {
		t.Fatalf("error leaks the stored password: %v", err)
	}
	if !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Fatalf("error should still name the host: %v", err)
	}
}
