package main

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestNewServerSetsTimeouts(t *testing.T) {
	s := newServer(":0", http.NotFoundHandler())
	for name, d := range map[string]time.Duration{
		"ReadHeaderTimeout": s.ReadHeaderTimeout,
		"ReadTimeout":       s.ReadTimeout,
		"WriteTimeout":      s.WriteTimeout,
		"IdleTimeout":       s.IdleTimeout,
	} {
		if d <= 0 {
			t.Errorf("%s is not set", name)
		}
	}
	// Issuing a certificate can run up to three one-minute step commands.
	if s.WriteTimeout < 4*time.Minute {
		t.Errorf("WriteTimeout %v would cut off a slow but legitimate issuance", s.WriteTimeout)
	}
	if s.ReadHeaderTimeout > s.ReadTimeout {
		t.Error("ReadHeaderTimeout should not exceed ReadTimeout")
	}
}

// A client that sends part of a request and then stalls is disconnected.
func TestServerDropsStalledClient(t *testing.T) {
	s := newServer("", http.NotFoundHandler())
	s.ReadHeaderTimeout = 150 * time.Millisecond // shortened for the test
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(ln)
	t.Cleanup(func() { s.Close() })

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Headers never finish: no blank line.
	if _, err := conn.Write([]byte("GET /health HTTP/1.1\r\nHost: x\r\n")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatalf("server kept the stalled connection open: %v", err)
	}
}
