package main

import (
	"net/http"
	"time"
)

// newServer returns the HTTP server with timeouts, so a slow or stalled
// client can't hold a connection (and its goroutine and memory) open forever.
//
// WriteTimeout covers the whole handler, so it must outlast the slowest
// legitimate request: issuing a certificate runs up to three step commands
// of a minute each.
func newServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
}
