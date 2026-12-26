package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"step-ca-webui/internal/config"
	"step-ca-webui/internal/uitls"
)

func writable(dir string) error {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || !canCreate(dir) {
		return errors.New("check writable installation directories")
	}
	return nil
}

// Check mounted files before opening SQLite, starting workers or calling the CA.
func preflight(c *config.Config) error {
	if os.Geteuid() == 0 {
		return errors.New("run step-ui as an unprivileged user")
	}
	if c.ProvisionerPassword == "" {
		return errors.New("provide PROVISIONER_PASSWORD or PROVISIONER_PASSWORD_FILE")
	}
	dir := filepath.Dir(c.DBPath)
	for _, path := range []string{dir, os.TempDir()} {
		if err := writable(path); err != nil {
			return err
		}
	}
	if path := os.Getenv("STEPPATH"); path != "" {
		if err := os.MkdirAll(path, 0700); err != nil {
			return err
		}
		if err := writable(path); err != nil {
			return err
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		f, err := os.Open(c.DBPath + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		f.Close()
	}
	key := c.SettingsKeyFile
	if key == "" {
		key = filepath.Join(dir, "settings.key")
	}
	b, err := os.ReadFile(key)
	if err == nil && len(strings.TrimSpace(string(b))) < 16 {
		return errors.New("settings key too short")
	}
	if err != nil && (c.SettingsKeyFile != "" || !errors.Is(err, os.ErrNotExist)) {
		return errors.New("cannot read settings key")
	}
	if tls := os.Getenv("STEP_UI_TLS_DIR"); tls != "" {
		managed, err := uitls.IsManaged(tls)
		if err != nil {
			return err
		}
		if managed {
			return writable(filepath.Join(tls, "leaf"))
		}
		_, err = uitls.Supplied()
		return err
	}
	return nil
}

// Both listeners cross the same gate. Once drain returns, Wait cannot
// race with another Add, including requests on an existing admin socket.
type admission struct {
	mu       sync.Mutex
	draining bool
	active   sync.WaitGroup
}

func (g *admission) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.draining {
		return false
	}
	g.active.Add(1)
	return true
}

func (g *admission) drain() {
	g.mu.Lock()
	g.draining = true
	g.mu.Unlock()
}

func serve(s *http.Server, timeout time.Duration, gate *admission) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	handler := s.Handler
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !gate.enter() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer gate.active.Done()
		handler.ServeHTTP(w, r)
	})
	done := make(chan error, 1)
	go func() {
		if s.TLSConfig != nil {
			done <- s.ListenAndServeTLS("", "")
			return
		}
		done <- s.ListenAndServe()
	}()
	select {
	case err := <-done:
		gate.drain()
		s.Close()
		gate.active.Wait()
		return err
	case <-ctx.Done():
	}
	gate.drain()
	stop()
	defer gate.active.Wait()
	log.Print("Stopping admission and draining HTTP requests")
	deadline, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := s.Shutdown(deadline); err != nil {
		s.Close()
		return fmt.Errorf("forced HTTP shutdown: %w", err)
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
