package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestTerminalDownloadSingleUse(t *testing.T) {
	s := newTerminalDownloads(time.Minute)
	data := []byte("only the correct one-time key can open the archive")
	ticket, err := s.offer(data)
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.DecodeString(ticket.Token)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	sealed := s.pending[sha256.Sum256(key)].sealed
	s.mu.Unlock()
	if bytes.Contains(sealed, data) {
		t.Fatal("plaintext retained")
	}
	r := gin.New()
	r.GET("/api/terminal-download", s.download)
	request := func(token, part string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/terminal-download", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if part != "" {
			req.Header.Set("Range", part)
		}
		r.ServeHTTP(w, req)
		return w
	}
	if w := request("", ""); w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code)
	}
	if w := request(ticket.Token, "bytes=0-4"); w.Code != 416 {
		t.Fatal(w.Code)
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := request(ticket.Token, "")
			switch w.Code {
			case 200:
				if !bytes.Equal(w.Body.Bytes(), data) || w.Header().Get("Cache-Control") != "no-store" {
					t.Error("wrong bundle or cache policy")
				}
				winners.Add(1)
			case 410:
			default:
				t.Errorf("unexpected response %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("successful requests: %d", winners.Load())
	}
}

func TestTerminalDownloadExpiryAndCapacity(t *testing.T) {
	s := newTerminalDownloads(10 * time.Millisecond)
	ticket, err := s.offer([]byte("zip"))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(ticket.Token)
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		count := len(s.pending)
		s.mu.Unlock()
		if count == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expired bundle still held in memory")
		}
		time.Sleep(time.Millisecond)
	}
	if _, ok := s.take(key); ok {
		t.Fatal("expired key accepted")
	}
	if _, err := s.offer(make([]byte, maxBundleSize+1)); err == nil {
		t.Fatal("oversized bundle accepted")
	}
	full := newTerminalDownloads(time.Minute)
	keys := make([][]byte, 0, maxPendingBundles)
	for i := 0; i < maxPendingBundles; i++ {
		ticket, err := full.offer([]byte("zip"))
		if err != nil {
			t.Fatal(err)
		}
		key, _ := base64.RawURLEncoding.DecodeString(ticket.Token)
		keys = append(keys, key)
	}
	if _, err := full.offer([]byte("extra")); err == nil {
		t.Fatal("capacity limit ignored")
	}
	for _, key := range keys {
		if _, ok := full.take(key); !ok {
			t.Fatal("outstanding ticket evicted")
		}
	}
}
