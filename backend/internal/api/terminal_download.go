package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const terminalLifetime = 5 * time.Minute
const maxPendingBundles = 256
const maxBundleSize = 256 << 10

type terminalTicket struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type pendingBundle struct {
	sealed  []byte
	expires time.Time
	timer   *time.Timer
}

// Only the issuing browser receives the decryption key. The server indexes
// ciphertext by the key's digest and never writes it to persistent storage.
type terminalDownloads struct {
	mu       sync.Mutex
	pending  map[[32]byte]pendingBundle
	lifetime time.Duration
}

func newTerminalDownloads(lifetime time.Duration) *terminalDownloads {
	return &terminalDownloads{pending: make(map[[32]byte]pendingBundle), lifetime: lifetime}
}

func bundleCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (s *terminalDownloads) offer(data []byte) (*terminalTicket, error) {
	if len(data) > maxBundleSize {
		return nil, errors.New("bundle exceeds terminal download limit")
	}
	var key [32]byte
	rand.Read(key[:])
	aead, err := bundleCipher(key[:])
	if err != nil {
		return nil, err
	}
	id := sha256.Sum256(key[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) >= maxPendingBundles {
		return nil, errors.New("terminal download capacity reached")
	}
	expires := time.Now().Add(s.lifetime)
	timer := time.AfterFunc(s.lifetime, func() {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
	})
	s.pending[id] = pendingBundle{sealed: aead.Seal(nil, nil, data, nil), expires: expires, timer: timer}
	return &terminalTicket{Token: base64.RawURLEncoding.EncodeToString(key[:]), ExpiresAt: expires.UTC()}, nil
}

// Take the entry before sending any bytes so concurrent requests cannot reuse it.
func (s *terminalDownloads) take(key []byte) ([]byte, bool) {
	id := sha256.Sum256(key)
	s.mu.Lock()
	entry, ok := s.pending[id]
	if ok {
		delete(s.pending, id)
		entry.timer.Stop()
	}
	s.mu.Unlock()
	if !ok || !time.Now().Before(entry.expires) {
		return nil, false
	}
	aead, err := bundleCipher(key)
	if err != nil {
		return nil, false
	}
	data, err := aead.Open(nil, nil, entry.sealed, nil)
	return data, err == nil
}

func (s *terminalDownloads) download(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	token, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	if !ok || len(token) != base64.RawURLEncoding.EncodedLen(32) {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	if c.GetHeader("Range") != "" {
		c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	data, ok := s.take(key)
	if !ok {
		c.String(http.StatusGone, "This terminal download has expired or has already been used.")
		return
	}
	c.Header("Content-Disposition", `attachment; filename="certificate-bundle.zip"`)
	c.Data(http.StatusOK, "application/zip", data)
}
