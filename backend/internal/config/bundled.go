package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// LoadBundledCA reads the connection published by the local CA initializer.
// The UI receives the provisioner credential and the public root fingerprint.
func (c *Config) LoadBundledCA(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read bundled CA connection: %w", err)
	}
	var connection struct {
		MaxDuration string `json:"max_duration"`
		Fingerprint string `json:"fingerprint"`
		Password    string `json:"password"`
	}
	if err := json.Unmarshal(data, &connection); err != nil {
		return fmt.Errorf("invalid bundled CA connection file")
	}
	digest, err := hex.DecodeString(connection.Fingerprint)
	if err != nil || len(digest) != sha256.Size || connection.Password == "" {
		return fmt.Errorf("bundled CA connection requires a SHA-256 fingerprint and provisioner password")
	}
	c.CARootFingerprint = hex.EncodeToString(digest)
	c.MaxCertDuration = connection.MaxDuration
	c.ProvisionerPassword = connection.Password
	return nil
}
