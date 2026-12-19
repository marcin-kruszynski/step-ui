package step

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type CertBundle struct {
	CertPEM      []byte
	KeyPEM       []byte
	ChainPEM     []byte
	FullChainPEM []byte
	PFXData      []byte
	Serial       string
	NotAfter     time.Time
	CN           string
	SANs         []string
}

type StepClient struct {
	MaxDuration         time.Duration
	CAURL               string
	PublicURL           string
	CARootFingerprint   string
	ProvisionerName     string
	ProvisionerPassword string
}

func NewStepClient(caURL, caRootFingerprint, provisionerName, provisionerPassword string) *StepClient {
	return &StepClient{
		CAURL:               caURL,
		PublicURL:           caURL,
		CARootFingerprint:   caRootFingerprint,
		ProvisionerName:     provisionerName,
		ProvisionerPassword: provisionerPassword,
	}
}

const DefaultKeyType = "ec-p384"

func SupportedKeyType(keyType string) bool {
	_, err := keyArguments(keyType)
	return keyType != "" && err == nil
}

func keyArguments(keyType string) ([]string, error) {
	switch keyType {
	case "", DefaultKeyType:
		return []string{"--kty", "EC", "--curve", "P-384"}, nil
	case "ec-p256":
		return []string{"--kty", "EC", "--curve", "P-256"}, nil
	case "rsa-2048", "rsa-3072":
		return []string{"--kty", "RSA", "--size", strings.TrimPrefix(keyType, "rsa-")}, nil
	case "ml-dsa-44", "ml-dsa-65", "ml-dsa-87":
		return []string{"--kty", strings.ToUpper(keyType)}, nil
	default:
		return nil, fmt.Errorf("unsupported certificate key type %q", keyType)
	}
}

func (s *StepClient) IssueCertificate(cn string, sans []string, notAfterDays int, keyType string) (*CertBundle, error) {
	return s.IssueCertificateContext(context.Background(), cn, sans, notAfterDays, keyType)
}

func (s *StepClient) IssueCertificateContext(ctx context.Context, cn string, sans []string, notAfterDays int, keyType string) (*CertBundle, error) {

	keyArgs, err := keyArguments(keyType)
	if err != nil {
		return nil, err
	}

	// Create temporary directory for certificate files
	tempDir, err := os.MkdirTemp("", "step-cert-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)

	certPath := filepath.Join(tempDir, "cert.crt")
	keyPath := filepath.Join(tempDir, "cert.key")
	passwordFile := filepath.Join(tempDir, "password.txt")
	rootPath := filepath.Join(tempDir, "root.crt")

	// Write password to file
	if err := os.WriteFile(passwordFile, []byte(s.ProvisionerPassword), 0600); err != nil {
		return nil, fmt.Errorf("failed to write password file: %w", err)
	}

	// Download root certificate
	rootArgs := []string{
		"ca", "root",
		rootPath,
		"--ca-url", s.CAURL,
	}
	if s.CARootFingerprint != "" {
		rootArgs = append(rootArgs, "--fingerprint", s.CARootFingerprint)
	}
	rootCmd := exec.CommandContext(ctx, "step", rootArgs...)
	rootOutput, err := rootCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("step root command failed: %s, error: %w", string(rootOutput), err)
	}

	// First, generate a token
	// Note: --not-after for token is token validity (default 5m), not certificate validity
	tokenArgs := []string{
		"ca", "token",
		cn,
		"--ca-url", s.CAURL,
		"--root", rootPath,
		"--provisioner", s.ProvisionerName,
		"--provisioner-password-file", passwordFile,
	}

	// Add SANs to token command if provided
	for _, san := range sans {
		tokenArgs = append(tokenArgs, "--san", san)
	}

	// Execute token command
	tokenCmd := exec.CommandContext(ctx, "step", tokenArgs...)
	tokenOutput, err := tokenCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("step token command failed: %w", err)
	}

	// Extract JWT token from output (it's the line starting with "ey")
	// The step CLI outputs colored/formatted text before the actual token
	token := ""
	for _, line := range strings.Split(string(tokenOutput), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ey") {
			token = trimmed
			break
		}
	}

	if token == "" {
		return nil, fmt.Errorf("failed to extract JWT token from step ca token output")
	}

	// Now use the token to issue certificate
	certArgs := []string{
		"ca", "certificate",
		cn,
		certPath,
		keyPath,
		"--token", token,
		"--ca-url", s.CAURL,
		"--root", rootPath,
	}

	if notAfterDays > 0 {
		certArgs = append(certArgs, "--not-after", fmt.Sprintf("%dh", notAfterDays*24))
	}

	certArgs = append(certArgs, keyArgs...)

	// Execute certificate command
	cmd := exec.CommandContext(ctx, "step", certArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, signingError(output, err, notAfterDays)
	}

	// Read certificate and key files
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read cert file: %w", err)
	}

	// step returns the leaf followed by its intermediate chain.
	// Split them so the download bundle has conventional semantics:
	// cert.pem = leaf, chain.pem = intermediates, fullchain.pem = both.
	leafPEM, chainPEM, err := splitCertificateChain(certPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to split certificate chain: %w", err)
	}

	fullChainPEM := append(append([]byte{}, leafPEM...), chainPEM...)

	// Extract serial number and expiry from certificate
	serial, notAfter, err := s.parseCertificate(leafPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	bundle := &CertBundle{
		CertPEM:      leafPEM,
		ChainPEM:     chainPEM,
		FullChainPEM: fullChainPEM,
		Serial:       serial,
		NotAfter:     notAfter,
	}
	// Once the leaf is known, preserve its serial even if the key is unavailable.
	bundle.KeyPEM, err = os.ReadFile(keyPath)
	if err != nil {
		return bundle, errKeyRead
	}
	return bundle, nil
}

// CSRInputError identifies a request the caller can correct before signing.
type CSRInputError string

func (e CSRInputError) Error() string { return string(e) }

func (s *StepClient) SignCSR(csrPEM string, notAfterDays int) (*CertBundle, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, CSRInputError("Upload or paste a PEM-encoded CSR beginning with -----BEGIN CERTIFICATE REQUEST-----.")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, CSRInputError("The CSR could not be parsed. Export the original request in PEM format and try again.")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, CSRInputError("The CSR signature could not be verified. Generate a new CSR with the corresponding private key.")
	}

	cn := strings.TrimSpace(csr.Subject.CommonName)
	if cn == "" {
		return nil, CSRInputError("This signing method requires a Common Name (CN). Generate a new CSR with a CN and keep the required SANs.")
	}

	sans := make([]string, 0, len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs))
	sans = append(sans, csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		sans = append(sans, ip.String())
	}
	sans = append(sans, csr.EmailAddresses...)
	for _, uri := range csr.URIs {
		sans = append(sans, uri.String())
	}

	// Create temporary directory
	tempDir, err := os.MkdirTemp("", "step-csr-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)

	csrPath := filepath.Join(tempDir, "csr.pem")
	certPath := filepath.Join(tempDir, "cert.crt")
	passwordFile := filepath.Join(tempDir, "password.txt")
	rootPath := filepath.Join(tempDir, "root.crt")

	// Write CSR to file
	if err := os.WriteFile(csrPath, []byte(csrPEM), 0644); err != nil {
		return nil, fmt.Errorf("failed to write CSR file: %w", err)
	}

	// Write password to file
	if err := os.WriteFile(passwordFile, []byte(s.ProvisionerPassword), 0600); err != nil {
		return nil, fmt.Errorf("failed to write password file: %w", err)
	}

	// Download root certificate
	rootArgs := []string{
		"ca", "root",
		rootPath,
		"--ca-url", s.CAURL,
	}
	if s.CARootFingerprint != "" {
		rootArgs = append(rootArgs, "--fingerprint", s.CARootFingerprint)
	}
	rootCmd := exec.Command("step", rootArgs...)
	rootOutput, err := rootCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("step root command failed: %s, error: %w", string(rootOutput), err)
	}

	// Generate an issuance token whose subject matches the CSR CommonName.
	// Note: --not-after for token is token validity (default 5m), not certificate validity.
	tokenArgs := []string{
		"ca", "token",
		cn,
		"--ca-url", s.CAURL,
		"--root", rootPath,
		"--provisioner", s.ProvisionerName,
		"--provisioner-password-file", passwordFile,
	}
	for _, san := range sans {
		tokenArgs = append(tokenArgs, "--san", san)
	}

	// Execute token command
	tokenCmd := exec.Command("step", tokenArgs...)
	tokenOutput, err := tokenCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("step token command failed: %w", err)
	}

	// Extract the JWT from step output. The CLI may emit informational or
	// formatted text in addition to the token.
	token := ""
	for _, line := range strings.Split(string(tokenOutput), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ey") {
			token = trimmed
			break
		}
	}

	if token == "" {
		return nil, fmt.Errorf("failed to extract JWT token from step ca token output")
	}

	// Now use the token to sign CSR
	args := []string{
		"ca", "sign",
		csrPath,
		certPath,
		"--token", token,
		"--ca-url", s.CAURL,
		"--root", rootPath,
	}

	if notAfterDays > 0 {
		args = append(args, "--not-after", fmt.Sprintf("%dh", notAfterDays*24))
	}

	// Execute step command
	cmd := exec.Command("step", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, signingError(output, err, notAfterDays)
	}

	// Read certificate file
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read cert file: %w", err)
	}

	// step returns the leaf followed by its intermediate chain.
	// Split them so the download bundle has conventional semantics:
	// cert.pem = leaf, chain.pem = intermediates, fullchain.pem = both.
	leafPEM, chainPEM, err := splitCertificateChain(certPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to split certificate chain: %w", err)
	}

	fullChainPEM := append(append([]byte{}, leafPEM...), chainPEM...)

	// Extract serial number and expiry from certificate
	serial, notAfter, err := s.parseCertificate(certPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return &CertBundle{
		CertPEM:      leafPEM,
		ChainPEM:     chainPEM,
		FullChainPEM: fullChainPEM,
		Serial:       serial,
		NotAfter:     notAfter,
		CN:           cn,
		SANs:         sans,
	}, nil
}

// RevokeCertificate revokes a certificate at the CA.
func (s *StepClient) RevokeCertificate(serial string) error {
	if serial == "" {
		return fmt.Errorf("cannot revoke: no serial number on record for this certificate")
	}

	tempDir, err := os.MkdirTemp("", "step-revoke-*")
	if err != nil {
		return fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)

	passwordFile := filepath.Join(tempDir, "password.txt")
	rootPath := filepath.Join(tempDir, "root.crt")

	if err := os.WriteFile(passwordFile, []byte(s.ProvisionerPassword), 0600); err != nil {
		return fmt.Errorf("failed to write password file: %w", err)
	}

	// Download root certificate
	rootArgs := []string{"ca", "root", rootPath, "--ca-url", s.CAURL}
	if s.CARootFingerprint != "" {
		rootArgs = append(rootArgs, "--fingerprint", s.CARootFingerprint)
	}
	if output, err := exec.Command("step", rootArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("step root command failed: %s, error: %w", string(output), err)
	}

	// Generate a revocation token
	tokenArgs := []string{
		"ca", "token",
		serial,
		"--revoke",
		"--ca-url", s.CAURL,
		"--root", rootPath,
		"--provisioner", s.ProvisionerName,
		"--provisioner-password-file", passwordFile,
	}
	tokenOutput, err := exec.Command("step", tokenArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("step token command failed: %w", err)
	}

	// The step CLI may print formatted text before the token; the JWT is the
	// line starting with "ey".
	token := ""
	for _, line := range strings.Split(string(tokenOutput), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ey") {
			token = trimmed
			break
		}
	}
	if token == "" {
		return fmt.Errorf("failed to extract JWT token from step ca token output")
	}

	// Revoke using the token
	args := []string{
		"ca", "revoke",
		serial,
		"--token", token,
		"--ca-url", s.CAURL,
		"--root", rootPath,
	}
	if output, err := exec.Command("step", args...).CombinedOutput(); err != nil {
		// A retry after a successful CA call may find the local write unfinished.
		confirmed := fmt.Sprintf("certificate with serial number '%s' is already revoked", serial)
		if !strings.Contains(string(output), confirmed) {
			return fmt.Errorf("step revoke failed: %s, error: %w", string(output), err)
		}
	}

	return nil
}

func (s *StepClient) CreatePFX(certPEM, keyPEM, chainPEM, password string) ([]byte, error) {
	// Create temporary directory
	tempDir, err := os.MkdirTemp("", "step-pfx-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)

	certPath := filepath.Join(tempDir, "cert.crt")
	keyPath := filepath.Join(tempDir, "cert.key")
	chainPath := filepath.Join(tempDir, "chain.crt")
	pfxPath := filepath.Join(tempDir, "cert.p12")
	passwordPath := filepath.Join(tempDir, "password.txt")

	// Write certificate and key files
	if err := os.WriteFile(certPath, []byte(certPEM), 0644); err != nil {
		return nil, fmt.Errorf("failed to write cert file: %w", err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0600); err != nil {
		return nil, fmt.Errorf("failed to write key file: %w", err)
	}
	if err := os.WriteFile(passwordPath, []byte(password), 0600); err != nil {
		return nil, fmt.Errorf("failed to write password file: %w", err)
	}

	// Build step command
	args := []string{
		"certificate", "p12",
		pfxPath,
		certPath,
		keyPath,
		"--password-file", passwordPath,
	}

	if chainPEM != "" {
		if err := os.WriteFile(chainPath, []byte(chainPEM), 0644); err != nil {
			return nil, fmt.Errorf("failed to write chain file: %w", err)
		}
		args = append(args, "--ca", chainPath)
	}

	// Execute step command
	cmd := exec.Command("step", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("step p12 command failed: %s, error: %w", string(output), err)
	}

	// Read PFX file
	pfxData, err := os.ReadFile(pfxPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read PFX file: %w", err)
	}
	if len(pfxData) == 0 {
		return nil, fmt.Errorf("empty PFX file")
	}

	return pfxData, nil
}

func splitCertificateChain(certPEM []byte) ([]byte, []byte, error) {
	var certificates [][]byte
	rest := certPEM

	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining

		if block.Type != "CERTIFICATE" {
			continue
		}

		certificates = append(certificates, pem.EncodeToMemory(block))
	}

	if len(certificates) == 0 {
		return nil, nil, fmt.Errorf("certificate bundle contains no CERTIFICATE blocks")
	}

	leafPEM := certificates[0]

	var chainPEM []byte
	for _, cert := range certificates[1:] {
		chainPEM = append(chainPEM, cert...)
	}

	return leafPEM, chainPEM, nil
}

func (s *StepClient) parseCertificate(certPEM []byte) (string, time.Time, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", time.Time{}, fmt.Errorf("failed to decode PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert.SerialNumber.String(), cert.NotAfter, nil
}

var (
	errKeyRead   = errors.New("could not read a matching private key")
	errPFXCreate = errors.New("could not create PFX")
	errZIPPack   = errors.New("could not package ZIP")
)

// DeliveryStage returns only fixed audit labels, never CLI or filesystem diagnostics.
func DeliveryStage(err error) string {
	switch {
	case errors.Is(err, errKeyRead):
		return "key_read"
	case errors.Is(err, errPFXCreate):
		return "pfx_create"
	case errors.Is(err, errZIPPack):
		return "zip_pack"
	default:
		return "unknown"
	}
}

func (s *StepClient) CreateDownloadBundle(bundle *CertBundle, format string, pfxPassword string) ([]byte, error) {
	if _, err := tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM); err != nil {
		return nil, errKeyRead
	}
	keyName, keyData := "privkey.pem", bundle.KeyPEM
	if format == "pfx" {
		var err error
		keyName = "cert.p12"
		keyData, err = s.CreatePFX(string(bundle.CertPEM), string(bundle.KeyPEM), string(bundle.ChainPEM), pfxPassword)
		if err != nil {
			return nil, errPFXCreate
		}
	}

	var buf bytes.Buffer
	err := writeBundleZIP(&buf, []bundleFile{
		{"cert.pem", bundle.CertPEM},
		{"chain.pem", bundle.ChainPEM},
		{"fullchain.pem", bundle.FullChainPEM},
		{keyName, keyData},
		{"README.txt", []byte(bundleInstructions(format))},
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type bundleFile struct {
	name string
	data []byte
}

func writeBundleZIP(dst io.Writer, files []bundleFile) error {
	archive := zip.NewWriter(dst)
	for _, file := range files {
		entry, err := archive.Create(file.name)
		if err != nil {
			return errZIPPack
		}
		if _, err := entry.Write(file.data); err != nil {
			return errZIPPack
		}
	}
	if err := archive.Close(); err != nil {
		return errZIPPack
	}
	return nil
}

func bundleInstructions(format string) string {
	instructions := "cert.pem contains the leaf certificate. chain.pem contains its intermediate certificates. fullchain.pem contains both.\n\n"
	if format == "pfx" {
		instructions += "Import cert.p12 into the certificate store using the password you supplied. The private key is inside the PKCS#12 file.\n"
	} else {
		instructions += "Configure your TLS service with fullchain.pem and privkey.pem. Restrict access to privkey.pem to the service account.\n"
	}
	return instructions + "\nObtain the root certificate through a trusted channel and verify its fingerprint with your CA administrator. With that root saved as root.pem, verify the leaf and its intermediates using:\nopenssl verify -CAfile root.pem -untrusted chain.pem cert.pem\nFor a leaf signed directly by the root, omit -untrusted chain.pem.\n"
}
