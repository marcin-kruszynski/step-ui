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
	"path/filepath"
	"strings"
	"time"
)

type CertBundle struct {
	Evidence     Evidence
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

// Each CA operation shares one deadline across root, token and the final command.
const operationTimeout = time.Minute

// A prepared root is scoped to the first signing request and its deadline.
type preparedRoot struct {
	client *StepClient
	path   string
}
type preparedRootKey struct{}

func (s *StepClient) fetchRoot(ctx context.Context, rootPath string) error {
	rootArgs := []string{"ca", "root", rootPath, "--ca-url", s.CAURL}
	if s.CARootFingerprint != "" {
		rootArgs = append(rootArgs, "--fingerprint", s.CARootFingerprint)
	}
	_, err := runStep(ctx, rootArgs...)
	return err
}

// PrepareRoot verifies the configured pin before the first durable binding.
// The caller must release the temporary root even if it loses the reservation.
func (s *StepClient) PrepareRoot(parent context.Context) (context.Context, func(), error) {
	ctx, cancel := context.WithTimeout(parent, operationTimeout)
	dir, err := os.MkdirTemp("", "step-root-*")
	if err != nil {
		cancel()
		return nil, nil, err
	}
	release := func() { cancel(); os.RemoveAll(dir) }
	root := preparedRoot{s, filepath.Join(dir, "root.crt")}
	if err = s.fetchRoot(ctx, root.path); err != nil {
		release()
		return nil, nil, err
	}
	return context.WithValue(ctx, preparedRootKey{}, root), release, nil
}

// authorization returns the common flags for the final CA command.
func (s *StepClient) authorization(ctx context.Context, dir, subject string, sans []string, revoke bool) ([]string, error) {
	rootPath := filepath.Join(dir, "root.crt")
	if root, ok := ctx.Value(preparedRootKey{}).(preparedRoot); ok && root.client == s {
		rootPath = root.path
	} else if err := s.fetchRoot(ctx, rootPath); err != nil {
		return nil, err
	}

	passwordFile := filepath.Join(dir, "password.txt")
	if err := os.WriteFile(passwordFile, []byte(s.ProvisionerPassword), 0600); err != nil {
		return nil, fmt.Errorf("failed to write password file: %w", err)
	}
	defer os.Remove(passwordFile)

	args := []string{
		"ca", "token", subject,
		"--ca-url", s.CAURL, "--root", rootPath,
		"--provisioner", s.ProvisionerName, "--provisioner-password-file", passwordFile,
	}
	if revoke {
		args = append(args, "--revoke")
	}
	for _, san := range sans {
		args = append(args, "--san", san)
	}
	output, err := runStep(ctx, args...)
	if err != nil {
		return nil, err
	}
	// The CLI may print informational text before the JWT.
	for _, line := range strings.Split(string(output), "\n") {
		if token := strings.TrimSpace(line); strings.HasPrefix(token, "ey") {
			return []string{"--token", token, "--ca-url", s.CAURL, "--root", rootPath}, nil
		}
	}
	return nil, fmt.Errorf("failed to extract JWT token from step ca token output")
}

func (s *StepClient) IssueCertificate(ctx context.Context, cn string, sans []string, notAfterDays int, keyType string) (*CertBundle, error) {
	return s.IssueWithReservation(ctx, cn, sans, notAfterDays, keyType, nil)
}

// IssueWithReservation records intent after authorization, before the signing command.
func (s *StepClient) IssueWithReservation(ctx context.Context, cn string, sans []string, notAfterDays int, keyType string, reserve func() error) (*CertBundle, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()

	keyArgs, err := keyArguments(keyType)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "step-cert-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)

	auth, err := s.authorization(ctx, dir, cn, sans, false)
	if err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "cert.crt")
	keyPath := filepath.Join(dir, "cert.key")
	args := []string{"ca", "certificate", cn, certPath, keyPath}
	args = append(args, auth...)
	args = append(args, keyArgs...)
	if reserve != nil {
		if err := reserve(); err != nil {
			return nil, err
		}
	}
	bundle, err := s.sign(ctx, args, certPath, notAfterDays)
	if err != nil {
		return nil, err
	}
	// Preserve the confirmed serial even when the private key is unavailable.
	bundle.KeyPEM, err = os.ReadFile(keyPath)
	bundle.Evidence = s.verifyLeaf(bundle, auth[len(auth)-1], cn, keyType, sans, nil)
	if bundle.Evidence.Leaf == "" {
		return nil, &UnverifiedLeaf{bundle.Serial}
	}
	if err != nil || len(bundle.KeyPEM) == 0 {
		return bundle, errKeyRead
	}
	return bundle, nil
}

func ParseCSR(csrPEM string) (*x509.CertificateRequest, error) {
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

	return csr, nil
}

// CSRInputError identifies a request the caller can correct before signing.
type CSRInputError string

func (e CSRInputError) Error() string { return string(e) }

func (s *StepClient) SignCSR(ctx context.Context, csrPEM string, notAfterDays int) (*CertBundle, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()

	csr, err := ParseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	cn := strings.TrimSpace(csr.Subject.CommonName)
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
	if err := os.WriteFile(csrPath, []byte(csrPEM), 0644); err != nil {
		return nil, fmt.Errorf("failed to write CSR file: %w", err)
	}
	auth, err := s.authorization(ctx, tempDir, cn, sans, false)
	if err != nil {
		return nil, err
	}
	args := []string{"ca", "sign", csrPath, certPath}
	bundle, err := s.sign(ctx, append(args, auth...), certPath, notAfterDays)
	if err != nil {
		return nil, err
	}
	bundle.CN, bundle.SANs = cn, sans
	bundle.Evidence = s.verifyLeaf(bundle, auth[len(auth)-1], cn, "", sans, csr)
	if bundle.Evidence.Leaf == "" {
		return nil, &UnverifiedLeaf{bundle.Serial}
	}
	return bundle, nil
}

type UnverifiedLeaf struct{ Serial string }

func (*UnverifiedLeaf) Error() string { return "certificate verification failed" }

type UnconfirmedRevocation struct{ error }

func (e *UnconfirmedRevocation) Unwrap() error { return e.error }

// UnconfirmedSigning distinguishes failures after the signing boundary
// from preparation failures (validation, temporary files, root or token).
type UnconfirmedSigning struct{ Cause error }

func (e *UnconfirmedSigning) Error() string { return e.Cause.Error() }
func (e *UnconfirmedSigning) Unwrap() error { return e.Cause }

func (s *StepClient) sign(ctx context.Context, args []string, certPath string, notAfterDays int) (bundle *CertBundle, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = &UnconfirmedSigning{err}
		}
	}()
	if notAfterDays > 0 {
		args = append(args, "--not-after", fmt.Sprintf("%dh", notAfterDays*24))
	}
	if output, err := runStep(ctx, args...); err != nil {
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
	serial, notAfter, err := s.parseCertificate(leafPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return &CertBundle{
		CertPEM:      leafPEM,
		ChainPEM:     chainPEM,
		FullChainPEM: fullChainPEM,
		Serial:       serial,
		NotAfter:     notAfter,
	}, nil
}

// RevokeCertificate revokes a certificate at the CA.
func (s *StepClient) RevokeCertificate(ctx context.Context, serial string) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()

	if serial == "" {
		return fmt.Errorf("cannot revoke: no serial number on record for this certificate")
	}

	tempDir, err := os.MkdirTemp("", "step-revoke-*")
	if err != nil {
		return fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)

	auth, err := s.authorization(ctx, tempDir, serial, nil, true)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	args := []string{"ca", "revoke", serial}
	var started bool
	output, err := runCommand(ctx, &started, append(args, auth...)...)
	if !started {
		return err
	}
	if err != nil {
		// A retry after a successful CA call may find the local write unfinished.
		confirmed := fmt.Sprintf("certificate with serial number '%s' is already revoked", serial)
		if strings.TrimSpace(string(output)) != confirmed {
			return &UnconfirmedRevocation{err}
		}
	}
	return nil
}

func (s *StepClient) CreatePFX(ctx context.Context, certPEM, keyPEM, chainPEM, password string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()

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

	if _, err := runStep(ctx, args...); err != nil {
		return nil, err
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

func (s *StepClient) CreateDownloadBundle(ctx context.Context, bundle *CertBundle, format string, pfxPassword string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM); err != nil {
		return nil, errKeyRead
	}
	keyName, keyData := "privkey.pem", bundle.KeyPEM
	if format == "pfx" {
		var err error
		keyName = "cert.p12"
		keyData, err = s.CreatePFX(ctx, string(bundle.CertPEM), string(bundle.KeyPEM), string(bundle.ChainPEM), pfxPassword)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				return nil, errors.Join(errPFXCreate, err)
			}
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
