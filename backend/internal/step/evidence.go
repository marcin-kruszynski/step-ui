package step

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Only the verifier's fingerprints leave the temporary signing directory.
type Evidence struct{ PublicKey, Leaf, Issuer string }

func fingerprint(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func (s *StepClient) verifyLeaf(b *CertBundle, rootPath string, cn, keyType string, names []string, csr *x509.CertificateRequest) Evidence {
	rootData, err := os.ReadFile(rootPath)
	if err != nil {
		return Evidence{}
	}
	rootBlock, _ := pem.Decode(rootData)
	block, _ := pem.Decode(b.CertPEM)
	if rootBlock == nil || block == nil || fingerprint(rootBlock.Bytes) != strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s.CARootFingerprint), ":", "")) {
		return Evidence{}
	}
	root, err := x509.ParseCertificate(rootBlock.Bytes)
	if err != nil || !root.IsCA {
		return Evidence{}
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.String() != b.Serial || leaf.Subject.CommonName != cn {
		return Evidence{}
	}
	roots, chain := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	chain.AppendCertsFromPEM(b.ChainPEM)
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: chain, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil || len(paths[0]) < 2 {
		return Evidence{}
	}
	// Do not deliver unrelated certificates appended to a valid leaf.
	rest := b.ChainPEM
	for i := 1; len(bytes.TrimSpace(rest)) != 0; i++ {
		next, tail := pem.Decode(rest)
		if next == nil || i >= len(paths[0]) || !bytes.Equal(next.Bytes, paths[0][i].Raw) {
			return Evidence{}
		}
		rest = tail
	}
	if csr != nil {
		if !bytes.Equal(csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
			return Evidence{}
		}
	} else {
		switch key := leaf.PublicKey.(type) {
		case *ecdsa.PublicKey:
			if keyType == "" {
				keyType = DefaultKeyType
			}
			if keyType != "ec-p"+strconv.Itoa(key.Curve.Params().BitSize) {
				return Evidence{}
			}
		case *mldsa.PublicKey:
			// X509KeyPair below compares the private key's public key to the leaf.
			if keyType != strings.ToLower(key.Parameters().String()) {
				return Evidence{}
			}
		case *rsa.PublicKey:
			if keyType != "rsa-"+strconv.Itoa(key.N.BitLen()) {
				return Evidence{}
			}
		default:
			return Evidence{}
		}
		if len(b.KeyPEM) > 0 {
			if _, err = tls.X509KeyPair(b.CertPEM, b.KeyPEM); err != nil {
				return Evidence{}
			}
		}
	}
	actual := typedSANs(leaf.DNSNames, leaf.IPAddresses, leaf.EmailAddresses, leaf.URIs)
	var expected []string
	if csr != nil {
		expected = typedSANs(csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs)
	} else {
		if len(names) == 0 && len(actual) > 0 {
			names = []string{cn}
		}
		for _, name := range names {
			switch {
			case net.ParseIP(name) != nil:
				expected = append(expected, "ip:"+CanonicalSAN(name))
			default:
				if u, err := url.Parse(name); err == nil && u.IsAbs() {
					expected = append(expected, "uri:"+u.String())
				} else if strings.Contains(name, "@") {
					expected = append(expected, "email:"+name)
				} else {
					expected = append(expected, "dns:"+name)
				}
			}
		}
	}
	slices.Sort(expected)
	slices.Sort(actual)
	if !slices.Equal(slices.Compact(expected), slices.Compact(actual)) {
		return Evidence{}
	}
	return Evidence{fingerprint(leaf.RawSubjectPublicKeyInfo), fingerprint(leaf.Raw), fingerprint(paths[0][1].Raw)}
}

// CanonicalSAN changes only IP literals. DNS names and other SANs retain
// their original spelling in the signing intent.
func CanonicalSAN(name string) string {
	if ip := net.ParseIP(name); ip != nil {
		return ip.String()
	}
	return name
}

func typedSANs(dns []string, ips []net.IP, emails []string, uris []*url.URL) []string {
	var names []string
	for _, d := range dns {
		names = append(names, "dns:"+d)
	}
	for _, ip := range ips {
		names = append(names, "ip:"+ip.String())
	}
	for _, email := range emails {
		names = append(names, "email:"+email)
	}
	for _, uri := range uris {
		names = append(names, "uri:"+uri.String())
	}
	return names
}
