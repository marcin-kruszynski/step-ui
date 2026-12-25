package main

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	pem, e := io.ReadAll(os.Stdin)
	if e != nil {
		panic(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		panic("root")
	}
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", "127.0.0.1:8443", &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if e != nil {
		panic(e)
	}
	defer c.Close()
	s := c.ConnectionState()
	leaf := s.VerifiedChains[0][0]
	key, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA65() {
		panic("key")
	}
	fmt.Println("PASS verified localhost TLS 1.3, X25519MLKEM768, ML-DSA-65", leaf.SerialNumber)
}
