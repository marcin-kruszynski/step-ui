package uitls

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestNativeRotation(t *testing.T) {
	now := time.Now()
	root, a, _ := testPEM(t, now)
	other, b, _ := testPEM(t, now)
	const host = "ui.example.test"
	first, err := suppliedPair(append(a, root...), a, host)
	if err != nil {
		t.Fatal(err)
	}
	second, err := suppliedPair(append(b, other...), b, host)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		cert, key []byte
		name      string
	}{
		{a, a, host}, {a, b, host}, {append(a, other...), a, host}, {a, a, "wrong.example.test"},
	} {
		if _, err := suppliedPair(test.cert, test.key, test.name); err == nil {
			t.Fatal("accepted invalid identity")
		}
	}
	m := Manager{pair: first, files: true, host: host}
	config := m.Config()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(root)
	roots.AppendCertsFromPEM(other)
	connect := func(name string, expected *tls.Certificate) *tls.Conn {
		left, right := net.Pipe()
		t.Cleanup(func() { left.Close(); right.Close() })
		left.SetDeadline(time.Now().Add(5 * time.Second))
		right.SetDeadline(time.Now().Add(5 * time.Second))
		server := tls.Server(left, config)
		client := tls.Client(right, &tls.Config{RootCAs: roots, ServerName: name})
		go func() {
			if server.Handshake() == nil {
				server.Write([]byte("ok"))
			}
		}()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if !client.ConnectionState().PeerCertificates[0].Equal(expected.Leaf) {
			t.Fatal("wrong generation")
		}
		return client
	}
	old := connect(host, first)
	m.mu.Lock()
	m.pair = second
	m.mu.Unlock()
	connect("192.0.2.3", second)
	if _, err := old.Read(make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	expired := *second.Leaf
	expired.NotAfter = now
	m.mu.Lock()
	m.pair = &tls.Certificate{Leaf: &expired}
	m.mu.Unlock()
	if _, err := config.GetCertificate(nil); err == nil {
		t.Fatal("expired certificate")
	}
}
