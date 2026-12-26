package catrust

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUnavailableRootClosesConnection(t *testing.T) {
	closed := make(chan struct{}, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "retry", http.StatusServiceUnavailable) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.StartTLS()
	defer server.Close()
	f := New(server.URL, "abcd")
	for range 2 {
		if _, err := f.Root(t.Context()); !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			t.Fatal("idle transport retained after 503")
		}
	}
}
