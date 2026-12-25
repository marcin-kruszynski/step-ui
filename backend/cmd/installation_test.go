//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"step-ca-webui/internal/db"
	"testing"
	"time"
)

func TestInstallationExclusiveInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certs.db")
	release, err := lockInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockInventory(path); err == nil {
		second()
		t.Fatal("second inventory owner")
	}
	release()
	release, err = lockInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("lock created inventory")
	}
}

func TestOwnerAllowsInventoryOperations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certs.db")
	release, err := lockInventory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	database, err := db.NewDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := database.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	// Repair takes the nonblocking exclusive work lock. Check it first so
	// a regression fails immediately instead of blocking the shared lock.
	for _, repair := range []bool{true, false} {
		unlock, err := database.WorkLock(repair)
		if err != nil {
			t.Fatal(err)
		}
		unlock()
	}
}

func TestInstallationAdminNeedsServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certs.db")
	t.Setenv("DB_PATH", path)
	t.Setenv("STEP_UI_WEB", "1")
	for _, action := range []string{"create", "reset-password"} {
		if runAdminCLI([]string{action}) == nil {
			t.Fatal("accepted offline command")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("admin created inventory")
		}
	}
}

func TestAdminDrainOnOpenConnection(t *testing.T) {
	var gate admission
	if !gate.enter() {
		t.Fatal("first request refused")
	}
	socketPath := filepath.Join(t.TempDir(), "admin.sock")
	stop, err := startAdmin(nil, &gate, socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	// A malformed request leaves the connection open without touching SQLite.
	reader := bufio.NewReader(conn)
	request := func(body string) int {
		fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		r, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		return r.StatusCode
	}
	if request("!") != 400 {
		t.Fatal("initial request")
	}
	gate.drain()
	if request(`{"Action":"reset","ID":1,"Hash":"unused"}`) != 503 {
		t.Fatal("admitted after drain")
	}
	gate.active.Done()
	gate.active.Wait()
}
