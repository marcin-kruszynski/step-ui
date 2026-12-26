//go:build linux

package main

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"gorm.io/gorm"
	"os"
	"os/exec"
	"path/filepath"
	"step-ca-webui/internal/config"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/settings"
	"strings"
	"testing"
)

func digest(t *testing.T, dir string) string {
	h := sha256.New()
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprint(h, path, info.Mode(), info.ModTime())
		if !info.IsDir() {
			b, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			h.Write(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
func TestDoctorPilot(t *testing.T) {
	if path := os.Getenv("S41_LOCK_TEST"); path != "" {
		if unlock, err := lockExisting(path); err == nil {
			unlock()
			t.Fatal("second process admitted")
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "certs.db")
	key := filepath.Join(dir, "settings.key")
	check := func(name, k, pin string, want bool) {
		t.Helper()
		before := digest(t, dir)
		unlock, err := lockExisting(path)
		if err == nil {
			err = inspect(path, k, pin)
			unlock()
		}
		if (err == nil) != want || before != digest(t, dir) {
			t.Fatalf("%s: %v", name, err)
		}
		t.Log(name, "unchanged", before, err)
	}
	check("empty", key, "a", false)
	d, err := db.NewBundledDatabase(path, "a")
	if err != nil {
		t.Fatal(err)
	}
	s, err := settings.Open(d.DB, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal("fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Put("sso", map[string]string{"provider_name": "enc:team", "client_secret": sealed}, "fixture"); err != nil {
		t.Fatal(err)
	}
	c, _ := d.DB.DB()
	c.Close()
	check("existing", key, "a", true)
	check("wrong CA", key, "b", false)
	wrong := filepath.Join(dir, "wrong")
	if err = os.WriteFile(wrong, []byte("synthetic-key-for-refusal"), 0600); err != nil {
		t.Fatal(err)
	}
	check("wrong key", wrong, "a", false)
	before := digest(t, dir)
	release, err := lockExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDoctorPilot$")
	cmd.Env = []string{"S41_LOCK_TEST=" + path}
	if err = cmd.Run(); err != nil || before != digest(t, dir) {
		t.Fatal("conflict", err)
	}
	t.Log("second process rejected, unchanged", before)
}

func TestDoctorWAL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "certs.db")
	conn, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if _, err = conn.Exec("PRAGMA journal_mode=WAL; CREATE TABLE example (n INTEGER); INSERT INTO example VALUES(42)"); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Stat(path + "-wal"); err != nil || f.Size() == 0 {
		t.Fatal("missing WAL")
	}
	before := digest(t, dir)
	copy, clean, err := snapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clean()
	var n int
	if copy.QueryRow("SELECT n FROM example").Scan(&n) != nil || n != 42 || digest(t, dir) != before {
		t.Fatal("lost committed WAL row or touched source")
	}
}

func TestInterruptedInstall(t *testing.T) {
	if path := os.Getenv("S41_CRASH"); path != "" {
		_, _ = db.Install(path, nil, func(tx *gorm.DB) error {
			if err := tx.Exec("CREATE TABLE partial_import AS SELECT randomblob(4000000)").Error; err != nil {
				return err
			}
			os.Exit(37)
			return nil
		})
		t.Fatal("crash point not reached")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "certs.db")
	t.Setenv("STEP_UI_PROJECT", "fixture")
	cfg := &config.Config{DBPath: path, CARootFingerprint: strings.Repeat("a", 64), CORSAllowedOrigin: "http://localhost:3000"}
	d, err := db.NewBundledDatabase(path, cfg.CARootFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = settings.Open(d.DB, "", dir); err != nil {
		t.Fatal(err)
	}
	raw, _ := d.DB.DB()
	raw.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptedInstall$")
	cmd.Env = []string{"S41_CRASH=" + path}
	var exit *exec.ExitError
	if !errors.As(cmd.Run(), &exit) || exit.ExitCode() != 37 {
		t.Fatal("wrong crash point")
	}
	before := digest(t, dir)
	snap, clean, err := snapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if snap.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='partial_import'").Scan(&n) != nil || n != 0 {
		t.Fatal("partial transaction")
	}
	clean()
	if digest(t, dir) != before {
		t.Fatal("source changed")
	}
	_, err = db.Install(path, nil, func(tx *gorm.DB) error {
		if err := stamp(cfg)(tx); err != nil {
			return err
		}
		return tx.Exec("INSERT INTO step_installation DEFAULT VALUES").Error
	})
	if err == nil || !strings.Contains(err.Error(), "NOT NULL") {
		t.Fatal("expected write error")
	}
	d, err = db.Install(path, nil, stamp(cfg))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = d.DB.DB()
	raw.Close()
	for i := 0; i < 2; i++ {
		if err = validate(cfg, ""); err != nil {
			t.Fatal(err)
		}
		d, err = db.Restart(path)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ = d.DB.DB()
		if raw.QueryRow("SELECT count(*) FROM step_installation").Scan(&n) != nil || n != 1 {
			t.Fatal("duplicate stamp")
		}
		raw.Close()
	}
	t.Setenv("STEP_UI_PROJECT", "different")
	if validate(cfg, "") == nil {
		t.Fatal("wrong project")
	}
	t.Setenv("STEP_UI_PROJECT", "fixture")
	raw, _ = sql.Open("sqlite3", path)
	if _, err = raw.Exec("PRAGMA user_version=401"); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	before = digest(t, dir)
	if validate(cfg, "") == nil || digest(t, dir) != before {
		t.Fatal("future schema")
	}
	if err = os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	before = digest(t, dir)
	if validate(cfg, "") == nil || digest(t, dir) != before {
		t.Fatal("corrupt DB")
	}
}

func TestDelayedSQLiteWriter(t *testing.T) {
	if path := os.Getenv("S41_WRITER"); path != "" {
		conn, err := sql.Open("sqlite3", path+"?_busy_timeout=10")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err = conn.Exec("INSERT INTO sample VALUES (2)"); err == nil || !strings.Contains(err.Error(), "locked") {
			t.Fatal("writer was not excluded", err)
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "certs.db")
	conn, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec("CREATE TABLE sample(id INTEGER); INSERT INTO sample VALUES(1)"); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	before := digest(t, dir)
	release, err := holdSource(path)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	writer := exec.Command(os.Args[0], "-test.run=^TestDelayedSQLiteWriter$")
	writer.Env = []string{"S41_WRITER=" + path}
	if err = writer.Run(); err != nil || digest(t, dir) != before {
		t.Fatal("delayed process changed inventory", err)
	}
	initial, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.Rename(path, path+".old") != nil || os.WriteFile(path, data, 0600) != nil {
		t.Fatal("fixture replacement")
	}
	if sameInventory(path, initial) {
		t.Fatal("replacement accepted")
	}
}

func TestSourceCommitment(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, dir := range []string{a, b} {
		conn, err := sql.Open("sqlite3", filepath.Join(dir, "certs.db"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = conn.Exec("CREATE TABLE certificates(id INTEGER)"); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if err = os.WriteFile(filepath.Join(dir, "settings.key"), []byte(filepath.Base(dir)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	id, err := sourceID(a, "3.1.1", "first", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range [][3]string{{a, "3.1.0", "first"}, {a, "3.1.1", "other"}, {b, "3.1.1", "first"}} {
		if other, err := sourceID(test[0], test[1], test[2], ""); err != nil || other == id {
			t.Fatal("source substitution")
		}
	}
}

func TestWorkingCopyCommitment(t *testing.T) {
	source, work := t.TempDir(), t.TempDir()
	for _, file := range []string{"certs.db", "settings.key", ".step-ui-bootstrap"} {
		if err := os.WriteFile(filepath.Join(source, file), []byte(file), 0644); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := sourceID(source, "3.3.0", "fixture", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = copyTree(source, work); err != nil {
		t.Fatal(err)
	}
	if id, err := copyID(work, source, "3.3.0", "fixture", ""); err != nil || id != expected {
		t.Fatal("valid copy rejected", err)
	}
	if err = os.WriteFile(filepath.Join(work, ".step-ui-bootstrap"), []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	if id, err := copyID(work, source, "3.3.0", "fixture", ""); err != nil || id == expected {
		t.Fatal("working marker substitution", err)
	}
	if id, err := sourceID(source, "3.3.0", "fixture", ""); err != nil || id != expected {
		t.Fatal("source changed", err)
	}
}

func TestBackupFileIndependence(t *testing.T) {
	for _, shared := range []string{"settings.key", "db-wal", "db-shm", "db-journal", "db", "renamed"} {
		t.Run(shared, func(t *testing.T) {
			dir, backup := t.TempDir(), t.TempDir()
			c := &config.Config{DBPath: filepath.Join(dir, "db")}
			for _, root := range []string{dir, backup} {
				for _, name := range []string{"db", "settings.key", "db-wal", "db-shm", "db-journal"} {
					if err := os.WriteFile(filepath.Join(root, name), []byte("same"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := checkBackupAt(c, backup); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(backup, shared)
			if shared == "renamed" {
				target = filepath.Join(backup, "db-shm")
				shared = "db-wal"
			}
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(filepath.Join(dir, shared), target); err != nil {
				t.Fatal(err)
			}
			if checkBackupAt(c, backup) == nil {
				t.Fatal("shared file accepted")
			}
		})
	}
}

func TestResetUsernameSelection(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		want   string
		lookup bool
	}{
		{nil, "", true}, {[]string{"operator"}, "operator", true}, {[]string{""}, "", false},
	} {
		called := false
		stop := errors.New("stop before prompt")
		err := resetAdminPassword(func(q adminRequest) (adminResult, error) {
			called = true
			if q.Action != "find" || q.Username != tc.want {
				t.Fatal(q.Action, q.Username)
			}
			return adminResult{}, stop
		}, tc.args...)
		if err == nil || called != tc.lookup || (called && !errors.Is(err, stop)) {
			t.Fatalf("args=%q lookup=%v err=%v", tc.args, called, err)
		}
	}
}
