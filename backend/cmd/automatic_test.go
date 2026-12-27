//go:build linux

package main

import (
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"step-ca-webui/internal/alerts"
	"step-ca-webui/internal/config"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/settings"
)

const fullSerial = "340282366920938463463374607431768211455"

func automatic(c *config.Config, state string, existing bool) (func(), error) {
	return startStore(c, state, existing, func(*config.Config, bool) error { return nil })
}

func fixtureStore(t *testing.T, old bool) config.Config {
	t.Helper()
	t.Setenv("STEP_UI_PROJECT", "s45")
	dir := t.TempDir()
	c := config.Config{DBPath: dir + "/certs.db", CARootFingerprint: strings.Repeat("a", 64), CORSAllowedOrigin: "http://localhost:3000"}
	if !old {
		return c
	}
	if path := os.Getenv("S45_FIXTURE"); path != "" {
		if e := copyTree(path, dir); e != nil {
			t.Fatal(e)
		}
	} else {
		d, e := db.NewBundledDatabase(c.DBPath, c.CARootFingerprint)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = settings.Open(d.DB, "", dir); e != nil {
			t.Fatal(e)
		}
		if e = d.DB.AutoMigrate(&alerts.SentAlert{}); e != nil {
			t.Fatal(e)
		}
		pool, _ := d.DB.DB()
		pool.Close()
	}
	conn, e := sql.Open("sqlite3", c.DBPath)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if schema(conn.QueryRow(schemaSQL)) != schemas["3.3.0"] {
		t.Fatal("wrong fixture schema")
	}
	if _, e = conn.Exec("INSERT INTO certificates(id,serial) VALUES('fixture',?)", fullSerial); e != nil {
		t.Fatal(e)
	}
	return c
}

func refuseAuto(t *testing.T, c config.Config, state string, existing bool) {
	t.Helper()
	if release, e := automatic(&c, state, existing); e == nil {
		release()
		t.Fatal("unsafe start")
	}
}

func TestAutomaticStart(t *testing.T) {
	for _, old := range []bool{false, true} {
		c := fixtureStore(t, old)
		state := t.TempDir()
		initial := c
		release, e := automatic(&c, state, old)
		if e != nil {
			t.Fatal(e)
		}
		refuseAuto(t, initial, state, old)
		release()
		if e = validate(&c, ""); e != nil {
			t.Fatal(e)
		}
		key := keyPath(&c)
		before, e := os.ReadFile(key)
		if e != nil {
			t.Fatal(e)
		}
		if old {
			restored := t.TempDir()
			if e = copyTree(state+"/current/store/backup", restored); e != nil {
				t.Fatal(e)
			}
			recovery := initial
			recovery.DBPath = restored + "/certs.db"
			done, e := automatic(&recovery, t.TempDir(), true)
			if e != nil {
				t.Fatal(e)
			}
			done()
			for _, p := range []string{c.DBPath, recovery.DBPath} {
				conn, close, e := snapshot(p)
				if e != nil {
					t.Fatal(e)
				}
				var serial string
				if conn.QueryRow("SELECT serial FROM certificates WHERE id='fixture'").Scan(&serial) != nil || serial != fullSerial {
					t.Fatal("serial changed")
				}
				close()
			}
		}
		next := initial
		done, e := automatic(&next, state, old)
		if e != nil {
			t.Fatal(e)
		}
		done()
		after, e := os.ReadFile(keyPath(&next))
		if e != nil || string(before) != string(after) {
			t.Fatal("changed key")
		}
		refuseAuto(t, initial, t.TempDir(), old)
		lost := initial
		lost.DBPath = t.TempDir() + "/certs.db"
		refuseAuto(t, lost, state, old)
		if e = os.Remove(c.DBPath); e != nil {
			t.Fatal(e)
		}
		refuseAuto(t, initial, state, old)
	}
}

func TestAutomaticRefusals(t *testing.T) {
	for _, kind := range []string{"pin", "key", "schema", "journal", "copy", "missing", "other project", "wrong key"} {
		t.Run(kind, func(t *testing.T) {
			c := fixtureStore(t, true)
			state := t.TempDir()
			switch kind {
			case "pin":
				c.CARootFingerprint = strings.Repeat("b", 64)
			case "key":
				if e := os.Remove(keyPath(&c)); e != nil {
					t.Fatal(e)
				}
			case "missing":
				if e := os.Remove(c.DBPath); e != nil {
					t.Fatal(e)
				}
			case "copy":
				if e := os.Symlink("certs.db", filepath.Dir(c.DBPath)+"/unsafe"); e != nil {
					t.Fatal(e)
				}
			case "schema", "journal":
				conn, _ := sql.Open("sqlite3", c.DBPath)
				q := "CREATE TABLE foreign_table(x)"
				if kind == "journal" {
					q = "INSERT INTO operations(id,scope,intent,state) VALUES('o','s','i','signed')"
				}
				if _, e := conn.Exec(q); e != nil {
					t.Fatal(e)
				}
				conn.Close()
			default:
				d, e := db.Install(c.DBPath, nil, stamp(&c))
				if e != nil {
					t.Fatal(e)
				}
				pool, _ := d.DB.DB()
				pool.Close()
				if kind == "wrong key" {
					if e = os.WriteFile(keyPath(&c), []byte(strings.Repeat("x", 32)), 0600); e != nil {
						t.Fatal(e)
					}
				} else {
					t.Setenv("STEP_UI_PROJECT", "foreign")
				}
			}
			before := digest(t, filepath.Dir(c.DBPath))
			refuseAuto(t, c, state, true)
			if before != digest(t, filepath.Dir(c.DBPath)) || !absent(state+"/current") {
				t.Fatal("changed source or published")
			}
		})
	}
}

func TestAutomaticResume(t *testing.T) {
	c := fixtureStore(t, true)
	state := t.TempDir()
	if e := prepareStore(&c, state, true, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
	link, e := os.ReadFile(state + "/prepared/link")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Dir(c.DBPath)+"/"+string(link), 0700); e != nil {
		t.Fatal(e)
	}
	done, e := automatic(&c, state, true)
	if e != nil {
		t.Fatal(e)
	}
	done()
	if e = validate(&c, ""); e != nil {
		t.Fatal(e)
	}
}

func TestAutomaticSQLite(t *testing.T) {
	if path := os.Getenv("S45_OPEN"); path != "" {
		conn, _ := sql.Open("sqlite3", path)
		if _, e := conn.Exec("PRAGMA journal_mode=" + os.Getenv("S45_MODE") + ";UPDATE certificates SET serial='123456789012345678901234567890'"); e != nil {
			t.Fatal(e)
		}
		os.Stdout.Write([]byte("!"))
		os.Stdin.Read(make([]byte, 1))
		os.Exit(0)
	}
	for _, mode := range []string{"DELETE", "WAL"} {
		c := fixtureStore(t, true)
		child := exec.Command(os.Args[0], "-test.run=^TestAutomaticSQLite$")
		child.Env = []string{"S45_OPEN=" + c.DBPath, "S45_MODE=" + mode}
		input, _ := child.StdinPipe()
		output, _ := child.StdoutPipe()
		if e := child.Start(); e != nil {
			t.Fatal(e)
		}
		defer input.Close()
		if _, e := output.Read(make([]byte, 1)); e != nil {
			t.Fatal(e)
		}
		refuseAuto(t, c, t.TempDir(), true)
		input.Close()
		if e := child.Wait(); e != nil {
			t.Fatal(e)
		}
		done, e := automatic(&c, t.TempDir(), true)
		if e != nil {
			t.Fatal(e)
		}
		done()
		conn, clean, e := snapshot(c.DBPath)
		if e != nil {
			t.Fatal(e)
		}
		var serial string
		if conn.QueryRow("SELECT serial FROM certificates").Scan(&serial) != nil || serial != "123456789012345678901234567890" {
			t.Fatal("lost WAL")
		}
		clean()
	}
}

func TestAutomaticFourAndRecovery(t *testing.T) {
	c := fixtureStore(t, true)
	d, e := db.Install(c.DBPath, nil, stamp(&c))
	if e != nil {
		t.Fatal(e)
	}
	pool, _ := d.DB.DB()
	if _, e = pool.Exec(`INSERT INTO admin_users(username,password_hash,role) VALUES ('operator','fixture','viewer');
 INSERT INTO audit_events(cert_id,action) VALUES ('fixture','issued');
 INSERT INTO app_settings(key,value) VALUES ('sso','{"enabled":true,"redirect_url":"http://localhost:3000/api/auth/oidc/callback"}')`); e != nil {
		t.Fatal(e)
	}
	pool.Close()
	state := t.TempDir()
	original := c
	bad := c
	bad.CORSAllowedOrigin = "http://localhost:8888"
	refuseAuto(t, bad, state, true)
	done, e := automatic(&c, state, true)
	if e != nil {
		t.Fatal(e)
	}
	done()
	if e = validate(&c, ""); e != nil {
		t.Fatal(e)
	}
	a, e := os.ReadFile(original.DBPath)
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(c.DBPath)
	if e != nil || string(a) != string(b) {
		t.Fatal("4.x changed on import")
	}
	if e = os.Remove(keyPath(&c)); e != nil {
		t.Fatal(e)
	}
	refuseAuto(t, original, state, true)
}

func TestAutomaticDamagedStage(t *testing.T) {
	c := fixtureStore(t, true)
	state := t.TempDir()
	if e := prepareStore(&c, state, true, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
	path := state + "/prepared/store/backup/certs.db"
	if e := os.WriteFile(path, []byte("short"), 0600); e != nil {
		t.Fatal(e)
	}
	refuseAuto(t, c, state, true)
	if !absent(state + "/current") {
		t.Fatal("accepted corrupt backup")
	}
}

func TestAutomaticExternalKey(t *testing.T) {
	c := fixtureStore(t, true)
	key := keyPath(&c)
	c.SettingsKeyFile = t.TempDir() + "/key"
	if e := os.Rename(key, c.SettingsKeyFile); e != nil {
		t.Fatal(e)
	}
	state := t.TempDir()
	done, e := automatic(&c, state, true)
	if e != nil {
		t.Fatal(e)
	}
	done()
	first, e := os.ReadFile(c.SettingsKeyFile)
	if e != nil {
		t.Fatal(e)
	}
	second, e := os.ReadFile(state + "/current/store/external.key")
	if e != nil || string(first) != string(second) {
		t.Fatal("external key backup")
	}
}

func TestAutomaticIssuerEvidence(t *testing.T) {
	c := fixtureStore(t, true)
	if source := os.Getenv("S45_EXTERNAL_FIXTURE"); source != "" {
		dir := t.TempDir()
		if e := copyTree(source, dir); e != nil {
			t.Fatal(e)
		}
		c.DBPath = dir + "/certs.db"
	} else {
		conn, e := sql.Open("sqlite3", c.DBPath)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = conn.Exec(`UPDATE ca_settings SET root_fingerprint='';
 INSERT INTO operation_authorities(id,fingerprint) VALUES(1,?);
 INSERT INTO operations(id,scope,intent,original_key,state) VALUES('old-op','trial','probe','old-key','rejected');
 INSERT INTO operation_keys(scope,key,operation_id) VALUES('trial','old-key','old-op')`, c.CARootFingerprint); e != nil {
			t.Fatal(e)
		}
		conn.Close()
	}
	bad := c
	bad.CARootFingerprint = strings.Repeat("b", 64)
	refuseAuto(t, bad, t.TempDir(), true)
	missing := t.TempDir()
	if e := copyTree(filepath.Dir(c.DBPath), missing); e != nil {
		t.Fatal(e)
	}
	live := c
	done, e := automatic(&live, t.TempDir(), true)
	if e != nil {
		t.Fatal(e)
	}
	done()
	conn, clean, e := snapshot(live.DBPath)
	if e != nil {
		t.Fatal(e)
	}
	defer clean()
	var state string
	if conn.QueryRow("SELECT state FROM operations WHERE id='old-op'").Scan(&state) != nil || state != "rejected" {
		t.Fatal("journal changed")
	}
	c.DBPath = missing + "/certs.db"
	raw, e := sql.Open("sqlite3", c.DBPath)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = raw.Exec("DELETE FROM operation_authorities; DELETE FROM operations; DELETE FROM operation_keys"); e != nil {
		t.Fatal(e)
	}
	raw.Close()
	refuseAuto(t, c, t.TempDir(), true)
}

func TestStartStoreOfflineGate(t *testing.T) {
	original := fixtureStore(t, true)
	state := t.TempDir()
	offline := func(_ *config.Config, committed bool) error {
		if !committed {
			return restorePair
		}
		return nil
	}
	for _, stage := range []string{"new", "prepared", "current"} {
		c := original
		done, err := startStore(&c, state, true, offline)
		if stage == "current" {
			if err != nil {
				t.Fatal(err)
			}
			done()
			continue
		}
		if err == nil || !absent(state+"/current") {
			t.Fatal("offline commit", stage)
		}
		if stage == "new" {
			if err := prepareStore(&c, state, true, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
		} else {
			done, err = automatic(&c, state, true)
			if err != nil {
				t.Fatal(err)
			}
			done()
		}
	}
}
