package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"step-ca-webui/internal/config"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/uitls"
)

// Capture on the stopped original, before cloning. The operator keeps this
// commitment separately. No database or key material is sent to the server.
func sourceID(dir, version, project, key string) (string, error) {
	return copyID(dir, "", version, project, key)
}

func copyID(dir, original, version, project, key string) (string, error) {
	inventory, err := inventoryDigest(dir, original)
	if err != nil {
		return "", err
	}
	if key == "" {
		key = filepath.Join(dir, "settings.key")
	}
	raw, err := os.ReadFile(key)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%q %q %x %x", version, project, inventory, sha256.Sum256(raw))))), nil
}

func identify() error {
	version, err := os.ReadFile("/release/VERSION")
	v := strings.TrimSpace(string(version))
	project := os.Getenv("STEP_UI_PROJECT")
	if err != nil || schemas[v] == "" || project == "" {
		return errors.New("mount the original release VERSION and supply its project name")
	}
	id, err := sourceID("/source", v, project, os.Getenv("SETTINGS_KEY_FILE"))
	if err != nil {
		return errors.New("cannot identify stopped inventory and key")
	}
	fmt.Println(id)
	return nil
}

func copyTree(src, dest string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dest, rel)
		if info.IsDir() {
			return os.Mkdir(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return errors.New("unexpected inventory file")
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			return err
		}
		defer out.Close()
		if _, err = io.Copy(out, in); err != nil {
			return err
		}
		return out.Sync()
	})
}

func sameInventory(path string, initial os.FileInfo) bool {
	current, err := os.Lstat(path)
	return err == nil && os.SameFile(initial, current)
}

func upgrade(c *config.Config, source string, write bool) error {
	if dir := os.Getenv("STEP_UI_TLS_DIR"); dir != "" {
		managed, e := uitls.IsManaged(dir)
		if e != nil || !managed && (!readOnly("/supplied") || !readOnly("/backup-supplied")) {
			return errors.New("restore TLS mode and mount both supplied directories read-only")
		}
		a, x := os.Stat(dir)
		b, y := os.Stat("/backup-tls")
		if x != nil || y != nil || os.SameFile(a, b) || !readOnly("/backup-tls") {
			return errors.New("mount independent TLS backup read-only")
		}
	}
	checkTLS := func() error {
		return uitls.CheckMigration(os.Getenv("STEP_UI_TLS_DIR"), os.Getenv("STEP_UI_TLS_HOST"), c.CARootFingerprint, os.Getenv("STEP_UI_TLS_SOURCE_ID"))
	}
	if err := checkTLS(); err != nil {
		return err
	}
	const dir = "/source"
	if !readOnly(dir) || !readOnly("/backup") || c.SettingsKeyFile != "" && (!readOnly(c.SettingsKeyFile) || !readOnly("/backup-keys/saved")) {
		return errors.New("mount independent inputs read-only")
	}
	origin := *c
	origin.DBPath = dir + "/certs.db"
	project := os.Getenv("STEP_UI_PROJECT")
	dest := filepath.Dir(c.DBPath)
	mismatch := errors.New("source or target changed; verify original project, release, storage and separate source ID")
	if err := emptyTarget(dest); err != nil {
		return err
	}
	initial, err := os.Lstat(origin.DBPath)
	if err != nil || !initial.Mode().IsRegular() {
		return mismatch
	}
	release, err := lockExisting(origin.DBPath)
	if err != nil {
		return err
	}
	defer release()
	done, err := holdSource(origin.DBPath)
	if err != nil {
		return err
	}
	defer done()
	if err = validateInventory(&origin, source, true); err != nil {
		return err
	}
	matches := func(path string) bool {
		id, e := sourceID(path, source, project, c.SettingsKeyFile)
		return e == nil && id == os.Getenv("STEP_UI_SOURCE_ID")
	}
	if !matches(dir) {
		return mismatch
	}
	// No 3.x process can inherit the destination inode. Never open either
	// input for writing, including automatic recovery of SQLite sidecars.
	stage, err := os.MkdirTemp("", "step-upgrade-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	work := filepath.Join(stage, "data")
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if err = os.Mkdir(work, info.Mode().Perm()); err != nil {
		return err
	}
	if err = copyTree(dir, work); err != nil {
		return mismatch
	}
	if actual, e := copyID(work, dir, source, project, c.SettingsKeyFile); e != nil || actual != os.Getenv("STEP_UI_SOURCE_ID") {
		return mismatch
	}
	if !sameInventory(origin.DBPath, initial) || checkBackup(&origin) != nil || !matches(dir) || emptyTarget(dest) != nil {
		return mismatch
	}
	if err := checkTLS(); err != nil {
		return err
	}
	if !write {
		fmt.Printf("Verified upgrade project %s from %s to 4.0 (schema 400)\n", project, source)
		return nil
	}
	staged := *c
	staged.DBPath = filepath.Join(work, "certs.db")
	staged.SettingsKeyFile = keyPath(&staged)
	var pin *string
	if os.Getenv("BUNDLED_CA_CONNECTION") != "" {
		pin = &staged.CARootFingerprint
	}
	d, err := db.Install(staged.DBPath, pin, stamp(&staged))
	if err != nil {
		return errors.New("migration failed on private copy; keep writes stopped")
	}
	raw, err := d.DB.DB()
	if err != nil || raw.Close() != nil {
		return errors.New("cannot close migration copy")
	}
	if err = validate(&staged, ""); err != nil {
		return err
	}
	if !sameInventory(origin.DBPath, initial) || !matches(dir) || checkBackup(&origin) != nil || emptyTarget(dest) != nil {
		return mismatch
	}
	if err := checkTLS(); err != nil {
		return err
	}
	// A partial copy cannot boot. Keep a durable incomplete marker until
	// every file has reached disk and the target itself passes verification.
	marker := filepath.Join(dest, ".step-ui-copying")
	if err = os.Mkdir(marker, 0700); err != nil {
		return err
	}
	folder, err := os.Open(dest)
	if err != nil {
		return err
	}
	defer folder.Close()
	if folder.Sync() != nil {
		return errors.New("cannot protect incomplete copy")
	}
	if err = copyTree(work, dest); err != nil {
		return errors.New("incomplete destination; use a different empty target")
	}
	if err = checkInventory(c, "", true, true); err != nil {
		return err
	}
	if folder.Sync() != nil || os.Remove(marker) != nil || folder.Sync() != nil {
		return errors.New("cannot confirm complete copy; keep writes stopped")
	}
	fmt.Printf("Verified migrated project %s from %s to 4.0 (schema 400)\n", project, source)
	return nil
}

func emptyTarget(dir string) error {
	files, err := os.ReadDir(dir)
	if err != nil || !canCreate(dir) || len(files) != 0 {
		return errors.New("mount a separate empty writable destination at /app/data")
	}
	return nil
}
