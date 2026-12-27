package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"step-ca-webui/internal/config"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/uitls"
)

var restorePair = errors.New("incomplete or mismatched installation; restore both original mounts")
var copyFailed = errors.New("cannot verify private backup; check storage and permissions")

func autoMode() bool {
	mode := os.Getenv("STEP_UI_INSTALL")
	return mode == "auto" || mode == "existing"
}

func syncPath(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

func durableTree(root string) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return copyFailed
		}
		return syncPath(path)
	})
}

func directory(path string) bool {
	st, e := os.Lstat(path)
	return e == nil && st.IsDir()
}

func absent(path string) bool {
	_, e := os.Lstat(path)
	return os.IsNotExist(e)
}

// Both mounts survive container replacement. An existing bind is never
// eligible for initialization. Keep the old SQLite inode out of the server.
func startStore(c *config.Config, state string, existing bool, verify func(*config.Config, bool) error) (release func(), err error) {
	src := filepath.Dir(c.DBPath)
	var locks []func()
	unlock := func() {
		for i := len(locks) - 1; i >= 0; i-- {
			locks[i]()
		}
	}
	defer func() {
		if err != nil {
			unlock()
		}
	}()
	for _, dir := range []string{src, state} {
		done, e := lockFolder(dir)
		if e != nil {
			return nil, errors.New("check mounts and stop the other panel")
		}
		locks = append(locks, done)
	}
	current, pending := state+"/current", state+"/prepared"
	// Decide under both locks. A prepared copy never authorizes offline startup.
	if e := verify(c, directory(current) && absent(pending)); e != nil {
		return nil, e
	}
	if dir := os.Getenv("STEP_UI_TLS_DIR"); dir != "" {
		managed, e := uitls.IsManaged(dir)
		mode := os.Getenv("STEP_UI_TLS_MODE")
		match := mode == "auto" || mode == "files" && !managed || mode == "step-ca" && managed
		if e != nil || !match || !absent(dir+"/leaf/site.pem.pending") {
			return nil, errors.New("restore the original TLS mode and reconcile pending issuance")
		}
	}
	probe := func() error { return nil }
	if existing {
		check, done, e := freezeSource(c.DBPath)
		if e != nil {
			return nil, e
		}
		locks = append(locks, done)
		probe = check
	}
	entries, e := os.ReadDir(src)
	if e != nil {
		return nil, restorePair
	}
	bundled := os.Getenv("BUNDLED_CA_CONNECTION")
	if !existing && bundled == "" && autoMode() {
		id, e := os.ReadFile(src + "/.step-ui-bootstrap")
		if e != nil || uuid.Validate(strings.TrimSpace(string(id))) != nil {
			return nil, restorePair
		}
	}
	if !existing && bundled != "" {
		var connection struct{ Bootstrap string }
		raw, e := os.ReadFile(bundled)
		id, x := os.ReadFile(src + "/.step-ui-bootstrap")
		if e != nil || x != nil || json.Unmarshal(raw, &connection) != nil || uuid.Validate(connection.Bootstrap) != nil || strings.TrimSpace(string(id)) != connection.Bootstrap {
			return nil, restorePair
		}
	}
	marker := ""
	for _, v := range entries {
		if strings.HasPrefix(v.Name(), ".step-ui-link-") {
			if marker != "" || !v.IsDir() {
				return nil, restorePair
			}
			marker = v.Name()
		} else if !existing && !(v.Name() == ".step-ui-bootstrap" && v.Type().IsRegular()) {
			return nil, restorePair
		}
	}
	if absent(current) && absent(pending) {
		if marker != "" {
			return nil, restorePair
		}
		files, e := os.ReadDir(state)
		if e != nil {
			return nil, restorePair
		}
		for _, f := range files {
			if !f.IsDir() || !strings.HasPrefix(f.Name(), ".building-") {
				return nil, restorePair
			}
		}
		if err = prepareStore(c, state, existing, probe); err != nil {
			return nil, err
		}
	}
	if !absent(pending) {
		if !absent(current) || !directory(pending) {
			return nil, restorePair
		}
		// Recheck the sealed snapshot even when resuming after a power loss.
		link, e := os.ReadFile(pending + "/link")
		name := string(link)
		if e != nil || !validLink(name) || marker != "" && name != marker {
			return nil, restorePair
		}
		digest, e := digestTree(src, "", nil, src+"/"+name)
		proof, x := os.ReadFile(pending + "/proof")
		staged, y := inventoryDigest(pending+"/store", "")
		if e != nil || x != nil || y != nil || string(proof) != fmt.Sprintf("%x %x", digest, staged) || probe() != nil {
			return nil, restorePair
		}
		candidate := *c
		candidate.DBPath = pending + "/store/data/certs.db"
		dir := os.Getenv("STEP_UI_TLS_DIR")
		store := pending + "/store"
		if dir != "" {
			host := os.Getenv("STEP_UI_TLS_HOST")
			id, e := uitls.StorageID(dir, host, c.CARootFingerprint)
			if e != nil || uitls.CheckCopies(dir, store+"/tls", "/supplied", store+"/supplied", host, c.CARootFingerprint, id) != nil {
				return nil, copyFailed
			}
		} else if !absent(store + "/tls") {
			return nil, restorePair
		}
		if e = validate(&candidate, ""); e != nil {
			return nil, e
		}
		if marker == "" {
			if os.Mkdir(src+"/"+name, 0700) != nil {
				return nil, restorePair
			}
			marker = name
		}
		if syncPath(src) != nil || probe() != nil || os.Rename(pending, current) != nil || syncPath(state) != nil {
			return nil, restorePair
		}
	}
	link, e := os.ReadFile(current + "/link")
	if e != nil || !validLink(marker) || string(link) != marker || !directory(current) || !directory(current+"/store") || !directory(current+"/store/data") {
		return nil, restorePair
	}
	proof, e := os.ReadFile(current + "/proof")
	original, x := digestTree(src, "", nil, src+"/"+marker)
	if e != nil || x != nil || !strings.HasPrefix(string(proof), fmt.Sprintf("%x ", original)) || probe() != nil {
		return nil, restorePair
	}
	candidate := *c
	candidate.DBPath = current + "/store/data/certs.db"
	if !absent(current+"/store/tls") && os.Getenv("STEP_UI_TLS_DIR") == "" {
		return nil, restorePair
	}
	if inventoryAccess(candidate.DBPath) != nil || absent(keyPath(&candidate)) {
		return nil, restorePair
	}
	c.DBPath = candidate.DBPath
	return unlock, nil
}

func validLink(name string) bool {
	id, ok := strings.CutPrefix(name, ".step-ui-link-")
	return ok && len(id) == 36 && uuid.Validate(id) == nil
}

func prepareStore(c *config.Config, state string, existing bool, probe func() error) error {
	src := filepath.Dir(c.DBPath)
	before, e := inventoryDigest(src, "")
	if e != nil {
		return copyFailed
	}
	temp, e := os.MkdirTemp(state, ".building-")
	if e != nil {
		return copyFailed
	}
	defer os.RemoveAll(temp)
	store := temp + "/store"
	data := store + "/data"
	if os.Mkdir(store, 0700) != nil || os.Mkdir(data, 0700) != nil {
		return copyFailed
	}
	staged := *c
	staged.DBPath = data + "/certs.db"
	var key []byte
	if c.SettingsKeyFile != "" {
		key, e = os.ReadFile(c.SettingsKeyFile)
		if e != nil || len(bytes.TrimSpace(key)) < 16 || os.WriteFile(store+"/external.key", key, 0600) != nil {
			return copyFailed
		}
		saved, e := os.ReadFile(store + "/external.key")
		if e != nil || !bytes.Equal(saved, key) {
			return copyFailed
		}
	}
	version := ""
	if existing {
		conn, close, e := snapshot(c.DBPath)
		if e != nil {
			return e
		}
		layout := schema(conn.QueryRow(schemaSQL))
		close()
		for _, v := range []string{"3.3.0", "3.2.0", "3.0.0"} {
			if layout == schemas[v] {
				version = v
				break
			}
		}
		if e = inspectInventory(c, version, true, false, true); e != nil {
			return e
		}
		backup := store + "/backup"
		if os.Mkdir(backup, 0700) != nil || copyTree(src, backup) != nil {
			return copyFailed
		}
		saved, e := inventoryDigest(backup, src)
		if e != nil || saved != before {
			return copyFailed
		}
		if dir := os.Getenv("STEP_UI_TLS_DIR"); dir != "" {
			if backupTLS(dir, store, c.CARootFingerprint) != nil {
				return copyFailed
			}
		}
		if durableTree(store) != nil || syncPath(temp) != nil || syncPath(state) != nil || probe() != nil {
			return copyFailed
		}
		if copyTree(backup, data) != nil {
			return copyFailed
		}
		copied, e := inventoryDigest(data, src)
		if e != nil || copied != before {
			return copyFailed
		}
		staged.SettingsKeyFile = keyPath(&staged)
	}
	if !existing || version != "" {
		var pin *string
		if os.Getenv("BUNDLED_CA_CONNECTION") != "" {
			pin = &staged.CARootFingerprint
		}
		d, e := db.Install(staged.DBPath, pin, stamp(&staged))
		if e != nil {
			return errors.New("installation failed on private copy; check storage")
		}
		pool, e := d.DB.DB()
		if e != nil || pool.Close() != nil {
			return copyFailed
		}
	}
	if e = validate(&staged, ""); e != nil {
		return e
	}
	if key != nil {
		now, e := os.ReadFile(c.SettingsKeyFile)
		if e != nil || !bytes.Equal(key, now) {
			return copyFailed
		}
	}
	after, e := inventoryDigest(src, "")
	stagedDigest, x := inventoryDigest(store, "")
	if e != nil || x != nil || before != after || probe() != nil {
		return copyFailed
	}
	if os.WriteFile(temp+"/link", []byte(".step-ui-link-"+uuid.NewString()), 0600) != nil ||
		os.WriteFile(temp+"/proof", []byte(fmt.Sprintf("%x %x", before, stagedDigest)), 0600) != nil ||
		durableTree(temp) != nil || os.Rename(temp, state+"/prepared") != nil || syncPath(state) != nil {
		return copyFailed
	}
	return nil
}

func backupTLS(dir, store, pin string) error {
	host := os.Getenv("STEP_UI_TLS_HOST")
	id, e := uitls.StorageID(dir, host, pin)
	if e != nil {
		return e
	}
	if os.Mkdir(store+"/tls", 0700) != nil || copyTree(dir, store+"/tls") != nil {
		return copyFailed
	}
	managed, e := uitls.IsManaged(dir)
	if e != nil {
		return e
	}
	if !managed && (os.Mkdir(store+"/supplied", 0700) != nil || copyTree("/supplied", store+"/supplied") != nil) {
		return copyFailed
	}
	return uitls.CheckCopies(dir, store+"/tls", "/supplied", store+"/supplied", host, pin, id)
}
