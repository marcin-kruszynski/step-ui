package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"step-ca-webui/internal/uitls"
	"strings"
	"time"

	"gorm.io/gorm"
	"step-ca-webui/internal/alerts"
	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/config"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/settings"
)

func snapshot(path string) (*sql.DB, func(), error) {
	dir, err := os.MkdirTemp("", "step-ui-")
	if err != nil {
		return nil, nil, err
	}
	dest := filepath.Join(dir, "check.db")
	var conn *sql.DB
	clean := func() {
		if conn != nil {
			conn.Close()
		}
		os.RemoveAll(dir)
	}
	for _, suffix := range []string{"", "-wal", "-journal"} {
		src := path + suffix
		info, e := os.Lstat(src)
		if suffix != "" && os.IsNotExist(e) {
			continue
		}
		if e != nil || !info.Mode().IsRegular() || suffix == "" && info.Size() == 0 {
			clean()
			return nil, nil, errors.New("restore the matching database and journals")
		}
		in, e := os.Open(src)
		if e != nil {
			clean()
			return nil, nil, e
		}
		out, e := os.Create(dest + suffix)
		if e == nil {
			_, e = io.Copy(out, in)
			if closeErr := out.Close(); e == nil {
				e = closeErr
			}
		}
		in.Close()
		if e != nil {
			clean()
			return nil, nil, e
		}
	}
	conn, err = sql.Open("sqlite3", dest+"?mode=rw")
	var check string
	if err != nil || conn.QueryRow("PRAGMA integrity_check").Scan(&check) != nil || check != "ok" {
		clean()
		return nil, nil, errors.New("restore a consistent SQLite backup")
	}
	return conn, clean, nil
}

func inspect(path, key, pin string) error {
	conn, clean, err := snapshot(path)
	if err != nil {
		return err
	}
	defer clean()
	return inspectSnapshot(conn, key, pin)
}

func inspectSnapshot(conn *sql.DB, key, pin string) error {
	if settings.Check(conn, key) != nil {
		return errors.New("restore the matching settings key and database")
	}
	var mismatches int
	if pin == "" || conn.QueryRow("SELECT count(*) FROM ca_settings WHERE coalesce(root_fingerprint,'') NOT IN ('',?)", pin).Scan(&mismatches) != nil || mismatches != 0 {
		return errors.New("compare the trusted CA root fingerprint before continuing")
	}
	return nil
}

const schemaSQL = "SELECT group_concat(sql,'|') FROM (SELECT sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name)"
const early = "7f3c76738a7879fbe62ba0a5357e123ee962a943b97b2c1cc0149b98f73bfbcc"

var schemas = map[string]string{
	"3.0.0": early, "3.1.0": early, "3.1.1": early,
	"3.2.0": "4213c9263fc8fb3c8c2664ccbb77aafe3fc5fd8dc9bf36329d757aa2537d78b9",
	"3.3.0": "44041d46ae041b16a7d0fda11158838bf25877d18f1ccd03dcc675401161f235",
}

func schema(row *sql.Row) string {
	var schema string
	if row.Scan(&schema) != nil || schema == "" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(schema)))
}

// The source commitment always covers the original modes and numeric owners.
// Only a private working copy uses the matching source metadata. Files there
// belong to the unprivileged process and umask may restrict their permissions.
func inventoryDigest(dir, original string) ([32]byte, error) {
	return digestFiles(dir, original, nil)
}

func digestFiles(dir, original string, visit func(os.FileInfo) error) ([32]byte, error) {
	return digestTree(dir, original, visit, "")
}

func digestTree(dir, original string, visit func(os.FileInfo) error, marker string) ([32]byte, error) {
	h := sha256.New()
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if path == marker && info.IsDir() {
			return filepath.SkipDir
		}
		meta := info
		if original != "" {
			meta, err = os.Lstat(filepath.Join(original, rel))
			if err != nil || meta.Mode().Type() != info.Mode().Type() || info.Mode().Perm()&^meta.Mode().Perm() != 0 ||
				ownership(info) != fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()) {
				return errors.New("unexpected working copy permissions")
			}
		}
		fmt.Fprintf(h, "%q %v %s ", rel, meta.Mode(), ownership(meta))
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return errors.New("unexpected file in inventory")
		}
		if visit != nil {
			if err := visit(info); err != nil {
				return err
			}
		}
		fmt.Fprintf(h, "%d ", info.Size())
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(h, f)
		return err
	})
	return [32]byte(h.Sum(nil)), err
}

func keyPath(c *config.Config) string {
	if c.SettingsKeyFile != "" {
		return c.SettingsKeyFile
	}
	return filepath.Join(filepath.Dir(c.DBPath), "settings.key")
}

func stamp(c *config.Config) func(*gorm.DB) error {
	return func(tx *gorm.DB) error {
		store, err := settings.Open(tx, c.SettingsKeyFile, filepath.Dir(c.DBPath))
		if err != nil {
			return err
		}
		if err = tx.AutoMigrate(&alerts.SentAlert{}); err != nil {
			return err
		}
		if err = tx.Exec("CREATE TABLE step_installation (project TEXT NOT NULL, root TEXT NOT NULL, layout TEXT NOT NULL, proof TEXT NOT NULL)").Error; err != nil {
			return err
		}
		layout := schema(tx.Raw(schemaSQL).Row())
		project := os.Getenv("STEP_UI_PROJECT")
		proof, err := store.Seal(project + "/" + c.CARootFingerprint + "/" + layout)
		if err != nil || layout == "" {
			return errors.New("cannot protect installation identity")
		}
		if err = tx.Exec("INSERT INTO step_installation VALUES (?,?,?,?)", project, c.CARootFingerprint, layout, proof).Error; err != nil {
			return err
		}
		return tx.Exec("PRAGMA user_version=400").Error
	}
}

func checkBackup(c *config.Config) error {
	return checkBackupAt(c, "/backup")
}

func checkBackupAt(c *config.Config, backup string) error {
	dir := filepath.Dir(c.DBPath)
	// Compare across both trees even when a shared file has a different name.
	bySize := make(map[int64][]os.FileInfo)
	a, err := digestFiles(dir, "", func(info os.FileInfo) error {
		bySize[info.Size()] = append(bySize[info.Size()], info)
		return nil
	})
	b, e := digestFiles(backup, "", func(info os.FileInfo) error {
		for _, source := range bySize[info.Size()] {
			if os.SameFile(source, info) {
				return errors.New("shared inventory file")
			}
		}
		return nil
	})
	db, statErr := os.Lstat(c.DBPath)
	if err != nil || e != nil || statErr != nil || !db.Mode().IsRegular() || a != b {
		return errors.New("mount a separate matching stopped inventory backup read-only at /backup")
	}
	if c.SettingsKeyFile != "" {
		key, err := os.ReadFile(c.SettingsKeyFile)
		saved, e := os.ReadFile("/backup-keys/saved")
		first, aerr := os.Stat(c.SettingsKeyFile)
		second, berr := os.Stat("/backup-keys/saved")
		if err != nil || e != nil || aerr != nil || berr != nil || os.SameFile(first, second) || first.Mode() != second.Mode() || ownership(first) != ownership(second) || string(key) != string(saved) {
			return errors.New("restore the matching external key and mount its backup at /backup-keys/saved")
		}
	}
	return nil
}

func validate(c *config.Config, source string) error {
	return validateInventory(c, source, false)
}

func validateInventory(c *config.Config, source string, maintenance bool) error {
	return checkInventory(c, source, maintenance, false)
}
func checkInventory(c *config.Config, source string, maintenance, allowStaged bool) error {
	return inspectInventory(c, source, maintenance, allowStaged, false)
}

func inspectInventory(c *config.Config, source string, maintenance, allowStaged, automatic bool) error {
	if _, e := os.Lstat(filepath.Join(filepath.Dir(c.DBPath), ".step-ui-copying")); !os.IsNotExist(e) && !allowStaged {
		return errors.New("incomplete copy; restore into empty storage")
	}
	conn, clean, err := snapshot(c.DBPath)
	if err != nil {
		return err
	}
	defer clean()
	if err = inspectSnapshot(conn, keyPath(c), c.CARootFingerprint); err != nil {
		return err
	}
	var sso struct {
		Enabled  bool
		Redirect string `json:"redirect_url"`
	}
	var raw string
	origin, e := c.BrowserOrigin()
	err = conn.QueryRow("SELECT value FROM app_settings WHERE key='sso'").Scan(&raw)
	if e != nil || err != sql.ErrNoRows && (err != nil || json.Unmarshal([]byte(raw), &sso) != nil || sso.Enabled && sso.Redirect != origin+"/api/auth/oidc/callback") {
		return errors.New("verify stored OIDC callback against the panel origin before migration")
	}
	var version int
	layout := schema(conn.QueryRow(schemaSQL))
	if conn.QueryRow("PRAGMA user_version").Scan(&version) != nil || layout == "" {
		return errors.New("cannot verify schema")
	}
	project := os.Getenv("STEP_UI_PROJECT")
	if os.Getenv("BUNDLED_CA_CONNECTION") != "" {
		var pinned int
		if conn.QueryRow("SELECT count(*) FROM ca_settings WHERE root_fingerprint=?", c.CARootFingerprint).Scan(&pinned) != nil || pinned != 1 {
			return errors.New("restore the original bundled issuer binding")
		}
	}
	if source != "" {
		if version != 0 || schemas[source] != layout {
			return errors.New("unknown or mismatched 3.x schema; verify the exact source release")
		}
		if automatic {
			// External CA installs can have an empty ca_settings table. A
			// verified signing journal also records the original issuer.
			query := "SELECT EXISTS(SELECT 1 FROM ca_settings WHERE root_fingerprint=?1)"
			if source == "3.3.0" {
				query += " OR EXISTS(SELECT 1 FROM operation_authorities WHERE id=1 AND fingerprint=?1)"
			}
			var matched bool
			if conn.QueryRow(query, c.CARootFingerprint).Scan(&matched) != nil || !matched {
				return errors.New("no recorded issuer match; verify the original CA offline")
			}
		} else {
			if project != os.Getenv("STEP_UI_EXPECTED_PROJECT") {
				return errors.New("compare the original Compose project name with STEP_UI_EXPECTED_PROJECT")
			}
			var count int
			record := os.Getenv("STEP_UI_KNOWN_RECORD")
			if conn.QueryRow("SELECT count(*) FROM certificates").Scan(&count) != nil || count == 0 && record != "empty" {
				return errors.New("verify original inventory count before upgrading")
			}
			if count > 0 {
				id, serial, ok := strings.Cut(record, "/")
				if !ok || id == "" || serial == "" || conn.QueryRow("SELECT count(*) FROM certificates WHERE id=? AND serial=?", id, serial).Scan(&count) != nil || count != 1 {
					return errors.New("compare STEP_UI_KNOWN_RECORD with an original certificate ID and full serial")
				}
			}
			if db.RootID(os.Getenv("STEP_UI_TRUSTED_ROOT")) != c.CARootFingerprint {
				return errors.New("compare STEP_UI_TRUSTED_ROOT with the original CA")
			}
			if err = checkBackup(c); err != nil {
				return err
			}
		}
	} else {
		var name, pin, signature, proof string
		if version != 400 || conn.QueryRow("SELECT * FROM step_installation").Scan(&name, &pin, &signature, &proof) != nil || name != project || pin != c.CARootFingerprint || signature != layout {
			return errors.New("not a matching 4.x installation; restore the complete backup or run doctor with the exact source version")
		}
		if !settings.Verify(keyPath(c), proof, name+"/"+pin+"/"+layout) {
			return errors.New("restore the matching settings key and protected installation identity")
		}
	}
	if source == "" || source == "3.3.0" {
		var n int
		if maintenance && (conn.QueryRow("SELECT count(*) FROM operations WHERE state IN ('started','unknown','signed','inventory_failed')").Scan(&n) != nil || n != 0) {
			return errors.New("keep writes stopped; compare unresolved operation IDs with independent CA records; do not retry signing")
		}
		if conn.QueryRow("SELECT count(*) FROM operations o LEFT JOIN operation_keys k ON k.scope=o.scope AND k.key=o.original_key AND k.operation_id=o.id WHERE k.operation_id IS NULL OR coalesce(o.original_key,'')=''").Scan(&n) != nil || n != 0 ||
			conn.QueryRow("SELECT count(*) FROM operation_authorities WHERE id<>1 OR fingerprint<>?", c.CARootFingerprint).Scan(&n) != nil || n != 0 ||
			conn.QueryRow("SELECT count(*) FROM operations WHERE NOT EXISTS (SELECT 1 FROM operation_authorities WHERE id=1)").Scan(&n) != nil || n != 0 ||
			conn.QueryRow("SELECT count(*) FROM operation_keys k LEFT JOIN operations o ON o.id=k.operation_id AND o.scope=k.scope WHERE o.id IS NULL").Scan(&n) != nil || n != 0 {
			return errors.New("verify signing journal, operation IDs and original issuer; do not retry signing")
		}
	}
	return nil
}

func verifyConfig(c *config.Config) error {
	return verifyStart(c, os.Getenv("STEP_UI_INSTALL") == "restart")
}

func verifyStart(c *config.Config, committed bool) error {
	origin, err := c.BrowserOrigin()

	u, parseErr := url.Parse(origin)
	if err != nil || parseErr != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") || c.OIDCRedirectURL != "" && c.OIDCRedirectURL != origin+"/api/auth/oidc/callback" {
		return errors.New("verify browser origin and OIDC callback")
	}
	if bind := os.Getenv("STEP_UI_PUBLISHED_HTTPS"); bind != "" {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if u.Scheme != "https" || !strings.EqualFold(u.Hostname(), os.Getenv("STEP_UI_TLS_HOST")) || port != bind[strings.LastIndexByte(bind, ':')+1:] {
			return errors.New("match HTTPS origin, host and published port")
		}
	}
	if os.Getenv("STEP_UI_PROJECT") == "" || c.DBPath != "/app/data/certs.db" || os.Getenv("STEP_UI_MIGRATE_FROM") != "" {
		return errors.New("verify project, DB_PATH and migration settings")
	}
	c.CARootFingerprint = db.RootID(c.CARootFingerprint)
	if c.CARootFingerprint == "" {
		return errors.New("verify trusted CA fingerprint")
	}
	issuer, e := url.Parse(c.CAURL)
	if e != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return errors.New("verify HTTPS CA URL")
	}
	pem, e := catrust.New(c.CAURL, c.CARootFingerprint).Root(context.Background())
	cached := func(e error) bool {
		var network *net.OpError
		var identity *tls.CertificateVerificationError
		if errors.As(e, &identity) || !(errors.As(e, &network) || errors.Is(e, context.DeadlineExceeded) || errors.Is(e, catrust.ErrUnavailable) || errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF)) {
			return false
		}
		if !committed || os.Getenv("STEP_UI_SOURCE") != "" || !uitls.Cached(os.Getenv("STEP_UI_TLS_DIR"), os.Getenv("STEP_UI_TLS_HOST"), c.CARootFingerprint) {
			return false
		}
		log.Print("CA unreachable. Using verified cached HTTPS identity. Issuance unavailable until CA recovery.")
		return true
	}
	if cached(e) {
		return nil
	}
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(pem) {
		return errors.New("cannot verify live CA root; compare the trusted fingerprint and keep writes stopped")
	}
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, e := client.Get(strings.TrimRight(c.CAURL, "/") + "/health")
	if e != nil {
		if cached(e) {
			return nil
		}
		return errors.New("cannot verify issuer TLS identity; keep writes stopped")
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode >= 500 && cached(catrust.ErrUnavailable) {
			return nil
		}
		return errors.New("check CA health before continuing")
	}
	return nil
}

func doctor(write bool) error {
	c, err := config.Load()
	if err != nil {
		return errors.New("verify installation configuration and secret files")
	}
	if _, err = configuredStepClient(c); err != nil {
		return errors.New("verify CA configuration")
	}
	if err = verifyConfig(c); err != nil {
		return err
	}
	if !write && os.Getenv("STEP_UI_INSTALL") == "new" && os.Getenv("STEP_UI_SOURCE") == "" {
		if _, e := os.Lstat(c.DBPath); os.IsNotExist(e) {
			if err = checkFresh(c); err != nil {
				return err
			}
			fmt.Printf("Verified new project %s for 4.0 (schema 400)\n", os.Getenv("STEP_UI_PROJECT"))
			return nil
		}
	}
	source := os.Getenv("STEP_UI_SOURCE")
	if os.Geteuid() == 0 || c.ProvisionerPassword == "" {
		return errors.New("check installation permissions and credentials")
	}
	if source != "" {
		return upgrade(c, source, write)
	}
	if dir := os.Getenv("STEP_UI_TLS_DIR"); dir != "" {
		managed, e := uitls.IsManaged(dir)
		if e != nil {
			return errors.New("restore HTTPS mode")
		}
		if managed && !uitls.Restartable(dir, os.Getenv("STEP_UI_TLS_HOST"), c.CARootFingerprint) {
			// The host journal, a live issuer and the unspent mode link
			// are independent prerequisites for a first signature.
			if write || os.Getenv("STEP_UI_RESUME_BEFORE_SIGN") != "1" || os.Getenv("STEP_UI_TLS_MODE") != "step-ca" ||
				!uitls.ResumeBeforeSign(dir, c.CARootFingerprint, catrust.New(c.CAURL, c.CARootFingerprint)) {
				return errors.New("restore the matching managed TLS identity before restart")
			}
		}
		if !managed && os.Getenv("STEP_UI_TLS_MODE") == "step-ca" {
			// Only an explicit switch may retire a lost supplied pair.
			// Previously managed files must still belong to this issuer.
			if err := uitls.CheckSwitch(dir, os.Getenv("STEP_UI_TLS_HOST"), c.CARootFingerprint); err != nil {
				return err
			}
		} else if !managed {
			if _, e = uitls.Supplied(); e != nil {
				return errors.New("verify supplied HTTPS identity")
			}
		}
	}
	if write {
		return errors.New("migration requires STEP_UI_SOURCE")
	}
	unlock, err := lockExisting(c.DBPath)
	if err != nil {
		return err
	}
	defer unlock()
	if err = inventoryAccess(c.DBPath); err != nil {
		return err
	}
	if err = validateInventory(c, "", true); err != nil {
		return err
	}
	fmt.Printf("Verified restart project %s for 4.0 (schema 400)\n", os.Getenv("STEP_UI_PROJECT"))
	return nil
}

func checkFresh(c *config.Config) error {
	dir := filepath.Dir(c.DBPath)
	entries, err := os.ReadDir(dir)
	if err != nil || os.Getenv("STEP_UI_INSTALL") != "new" || os.Getenv("STEP_UI_SOURCE") != "" || os.Geteuid() == 0 || c.ProvisionerPassword == "" || !canCreate(dir) {
		return errors.New("inventory missing or inaccessible; restore the matching backup")
	}
	bundled := os.Getenv("BUNDLED_CA_CONNECTION") != ""
	if bundled {
		id, e := os.ReadFile(filepath.Join(dir, ".step-ui-bootstrap"))
		raw, err := os.ReadFile(os.Getenv("BUNDLED_CA_CONNECTION"))
		var connection struct{ Bootstrap string }
		if e != nil || err != nil || json.Unmarshal(raw, &connection) != nil || len(connection.Bootstrap) != 36 || connection.Bootstrap != strings.TrimSpace(string(id)) {
			return errors.New("incomplete CA bootstrap; restore all volumes")
		}
	}
	for _, entry := range entries {
		if entry.Name() != ".step-ui-bootstrap" || !entry.Type().IsRegular() || os.Getenv("BUNDLED_CA_CONNECTION") == "" {
			return errors.New("existing installation traces; restore the matching backup")
		}
	}
	if c.SettingsKeyFile != "" {
		b, err := os.ReadFile(c.SettingsKeyFile)
		if err != nil || len(strings.TrimSpace(string(b))) < 16 {
			return errors.New("verify SETTINGS_KEY_FILE")
		}
	}
	return nil
}
