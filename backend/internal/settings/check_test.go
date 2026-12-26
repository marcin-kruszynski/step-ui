package settings

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

func TestCheckDocumentSecrets(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT)"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "settings.key")
	raw := []byte("synthetic-settings-test-key")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := fromKey(nil, raw, path)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := store.Seal("fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, key, doc string
		valid          bool
	}{
		{"provider", "sso", fmt.Sprintf(`{"provider_name":"enc:team","client_secret":%q}`, sealed), true},
		{"empty", "sso", `{"client_secret":""}`, true},
		{"missing prefix", "sso", `{"client_secret":"broken"}`, false},
		{"invalid ciphertext", "sso", `{"client_secret":"enc:bad"}`, false},
		{"alert name", "alerts", fmt.Sprintf(`{"destinations":[{"name":"enc:team","secrets":{"password":%q}}]}`, sealed), true},
		{"alert secret", "alerts", `{"destinations":[{"secrets":{"password":"broken"}}]}`, false},
		{"bad JSON", "other", `{`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.Exec("DELETE FROM app_settings"); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("INSERT INTO app_settings VALUES (?,?)", tc.key, tc.doc); err != nil {
				t.Fatal(err)
			}
			if err := Check(db, path); (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}
