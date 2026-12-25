package settings

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

// Check reads existing documents without migrating the table or generating a key.
func Check(db *sql.DB, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	store, err := fromKey(nil, raw, path)
	if err != nil {
		return err
	}
	rows, err := db.Query("SELECT value FROM app_settings")
	if err != nil {
		return err
	}
	defer rows.Close()
	var walk func(any) error
	walk = func(v any) error {
		switch t := v.(type) {
		case string:
			if strings.HasPrefix(t, "enc:") {
				_, err := store.Open(t)
				return err
			}
		case []any:
			for _, item := range t {
				if err := walk(item); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, item := range t {
				if err := walk(item); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for rows.Next() {
		var raw string
		var doc any
		if rows.Scan(&raw) != nil || json.Unmarshal([]byte(raw), &doc) != nil || walk(doc) != nil {
			return errors.New("invalid or unreadable protected settings")
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	var has int
	if err = db.QueryRow("SELECT count(*) FROM pragma_table_info('admin_sessions') WHERE name='oidc_refresh'").Scan(&has); err != nil || has == 0 {
		return err
	}
	grants, err := db.Query("SELECT token_hash,oidc_refresh FROM admin_sessions WHERE coalesce(oidc_refresh,'')<>''")
	if err != nil {
		return err
	}
	defer grants.Close()
	for grants.Next() {
		var hash, ciphertext string
		if err = grants.Scan(&hash, &ciphertext); err != nil {
			return err
		}
		data, e := store.Open(ciphertext)
		var grant struct{ Token, Binding string }
		if e != nil || json.Unmarshal([]byte(data), &grant) != nil || hash == "" || grant.Binding != hash || grant.Token == "" {
			return errors.New("invalid OIDC session grant")
		}
	}
	return grants.Err()
}

func Verify(path, proof, expected string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	store, err := fromKey(nil, raw, path)
	if err != nil {
		return false
	}
	value, err := store.Open(proof)
	return err == nil && value == expected
}
