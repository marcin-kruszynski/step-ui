package settings

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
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
	rows, err := db.Query("SELECT key, value FROM app_settings")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, raw string
		if rows.Scan(&key, &raw) != nil || !store.validDocument(key, []byte(raw)) {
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

// Only fields sealed by the corresponding settings writer are ciphertext.
// Provider labels and other user text may legitimately start with "enc:".
func (s *Store) validDocument(key string, raw []byte) bool {
	switch key {
	case "sso":
		var doc struct {
			ClientSecret string `json:"client_secret"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			return false
		}
		_, err := s.Open(doc.ClientSecret)
		return err == nil
	case "alerts":
		var doc struct {
			Destinations []struct {
				Secrets map[string]string `json:"secrets"`
			} `json:"destinations"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			return false
		}
		for _, dest := range doc.Destinations {
			for _, secret := range dest.Secrets {
				if _, err := s.Open(secret); err != nil {
					return false
				}
			}
		}
		return true
	default:
		return json.Valid(raw)
	}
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
