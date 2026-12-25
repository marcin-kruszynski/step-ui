package uitls

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManagedCopyIndependence(t *testing.T) {
	root, pair, fp := testPEM(t, time.Now())
	const host = "ui.example.test"
	files := map[string][]byte{"mode": []byte("step-ca"), "leaf/root.crt": root, "leaf/site.pem": pair}
	for shared := range files {
		t.Run(shared, func(t *testing.T) {
			dir, backup := t.TempDir(), t.TempDir()
			for _, base := range []string{dir, backup} {
				if err := os.Mkdir(filepath.Join(base, "leaf"), 0700); err != nil {
					t.Fatal(err)
				}
				for name, data := range files {
					if err := os.WriteFile(filepath.Join(base, name), data, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			id, err := StorageID(dir, host, fp)
			if err != nil {
				t.Fatal(err)
			}
			check := func() error { return checkCopies(dir, backup, "", "", host, fp, id) }
			if err := check(); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(backup, shared)
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(filepath.Join(dir, shared), target); err != nil {
				t.Fatal(err)
			}
			if check() == nil {
				t.Fatal("shared TLS file accepted")
			}
		})
	}
}
