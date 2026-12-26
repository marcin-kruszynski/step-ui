package uitls

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// StorageID commits to the source before copying. Keep it separately from both copies.
func StorageID(dir, host, fp string) (string, error) {
	return storageID(dir, "/supplied", host, fp)
}

func storageID(dir, supplied, host, fp string) (string, error) {
	h := sha256.New()
	managed, err := IsManaged(dir)
	if err != nil {
		return "", err
	}
	files := []string{"mode"}
	if managed {
		if !Cached(dir, host, fp) {
			return "", errors.New("invalid or expired managed TLS identity")
		}
		if _, err := os.Lstat(filepath.Join(dir, "leaf", "site.pem.pending")); !os.IsNotExist(err) {
			return "", errors.New(uncertain)
		}
		files = append(files, "leaf/root.crt", "leaf/site.pem")
	} else {
		names, e := suppliedNames()
		if e != nil {
			return "", e
		}
		root, e := os.OpenRoot(supplied)
		if e != nil {
			return "", e
		}
		defer root.Close()
		var pair [2][]byte
		for i, n := range names {
			st, e := root.Lstat(n)
			if e != nil || !st.Mode().IsRegular() || i == 1 && st.Mode().Perm()&0077 != 0 {
				return "", errors.New("use regular TLS files and a private key with restricted permissions")
			}
			pair[i], e = root.ReadFile(n)
			if e != nil {
				return "", e
			}
			fmt.Fprintf(h, "supplied %d %q %o %x\n", i, n, st.Mode().Perm(), sha256.Sum256(pair[i]))
		}
		if _, e = suppliedPair(pair[0], pair[1], host); e != nil {
			return "", e
		}
	}
	for _, file := range files {
		path := filepath.Join(dir, file)
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() || file == "leaf/site.pem" && st.Mode().Perm()&0077 != 0 {
			return "", errors.New("unsafe TLS file or permissions")
		}
		data, e := os.ReadFile(path)
		if e != nil {
			return "", e
		}
		fmt.Fprintf(h, "%s %o %x\n", file, st.Mode().Perm(), sha256.Sum256(data))
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func CheckMigration(dir, host, fp, source string) error {
	if dir == "" && source == "" {
		return nil
	}
	if dir == "" || source == "" {
		return errors.New("supply STEP_UI_TLS_SOURCE_ID and the stopped TLS copies")
	}
	return checkCopies(dir, "/backup-tls", "/supplied", "/backup-supplied", host, fp, source)
}

func checkCopies(dir, backup, live, saved, host, fp, source string) error {
	managed, err := IsManaged(dir)
	if err != nil {
		return err
	}
	files := []string{"mode"}
	if managed {
		files = append(files, "leaf/root.crt", "leaf/site.pem")
	}
	for _, name := range files {
		a, x := os.Lstat(filepath.Join(dir, name))
		b, y := os.Lstat(filepath.Join(backup, name))
		if x != nil || y != nil || os.SameFile(a, b) {
			return errors.New("restore independent TLS storage files")
		}
	}
	if !managed {
		names, e := suppliedNames()
		if e != nil {
			return e
		}
		for _, n := range names {
			a, x := os.Stat(filepath.Join(live, n))
			b, y := os.Stat(filepath.Join(saved, n))
			if x != nil || y != nil || os.SameFile(a, b) {
				return errors.New("restore independent supplied TLS files")
			}
		}
	}
	for _, pair := range [][2]string{{dir, live}, {backup, saved}} {
		id, err := storageID(pair[0], pair[1], host, fp)
		if err != nil || id != source {
			return errors.New("restore independent, matching HTTPS backups and verify STEP_UI_TLS_SOURCE_ID")
		}
	}
	return nil
}
