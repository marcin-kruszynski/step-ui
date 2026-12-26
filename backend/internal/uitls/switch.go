package uitls

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"

	"step-ca-webui/internal/catrust"
)

// init-tls links the root-owned next mode into a separate directory before
// publishing it. Copying the bytes or losing the leaf directory cannot restore
// that link. The signer moves it away permanently before its first CA call.
func readyLink(dir string) bool {
	mode, e := os.Lstat(filepath.Join(dir, "mode"))
	if e != nil || !mode.Mode().IsRegular() || mode.Mode().Perm() != 0444 {
		return false
	}
	state := filepath.Join(dir, ".issue")
	st, e := os.Lstat(state)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return false
	}
	link, e := os.Lstat(filepath.Join(state, "ready"))
	if e != nil || !os.SameFile(mode, link) {
		return false
	}
	entries, e := os.ReadDir(state)
	if e != nil {
		return false
	}
	for _, entry := range entries {
		if entry.Name() != "ready" && entry.Name() != "root.tmp" {
			return false
		}
	}
	return true
}

func BeforeSign(dir, fp string, trust *catrust.Fetcher) bool {
	if !readyLink(dir) {
		return false
	}
	leaf := filepath.Join(dir, "leaf")
	st, e := os.Lstat(leaf)
	if e != nil || !st.IsDir() {
		return false
	}
	entries, e := os.ReadDir(leaf)
	if e != nil {
		return false
	}
	// A refused attempt leaves a marker instead of a reservation. It proves the
	// CA signed nothing and never authorizes a second signature by itself.
	roots := 0
	for _, entry := range entries {
		switch entry.Name() {
		case "root.crt":
			roots++
		case "site.pem.denied":
		default:
			return false
		}
	}
	if roots > 1 {
		return false
	}
	if _, e = os.Lstat(filepath.Join(leaf, "site.pem.pending")); !os.IsNotExist(e) {
		return false
	}
	expected, e := trust.Root(context.Background())
	if e != nil || pinnedRoot(expected, fp) == nil {
		return false
	}
	tmp := filepath.Join(dir, ".issue", "root.tmp")
	if roots == 1 {
		if _, e = os.Lstat(tmp); !os.IsNotExist(e) {
			return false
		}
		file := filepath.Join(leaf, "root.crt")
		return privateRoot(file, expected, false)
	}
	if _, e = os.Lstat(tmp); os.IsNotExist(e) {
		return true
	}
	return privateRoot(tmp, expected, true)
}

// ResumeBeforeSign finishes a settlement that a definite CA refusal left
// half-applied. The refusal marker proves the CA signed nothing for the last
// attempt, so restoring the spent consent cannot produce a second issuance.
// An unresolved reservation still stops the start without a retry.
func ResumeBeforeSign(dir, fp string, trust *catrust.Fetcher) bool {
	if restoreRefusedConsent(dir) != nil {
		return false
	}
	return BeforeSign(dir, fp, trust)
}

func restoreRefusedConsent(dir string) error {
	leaf := filepath.Join(dir, "leaf")
	if _, e := os.Lstat(filepath.Join(leaf, "site.pem.pending")); !os.IsNotExist(e) {
		return errors.New(uncertain)
	}
	if _, e := os.Lstat(filepath.Join(leaf, "site.pem.denied")); os.IsNotExist(e) {
		return nil
	}
	state := filepath.Join(dir, ".issue")
	link, spent := filepath.Join(state, "ready"), filepath.Join(state, "spent")
	if _, e := os.Lstat(link); !os.IsNotExist(e) {
		return nil
	}
	if _, e := os.Lstat(spent); e != nil {
		return errors.New(uncertain)
	}
	if e := os.Rename(spent, link); e != nil {
		return e
	}
	return syncDir(link)
}

func privateRoot(path string, expected []byte, partial bool) bool {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > int64(len(expected)) {
		return false
	}
	b, e := os.ReadFile(path)
	return e == nil && (bytes.Equal(b, expected) || partial && bytes.HasPrefix(expected, b))
}

// A crash while staging a root can leave only a prefix of a public PEM.
// Recheck it against the live pinned root before replacing that staging file.
func stageRoot(dir string, data []byte) error {
	stage := filepath.Join(dir, ".issue", "root.tmp")
	dest := filepath.Join(dir, "leaf", "root.crt")
	if _, e := os.Lstat(stage); !os.IsNotExist(e) {
		if !privateRoot(stage, data, true) || os.Remove(stage) != nil {
			return errors.New("restore TLS root staging file")
		}
	}
	f, e := os.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(stage, dest); e != nil {
		return e
	}
	if e = syncDir(dest); e != nil {
		return e
	}
	return syncDir(stage)
}

func (m *Manager) spendSwitch() error {
	dir := filepath.Dir(filepath.Dir(m.path))
	state := filepath.Join(dir, ".issue")
	link := filepath.Join(state, "ready")
	if !readyLink(dir) {
		return errors.New(uncertain)
	}
	if e := os.Rename(link, filepath.Join(state, "spent")); e != nil {
		return e
	}
	return syncDir(link)
}
