package db

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestOperationTwoConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.db")
	open := func() *Database {
		d, err := NewDatabase(path)
		if err != nil {
			t.Fatal(err)
		}
		pool, _ := d.DB.DB()
		pool.SetMaxOpenConns(1)
		var level int
		if err := d.DB.Raw("PRAGMA synchronous").Scan(&level).Error; err != nil || level < 2 {
			t.Fatal("reservation writes require synchronous FULL")
		}
		t.Cleanup(func() { pool.Close() })
		return d
	}
	first, second := open(), open()
	reserve := func(d *Database, key string) (bool, error) {
		return d.ReserveOperation(OperationKey{Scope: "one", Key: key, Request: key, OperationID: key}, Operation{ID: key, OriginalKey: key, Kind: "issue", Scope: "one", Intent: "same", State: "started"}, strings.Repeat("ab", 32), func() error { return nil })
	}
	start := make(chan struct{})
	type result struct {
		won bool
		err error
	}
	results := make(chan result, 2)
	for key, d := range map[string]*Database{"zip": first, "terminal": second} {
		go func() { <-start; won, err := reserve(d, key); results <- result{won, err} }()
	}
	close(start)
	a, b := <-results, <-results
	if a.err != nil || b.err != nil || a.won == b.won {
		t.Fatalf("expected one winner: %+v %+v", a, b)
	}
	for _, d := range []*Database{first, second} {
		pool, _ := d.DB.DB()
		pool.Close()
	}
	d := open()
	_, op, err := d.LookupOperation("one", "zip")
	_, alias, other := d.LookupOperation("one", "terminal")
	if err != nil || other != nil || op.ID != alias.ID || op.State != "started" {
		t.Fatal("missing durable binding")
	}
	if won, err := reserve(d, "third"); won || err != nil {
		t.Fatal("orphaned reservation reused")
	}
	if err = d.RecordSigning(op.ID, "rejected", ""); err != nil {
		t.Fatal(err)
	}
	if won, err := reserve(d, "third"); won || err != nil {
		t.Fatal("alias reused")
	}
	if won, err := reserve(d, "fourth"); !won || err != nil {
		t.Fatal("new choice after rejection blocked")
	}
}

func TestOperationInitialVerificationRace(t *testing.T) {
	for _, different := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "race.db")
		open := func() *Database {
			d, err := NewDatabase(path)
			if err != nil {
				t.Fatal(err)
			}
			pool, _ := d.DB.DB()
			t.Cleanup(func() { pool.Close() })
			return d
		}
		a, b := open(), open()
		reserve := func(d *Database, key, pin string, verify func() error) (bool, error) {
			return d.ReserveOperation(OperationKey{Scope: "owner", Key: key, OperationID: key}, Operation{ID: key, Scope: "owner", Intent: "same", State: "started"}, strings.Repeat(pin, 32), verify)
		}
		// Run the other connection inside verification to prove no writer lock is held.
		won, err := reserve(a, "late", "ab", func() error {
			pin := "ab"
			if different {
				pin = "cd"
			}
			ok, err := reserve(b, "fast", pin, func() error { return nil })
			if !ok || err != nil {
				t.Fatalf("concurrent first reservation: %v", err)
			}
			return b.RecordSigning("fast", "completed", "123")
		})
		if won || different && err != ErrAuthority || !different && err != nil {
			t.Fatalf("late winner %v error %v", won, err)
		}
		if !different {
			_, op, err := a.LookupOperation("owner", "late")
			if err != nil || op.ID != "fast" {
				t.Fatal("lost concurrent result")
			}
		}
		if err := a.DB.Delete(&OperationAuthority{}, 1).Error; err != nil {
			t.Fatal(err)
		}
		if won, err := reserve(a, "orphan", "ab", func() error { t.Fatal("verified unbound journal"); return nil }); won || err != ErrAuthority {
			t.Fatal("adopted existing journal")
		}
	}
}
