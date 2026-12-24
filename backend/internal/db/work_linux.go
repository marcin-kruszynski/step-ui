package db

import (
	"os"
	"syscall"
)

// Use a separate open description of the directory, never a second file
// descriptor on SQLite's inode. Process death releases the shared lock.
func (d *Database) WorkLock(repair bool) (func(), error) {
	f, err := os.Open(d.directory)
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_SH
	if repair {
		mode = syscall.LOCK_EX | syscall.LOCK_NB
	}
	if err = syscall.Flock(int(f.Fd()), mode); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
