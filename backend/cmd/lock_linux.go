package main

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"syscall"
)

// WorkLock uses the inventory directory for issuance and repair. Keep
// lifetime ownership on a separate inode, away from both it and SQLite.
func lockInventory(path string) (func(), error) {
	if os.Getenv("STEP_UI_WEB") != "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return nil, err
		}
	}
	owner := filepath.Join(filepath.Dir(path), ".step-ui-owner")
	if err := os.Mkdir(owner, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	dir, err := os.OpenFile(owner, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		dir.Close()
		return nil, fmt.Errorf("cannot exclusively lock inventory: %w", err)
	}
	return func() { dir.Close() }, nil
}

// An existing inventory can be locked without creating an ownership marker.
func lockExisting(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("restore the existing inventory")
	}
	// Detect active SQLite transactions from a process predating the installation lock.
	probe := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	if err = syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &probe); err != nil || probe.Type != syscall.F_UNLCK {
		f.Close()
		return nil, fmt.Errorf("stop the other SQLite process")
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("stop the other inventory process")
	}
	return func() { f.Close() }, nil
}

func inventoryAccess(path string) error {
	if err := syscall.Access(filepath.Dir(path), 3); err != nil {
		return err
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		info, err := os.Lstat(path + suffix)
		if suffix != "" && os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || syscall.Access(path+suffix, 6) != nil {
			return fmt.Errorf("check inventory permissions")
		}
	}
	return nil
}

func canCreate(dir string) bool { return !readOnly(dir) && syscall.Access(dir, 3) == nil }

func ownership(info os.FileInfo) string {
	stat := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", stat.Uid, stat.Gid)
}

// A shared OFD range lock survives the individual reads done by the snapshot.
// Block SQLite's rollback writer and WAL write lock throughout the copy.
func holdSource(path string) (func(), error) {
	var files []*os.File
	release := func() {
		for _, f := range files {
			f.Close()
		}
	}
	for _, suffix := range []string{"", "-shm"} {
		f, err := os.OpenFile(path+suffix, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if suffix != "" && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			release()
			return nil, err
		}
		files = append(files, f)
		probe := syscall.Flock_t{Type: syscall.F_RDLCK, Whence: 0, Start: 0, Len: 0}
		if err = syscall.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &probe); err != nil {
			release()
			return nil, fmt.Errorf("stop concurrent SQLite writers")
		}
	}
	return release, nil
}

func readOnly(path string) bool {
	var stat unix.Statfs_t
	return unix.Statfs(path, &stat) == nil && stat.Flags&unix.ST_RDONLY != 0
}

// An idle DELETE-mode connection holds no POSIX lock. A write lease
// detects even this case. Never rely on the probe for exclusion: keep
// the SQLite byte range locked across all opens, copies and validation.
func freezeSource(path string) (func() error, func(), error) {
	busy := fmt.Errorf("stop all processes using the original SQLite database")
	f, err := os.OpenFile(path, os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, busy
	}
	initial, err := f.Stat()
	probe := func() error {
		if !sameInventory(path, initial) {
			return busy
		}
		if _, e := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_WRLCK); e != nil {
			return busy
		}
		if _, e := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_UNLCK); e != nil {
			return busy
		}
		return nil
	}
	lock := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	if err != nil || !initial.Mode().IsRegular() || initial.Sys().(*syscall.Stat_t).Nlink != 1 ||
		syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil ||
		syscall.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lock) != nil || probe() != nil {
		f.Close()
		return nil, nil, busy
	}
	return probe, func() { f.Close() }, nil
}

func lockFolder(path string) (func(), error) {
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return func() { f.Close() }, nil
}
