//go:build unix

package workspace

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func lockFileOS(f *os.File, exclusive bool, nonBlocking bool) error {
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if nonBlocking {
		how |= unix.LOCK_NB
	}

	fd := int(f.Fd())
	for {
		err := unix.Flock(fd, how)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return ErrLocked
		}
		return err
	}
}

func unlockFileOS(f *os.File) error {
	fd := int(f.Fd())
	for {
		err := unix.Flock(fd, unix.LOCK_UN)
		if err == nil || errors.Is(err, unix.EBADF) {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

func renameAtomicOS(tmpPath, dstPath string) error {
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	// Best-effort directory fsync for crash durability of the renamed entry.
	if d, err := os.Open(filepath.Dir(dstPath)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
