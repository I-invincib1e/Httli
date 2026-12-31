//go:build windows

package workspace

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func lockFileOS(f *os.File, exclusive bool, nonBlocking bool) error {
	var flags uint32
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	if nonBlocking {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}

	ol := &windows.Overlapped{}
	err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, ol)
	if err != nil {
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return ErrLocked
		}
		return err
	}
	return nil
}

func unlockFileOS(f *os.File) error {
	ol := &windows.Overlapped{}
	err := windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
	if errors.Is(err, windows.ERROR_NOT_LOCKED) {
		return nil
	}
	return err
}

func renameAtomicOS(tmpPath, dstPath string) error {
	const maxAttempts = 16
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := os.Rename(tmpPath, dstPath)
		if err == nil {
			return nil
		}
		lastErr = err
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return err
		}
		backoff := time.Duration(attempt+1) * 5 * time.Millisecond
		if backoff > 25*time.Millisecond {
			backoff = 25 * time.Millisecond
		}
		time.Sleep(backoff)
	}
	return lastErr
}
