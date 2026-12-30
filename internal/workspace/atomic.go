package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

const (
	// FilePerm enforces owner-only read/write permissions on workspace data files and -o outputs.
	FilePerm os.FileMode = 0600
	// DirPerm enforces owner-only directory access for workspace directories.
	DirPerm os.FileMode = 0700
)

// ErrLocked is returned by non-blocking lock attempts when another holder owns the lock.
var ErrLocked = errors.New("file is locked")

type lockSlot struct {
	mu   sync.RWMutex
	refs int
}

var pathLocks = struct {
	mu    sync.Mutex
	slots map[string]*lockSlot
}{
	slots: make(map[string]*lockSlot),
}

func acquireLockSlot(lockPath string) *lockSlot {
	pathLocks.mu.Lock()
	defer pathLocks.mu.Unlock()
	slot, ok := pathLocks.slots[lockPath]
	if !ok {
		slot = &lockSlot{}
		pathLocks.slots[lockPath] = slot
	}
	slot.refs++
	return slot
}

func releaseLockSlot(lockPath string, slot *lockSlot) {
	pathLocks.mu.Lock()
	defer pathLocks.mu.Unlock()
	slot.refs--
	if slot.refs <= 0 {
		delete(pathLocks.slots, lockPath)
	}
}

// FileLock represents an acquired cross-platform advisory file lock.
type FileLock struct {
	lockPath  string
	file      *os.File
	slot      *lockSlot
	exclusive bool
	mu        sync.Mutex
	released  bool
}

// Unlock releases the OS advisory lock, closes the lock descriptor, and releases the in-process lock.
func (l *FileLock) Unlock() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true

	var firstErr error
	if l.file != nil {
		if err := unlockFileOS(l.file); err != nil {
			firstErr = err
		}
		if err := l.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.file = nil
	}
	if l.slot != nil {
		if l.exclusive {
			l.slot.mu.Unlock()
		} else {
			l.slot.mu.RUnlock()
		}
		releaseLockSlot(l.lockPath, l.slot)
		l.slot = nil
	}
	return firstErr
}

// LockFile acquires a blocking exclusive advisory lock for targetPath using <targetPath>.lock.
func LockFile(targetPath string) (*FileLock, error) {
	return acquireFileLock(targetPath, true, false)
}

// LockFileShared acquires a blocking shared advisory lock for targetPath using <targetPath>.lock.
func LockFileShared(targetPath string) (*FileLock, error) {
	return acquireFileLock(targetPath, false, false)
}

// TryLockFile attempts to acquire an exclusive advisory lock without blocking, returning ErrLocked if busy.
func TryLockFile(targetPath string) (*FileLock, error) {
	return acquireFileLock(targetPath, true, true)
}

func acquireFileLock(targetPath string, exclusive bool, nonBlocking bool) (*FileLock, error) {
	if targetPath == "" {
		return nil, errors.New("lock target path cannot be empty")
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		absTarget = filepath.Clean(targetPath)
	}
	lockPath := canonicalPath(absTarget) + ".lock"
	if err := EnsureDir(filepath.Dir(lockPath)); err != nil {
		return nil, fmt.Errorf("prepare lock directory: %w", err)
	}

	slot := acquireLockSlot(lockPath)
	if nonBlocking {
		var ok bool
		if exclusive {
			ok = slot.mu.TryLock()
		} else {
			ok = slot.mu.TryRLock()
		}
		if !ok {
			releaseLockSlot(lockPath, slot)
			return nil, ErrLocked
		}
	} else {
		if exclusive {
			slot.mu.Lock()
		} else {
			slot.mu.RLock()
		}
	}

	releaseMem := func() {
		if exclusive {
			slot.mu.Unlock()
		} else {
			slot.mu.RUnlock()
		}
		releaseLockSlot(lockPath, slot)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, FilePerm)
	if err != nil {
		releaseMem()
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if runtime.GOOS != "windows" {
		if info, statErr := f.Stat(); statErr == nil && info.Mode().Perm() != FilePerm {
			_ = f.Chmod(FilePerm)
		}
	}

	if err := lockFileOS(f, exclusive, nonBlocking); err != nil {
		_ = f.Close()
		releaseMem()
		return nil, err
	}

	return &FileLock{
		lockPath:  lockPath,
		file:      f,
		slot:      slot,
		exclusive: exclusive,
	}, nil
}

// WithExclusiveLock runs fn while holding an exclusive advisory lock for targetPath.
func WithExclusiveLock(targetPath string, fn func() error) error {
	lock, err := LockFile(targetPath)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Unlock() }()
	return fn()
}

// WithSharedLock runs fn while holding a shared advisory lock for targetPath.
func WithSharedLock(targetPath string, fn func() error) error {
	lock, err := LockFileShared(targetPath)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Unlock() }()
	return fn()
}

// AtomicWriteFile writes data to path atomically under an exclusive advisory lock
// using a same-directory temporary file, Sync, Close, and Rename, enforcing 0600 permissions.
func AtomicWriteFile(path string, data []byte) error {
	return WithExclusiveLock(path, func() error {
		return AtomicWriteFileUnlocked(path, data)
	})
}

// AtomicWriteFileUnlocked performs the atomic temp-file -> Sync -> Close -> Rename write
// with 0600 file permissions and 0700 parent directory permissions.
// Callers must hold the advisory lock for path (e.g. via WithExclusiveLock).
func AtomicWriteFileUnlocked(path string, data []byte) error {
	if path == "" {
		return errors.New("target path cannot be empty")
	}
	dir := filepath.Dir(path)
	if err := EnsureDir(dir); err != nil {
		return fmt.Errorf("ensure parent dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(FilePerm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := renameAtomicOS(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	return nil
}

// WriteOutputFile writes -o command output bytes atomically with strict 0600 file and 0700 directory permissions.
func WriteOutputFile(path string, data []byte) error {
	return AtomicWriteFile(path, data)
}

// AtomicWriteJSON marshals v with indentation and writes it atomically with 0600 permissions.
func AtomicWriteJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return AtomicWriteFile(path, data)
}

// ReadFileLocked reads path while holding a shared advisory lock.
func ReadFileLocked(path string) ([]byte, error) {
	var data []byte
	err := WithSharedLock(path, func() error {
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		data = b
		return nil
	})
	return data, err
}

// UpdateFileLocked runs a locked read-modify-write cycle using atomic write-rename.
// If the file does not exist yet, existing is passed as nil.
func UpdateFileLocked(path string, fn func(existing []byte) ([]byte, error)) error {
	return WithExclusiveLock(path, func() error {
		existing, err := os.ReadFile(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			existing = nil
		}
		next, err := fn(existing)
		if err != nil {
			return err
		}
		return AtomicWriteFileUnlocked(path, next)
	})
}
