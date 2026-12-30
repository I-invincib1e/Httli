package workspace

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestAtomicWriteFile_PermissionsAndNoLeftovers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", ".httli")
	target := filepath.Join(dir, FileCollections)
	payload := []byte(`{"requests":{"ping":{"method":"GET","url":"https://example.com"}}}` + "\n")

	if err := AtomicWriteFile(target, payload); err != nil {
		t.Fatalf("AtomicWriteFile: %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("file content = %q, want %q", string(got), string(payload))
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0700 {
			t.Fatalf("dir perm = %o, want 0700", dirInfo.Mode().Perm())
		}
		fileInfo, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if fileInfo.Mode().Perm() != 0600 {
			t.Fatalf("file perm = %o, want 0600", fileInfo.Mode().Perm())
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".json" && filepath.Ext(e.Name()) != ".lock" {
			t.Fatalf("unexpected leftover file %q after atomic write", e.Name())
		}
	}

	// Verify WriteOutputFile also writes atomically with 0600/0700.
	outPath := filepath.Join(t.TempDir(), "out", "response.json")
	if err := WriteOutputFile(outPath, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("WriteOutputFile: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(outPath); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("output file perm check failed: info=%v err=%v", info, err)
		}
	}
}

func TestAdvisoryLock_ExclusiveAndShared(t *testing.T) {
	target := filepath.Join(t.TempDir(), FileConnections)

	lock1, err := LockFile(target)
	if err != nil {
		t.Fatalf("LockFile: %v", err)
	}

	if _, err := TryLockFile(target); !errors.Is(err, ErrLocked) {
		_ = lock1.Unlock()
		t.Fatalf("expected ErrLocked while exclusive lock held, got %v", err)
	}

	if err := lock1.Unlock(); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	// Two shared locks may coexist simultaneously.
	sh1, err := LockFileShared(target)
	if err != nil {
		t.Fatalf("LockFileShared 1: %v", err)
	}
	sh2, err := LockFileShared(target)
	if err != nil {
		_ = sh1.Unlock()
		t.Fatalf("LockFileShared 2: %v", err)
	}
	if _, err := TryLockFile(target); !errors.Is(err, ErrLocked) {
		_ = sh1.Unlock()
		_ = sh2.Unlock()
		t.Fatalf("expected ErrLocked for exclusive TryLock while shared locks held, got %v", err)
	}
	_ = sh1.Unlock()
	_ = sh2.Unlock()

	lock2, err := TryLockFile(target)
	if err != nil {
		t.Fatalf("TryLockFile after unlocks: %v", err)
	}
	_ = lock2.Unlock()
}

func TestConcurrency_UpdateFileLockedAndReaders(t *testing.T) {
	target := filepath.Join(t.TempDir(), FileHistory)
	type counterState struct {
		Count int `json:"count"`
	}

	const workers = 12
	const iters = 10

	var wg sync.WaitGroup
	errs := make(chan error, workers*2)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				err := UpdateFileLocked(target, func(existing []byte) ([]byte, error) {
					var st counterState
					if len(existing) > 0 {
						if uErr := json.Unmarshal(existing, &st); uErr != nil {
							return nil, uErr
						}
					}
					st.Count++
					return json.Marshal(st)
				})
				if err != nil {
					errs <- err
					return
				}
			}
		}()
	}

	// Concurrent readers verifying no torn or corrupt reads are ever observed.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters*2; i++ {
				b, err := ReadFileLocked(target)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					errs <- err
					return
				}
				var st counterState
				if uErr := json.Unmarshal(b, &st); uErr != nil {
					errs <- uErr
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent update/read failed: %v", err)
	}

	finalBytes, err := ReadFileLocked(target)
	if err != nil {
		t.Fatalf("final ReadFileLocked: %v", err)
	}
	var final counterState
	if err := json.Unmarshal(finalBytes, &final); err != nil {
		t.Fatalf("final unmarshal: %v", err)
	}
	if final.Count != workers*iters {
		t.Fatalf("final count = %d, want %d (lost update!)", final.Count, workers*iters)
	}
}

func TestCrossProcessAdvisoryLock(t *testing.T) {
	if os.Getenv("HTTLI_TEST_CHILD_LOCK") == "1" {
		target := os.Getenv("HTTLI_TEST_LOCK_TARGET")
		lock, err := TryLockFile(target)
		if errors.Is(err, ErrLocked) {
			os.Exit(42)
		}
		if err != nil {
			os.Exit(2)
		}
		_ = lock.Unlock()
		os.Exit(0)
	}

	target := filepath.Join(t.TempDir(), FileCollections)
	lock, err := LockFile(target)
	if err != nil {
		t.Fatalf("parent LockFile: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestCrossProcessAdvisoryLock$")
	cmd.Env = append(os.Environ(),
		"HTTLI_TEST_CHILD_LOCK=1",
		"HTTLI_TEST_LOCK_TARGET="+target,
	)
	err = cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 {
		_ = lock.Unlock()
		t.Fatalf("expected child process to observe ErrLocked (exit 42), got err=%v", err)
	}

	if err := lock.Unlock(); err != nil {
		t.Fatalf("parent Unlock: %v", err)
	}

	// Now child should acquire lock cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for {
		cmd2 := exec.Command(os.Args[0], "-test.run=^TestCrossProcessAdvisoryLock$")
		cmd2.Env = append(os.Environ(),
			"HTTLI_TEST_CHILD_LOCK=1",
			"HTTLI_TEST_LOCK_TARGET="+target,
		)
		if err := cmd2.Run(); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("child failed to acquire lock after parent unlocked: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
