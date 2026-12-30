package workspace

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
)

func TestSessionStore_UserAndDimensionIsolation(t *testing.T) {
	homeDir := t.TempDir()
	wsDir := filepath.Join(t.TempDir(), "proj")
	ws, err := Resolve(ResolveOptions{WorkspaceFlag: wsDir, HomeDir: homeDir})
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("HTTLI_MASTER_KEY", "test-master-key-32-bytes-minimum!!")
	store, err := OpenSessionStore(SessionStoreOptions{Workspace: ws})
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	if store.InMemoryOnly {
		t.Fatal("expected persistent mode when HTTLI_MASTER_KEY is set")
	}

	keyUserA := domain.SessionKey{
		WorkspaceID:    ws.ID,
		EnvName:        "prod",
		UserID:         "user-a",
		ConnectionName: "payments",
		Origin:         "https://api.payments.example.com",
	}
	err = store.Put(domain.SessionRecord{
		Key:          keyUserA,
		AccessToken:  "sk-secret-token-user-a",
		RefreshToken: "rt-secret-user-a",
		CapturedVars: map[string]string{"SESSION_ID": "sess-user-a-999"},
	})
	if err != nil {
		t.Fatalf("Put user-a: %v", err)
	}

	// User B with identical workspace, env, connection, and origin MUST NOT read User A's session.
	keyUserB := keyUserA
	keyUserB.UserID = "user-b"
	if _, err := store.Get(keyUserB); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("User B should not see User A session; got err=%v", err)
	}

	// Different env, connection, or origin MUST NOT replay User A's session.
	diffEnv := keyUserA
	diffEnv.EnvName = "staging"
	if _, err := store.Get(diffEnv); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("different env should not match; got err=%v", err)
	}

	diffConn := keyUserA
	diffConn.ConnectionName = "billing"
	if _, err := store.Get(diffConn); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("different connection should not match; got err=%v", err)
	}

	diffOrigin := keyUserA
	diffOrigin.Origin = "https://evil.example.com"
	if _, err := store.Get(diffOrigin); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("different origin should not match; got err=%v", err)
	}

	diffWS := keyUserA
	diffWS.WorkspaceID = "other-workspace-id"
	if _, err := store.Get(diffWS); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("different workspace should be forbidden; got err=%v", err)
	}

	// Case-insensitive scheme/host origin lookup for User A succeeds.
	lookupA := keyUserA
	lookupA.Origin = "HTTPS://API.PAYMENTS.EXAMPLE.COM"
	gotA, err := store.Get(lookupA)
	if err != nil {
		t.Fatalf("Get User A failed: %v", err)
	}
	if gotA.AccessToken != "sk-secret-token-user-a" || gotA.CapturedVars["SESSION_ID"] != "sess-user-a-999" {
		t.Fatalf("unexpected User A session: %+v", gotA)
	}

	// Verify sessions.enc on disk is encrypted, has 0600 permissions, and contains NO plaintext secrets.
	rawEnc, err := os.ReadFile(ws.SessionsPath())
	if err != nil {
		t.Fatalf("ReadFile sessions.enc: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(ws.SessionsPath())
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("sessions.enc perm = %o, want 0600", info.Mode().Perm())
		}
	}
	for _, secret := range []string{"sk-secret-token-user-a", "rt-secret-user-a", "sess-user-a-999", "user-a"} {
		if strings.Contains(string(rawEnc), secret) {
			t.Fatalf("sessions.enc leaked plaintext %q:\n%s", secret, string(rawEnc))
		}
	}

	// Reopen with same key and verify User A persists while User B stays isolated.
	reopened, err := OpenSessionStore(SessionStoreOptions{Workspace: ws})
	if err != nil {
		t.Fatalf("reopen SessionStore: %v", err)
	}
	gotReopened, err := reopened.Get(keyUserA)
	if err != nil || gotReopened.AccessToken != "sk-secret-token-user-a" {
		t.Fatalf("reopened Get User A failed: rec=%+v err=%v", gotReopened, err)
	}
	if _, err := reopened.Get(keyUserB); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("reopened User B should not see User A; err=%v", err)
	}

	// Wrong master key must fail closed.
	t.Setenv("HTTLI_MASTER_KEY", "wrong-master-key-value")
	if _, err := OpenSessionStore(SessionStoreOptions{Workspace: ws}); err == nil {
		t.Fatal("expected decryption failure with wrong HTTLI_MASTER_KEY")
	}
}

func TestSessionStore_HeadlessInMemoryOnlyFallbackWritesNoFiles(t *testing.T) {
	homeDir := t.TempDir()
	wsDir := filepath.Join(t.TempDir(), "headless-ws")
	ws, err := Resolve(ResolveOptions{WorkspaceFlag: wsDir, HomeDir: homeDir})
	if err != nil {
		t.Fatal(err)
	}

	// Explicitly clear HTTLI_MASTER_KEY and provide no MasterKey / KeyringGet.
	t.Setenv("HTTLI_MASTER_KEY", "")

	store, err := OpenSessionStore(SessionStoreOptions{Workspace: ws})
	if err != nil {
		t.Fatalf("OpenSessionStore headless fallback: %v", err)
	}
	if !store.InMemoryOnly || !store.IsInMemoryOnly() {
		t.Fatal("expected InMemoryOnly=true when no master key or keyring is configured")
	}

	keyA := domain.SessionKey{
		WorkspaceID:    ws.ID,
		EnvName:        "dev",
		UserID:         "alice",
		ConnectionName: "api",
		Origin:         "https://api.example.com",
	}
	keyB := keyA
	keyB.UserID = "bob"

	if err := store.Put(domain.SessionRecord{Key: keyA, AccessToken: "mem-only-alice"}); err != nil {
		t.Fatalf("in-memory Put: %v", err)
	}
	if rec, err := store.Get(keyA); err != nil || rec.AccessToken != "mem-only-alice" {
		t.Fatalf("in-memory Get alice failed: rec=%+v err=%v", rec, err)
	}
	if _, err := store.Get(keyB); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("in-memory Get bob should not read alice's session: err=%v", err)
	}

	// Explicit Persist must fail closed.
	if err := store.Persist(); !errors.Is(err, ErrMasterKeyRequired) {
		t.Fatalf("expected ErrMasterKeyRequired from Persist() in InMemoryOnly mode, got %v", err)
	}

	// RequirePersistence must fail closed at open time.
	if _, err := OpenSessionStore(SessionStoreOptions{
		Workspace:          ws,
		RequirePersistence: true,
	}); !errors.Is(err, ErrMasterKeyRequired) {
		t.Fatalf("expected ErrMasterKeyRequired when RequirePersistence=true without key, got %v", err)
	}

	// Verify ZERO files (no sessions.enc, no fallback key file) were written anywhere under homeDir or wsDir.
	for _, root := range []string{homeDir, wsDir} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !d.IsDir() {
				t.Fatalf("unexpected file written in headless InMemoryOnly mode: %q", path)
			}
			return nil
		})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("WalkDir(%q): %v", root, err)
		}
	}
}

func TestSessionStore_KeyValidationExpirationKeyringAndConcurrency(t *testing.T) {
	homeDir := t.TempDir()
	ws, err := Resolve(ResolveOptions{WorkspaceFlag: filepath.Join(t.TempDir(), "ws"), HomeDir: homeDir})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTLI_MASTER_KEY", "")

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	store, err := OpenSessionStore(SessionStoreOptions{
		Workspace: ws,
		KeyringGet: func(workspaceID string) ([]byte, error) {
			return []byte("keyring-secret-for-" + workspaceID), nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenSessionStore with keyring hook: %v", err)
	}
	if store.InMemoryOnly {
		t.Fatal("expected persistent mode with KeyringGet hook")
	}

	// Reject incomplete SessionKeys.
	invalidKeys := []domain.SessionKey{
		{EnvName: "dev", UserID: "u1", ConnectionName: "api", Origin: "https://api.example.com"},
		{WorkspaceID: ws.ID, UserID: "u1", ConnectionName: "api", Origin: "https://api.example.com"},
		{WorkspaceID: ws.ID, EnvName: "dev", ConnectionName: "api", Origin: "https://api.example.com"},
		{WorkspaceID: ws.ID, EnvName: "dev", UserID: "u1", Origin: "https://api.example.com"},
		{WorkspaceID: ws.ID, EnvName: "dev", UserID: "u1", ConnectionName: "api"},
		{WorkspaceID: ws.ID, EnvName: "dev", UserID: "u1", ConnectionName: "api", Origin: "https://user:pass@api.example.com"},
	}
	for _, k := range invalidKeys {
		if err := store.Put(domain.SessionRecord{Key: k, AccessToken: "tok"}); err == nil {
			t.Fatalf("expected validation error for incomplete/invalid SessionKey %+v", k)
		}
	}

	// Expiration check.
	expKey := domain.SessionKey{
		WorkspaceID:    ws.ID,
		EnvName:        "dev",
		UserID:         "u-exp",
		ConnectionName: "api",
		Origin:         "https://api.example.com",
	}
	if err := store.Put(domain.SessionRecord{
		Key:         expKey,
		AccessToken: "short-lived",
		ExpiresAt:   now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(expKey); err != nil {
		t.Fatalf("expected valid non-expired token: %v", err)
	}
	now = now.Add(6 * time.Minute)
	if _, err := store.Get(expKey); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for expired token, got %v", err)
	}

	// Concurrent puts for distinct users.
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			uid := "user-" + string(rune('a'+idx))
			k := domain.SessionKey{
				WorkspaceID:    ws.ID,
				EnvName:        "prod",
				UserID:         uid,
				ConnectionName: "api",
				Origin:         "https://api.example.com",
			}
			if pErr := store.Put(domain.SessionRecord{Key: k, AccessToken: "tok-" + uid}); pErr != nil {
				errs <- pErr
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent session put error: %v", e)
	}
	for i := 0; i < 10; i++ {
		uid := "user-" + string(rune('a'+i))
		k := domain.SessionKey{
			WorkspaceID:    ws.ID,
			EnvName:        "prod",
			UserID:         uid,
			ConnectionName: "api",
			Origin:         "https://api.example.com",
		}
		rec, err := store.Get(k)
		if err != nil || rec.AccessToken != "tok-"+uid {
			t.Fatalf("missing/wrong session for %s: rec=%+v err=%v", uid, rec, err)
		}
	}
}
