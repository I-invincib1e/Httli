package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
)

type testScrubber struct {
	secret string
}

func (s testScrubber) ScrubString(in string) string {
	if s.secret == "" {
		return in
	}
	return strings.ReplaceAll(in, s.secret, "[REDACTED]")
}

func (s testScrubber) ScrubBytes(b []byte) []byte {
	return []byte(s.ScrubString(string(b)))
}

func (s testScrubber) ScrubError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(s.ScrubString(err.Error()))
}

func (s testScrubber) WrapWriter(w io.Writer) io.Writer {
	return w
}

func mustTestKey(t *testing.T) []byte {
	t.Helper()
	b64, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	k, err := ParseMasterKey(b64)
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	return k
}

func TestMasterKeyValidation(t *testing.T) {
	t.Run("missing env fails fast", func(t *testing.T) {
		t.Setenv(MasterKeyEnvVar, "")
		if _, err := NewVaultFromEnv(); !errors.Is(err, ErrInvalidMasterKey) {
			t.Fatalf("expected ErrInvalidMasterKey, got %v", err)
		}
	})

	invalidInputs := []struct {
		name string
		val  string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"short_raw", "short-key"},
		{"31_bytes", strings.Repeat("a", 30) + "b"},
		{"16_byte_base64", base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))},
		{"16_byte_hex_32chars", "0123456789abcdef0123456789abcdef"},
		{"all_zero_hex", strings.Repeat("0", 64)},
		{"weak_repeated_byte_hex", strings.Repeat("aa", 32)},
		{"weak_repeated_byte_raw", strings.Repeat("x", 32)},
		{"bad_hex_prefix", "hex:nothex"},
		{"bad_base64_prefix", "base64:!!!"},
		{"short_raw_prefix", "raw:1234"},
	}

	for _, tc := range invalidInputs {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			t.Setenv(MasterKeyEnvVar, tc.val)
			if _, err := NewVaultFromEnv(); !errors.Is(err, ErrInvalidMasterKey) {
				t.Fatalf("input %q: expected ErrInvalidMasterKey, got %v", tc.name, err)
			}
		})
	}

	if _, err := NewVault(make([]byte, 16)); !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("NewVault(16 bytes): expected ErrInvalidMasterKey, got %v", err)
	}
	if _, err := NewVault(make([]byte, 32)); !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("NewVault(all-zero): expected ErrInvalidMasterKey, got %v", err)
	}

	raw := mustTestKey(t)
	validEncodings := []struct {
		name string
		val  string
	}{
		{"hex64", hex.EncodeToString(raw)},
		{"base64_std", base64.StdEncoding.EncodeToString(raw)},
		{"base64_raw_url", base64.RawURLEncoding.EncodeToString(raw)},
		{"hex_prefix", "hex:" + hex.EncodeToString(raw)},
		{"base64_prefix", "base64:" + base64.StdEncoding.EncodeToString(raw)},
		{"raw_nonhex_32", "my-32-byte-secret-master-key-123"},
		{"raw_prefix", "raw:0123456789abcdef0123456789abcdef"},
	}

	for _, tc := range validEncodings {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			t.Setenv(MasterKeyEnvVar, tc.val)
			v, err := NewVaultFromEnv()
			if err != nil {
				t.Fatalf("valid key %s failed: %v", tc.name, err)
			}
			if v.KEKVersion() != DefaultKEKVersion {
				t.Fatalf("unexpected KEKVersion %d", v.KEKVersion())
			}
		})
	}
}

func TestEnvelopeEncryptionAndAADTampering(t *testing.T) {
	v, err := NewVault(mustTestKey(t))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}

	var wrapped1 []byte
	var capturedDEK *[MasterKeySize]byte
	if err := v.WithNewDEK(func(dek *[MasterKeySize]byte) error {
		capturedDEK = dek
		var wErr error
		wrapped1, wErr = v.WrapDEK("ws1", dek[:], 1)
		return wErr
	}); err != nil {
		t.Fatalf("WithNewDEK/WrapDEK: %v", err)
	}
	for _, b := range capturedDEK {
		if b != 0 {
			t.Fatalf("expected WithNewDEK to zero buffer on return")
		}
	}
	ws1 := domain.Workspace{ID: "ws1", Slug: "ws1", Name: "WS1", WrappedDEK: wrapped1, KEKVersion: 1}

	var unwrappedRef *[MasterKeySize]byte
	if err := v.WithDEK("ws1", wrapped1, 1, func(dek *[MasterKeySize]byte) error {
		unwrappedRef = dek
		return nil
	}); err != nil {
		t.Fatalf("valid WithDEK failed: %v", err)
	}
	for _, b := range unwrappedRef {
		if b != 0 {
			t.Fatalf("expected WithDEK to zero buffer on return")
		}
	}

	// Wrong workspace ID fails DEK unwrap.
	if err := v.WithDEK("ws2", wrapped1, 1, func(*[MasterKeySize]byte) error { return nil }); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on wrong workspace DEK unwrap, got %v", err)
	}
	// Wrong KEK version fails DEK unwrap.
	if err := v.WithDEK("ws1", wrapped1, 2, func(*[MasterKeySize]byte) error { return nil }); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on wrong kek version DEK unwrap, got %v", err)
	}

	var wrapped2 []byte
	if err := v.WithNewDEK(func(dek *[MasterKeySize]byte) error {
		var wErr error
		wrapped2, wErr = v.WrapDEK("ws2", dek[:], 1)
		return wErr
	}); err != nil {
		t.Fatalf("WithNewDEK/WrapDEK 2: %v", err)
	}
	ws2 := domain.Workspace{ID: "ws2", Slug: "ws2", Name: "WS2", WrappedDEK: wrapped2, KEKVersion: 1}

	orig := domain.EnvVarRecord{
		WorkspaceID: "ws1",
		EnvName:     "prod",
		Scope:       domain.ScopeUserOverride,
		OwnerUserID: "usr_alice",
		Key:         "OPENAI_API_KEY",
		IsSecret:    true,
		PlainValue:  "sk-super-secret-value-999",
	}

	enc, err := v.EncryptEnvVar(ws1, orig)
	if err != nil {
		t.Fatalf("EncryptEnvVar: %v", err)
	}
	if enc.PlainValue != "" {
		t.Fatalf("expected PlainValue cleared after encryption, got %q", enc.PlainValue)
	}
	if len(enc.Ciphertext) == 0 || bytes.Contains(enc.Ciphertext, []byte(orig.PlainValue)) {
		t.Fatal("ciphertext must be non-empty and not contain plaintext")
	}

	dec, err := v.DecryptEnvVar(ws1, enc)
	if err != nil {
		t.Fatalf("DecryptEnvVar: %v", err)
	}
	if dec.PlainValue != orig.PlainValue {
		t.Fatalf("decrypted mismatch: got %q, want %q", dec.PlainValue, orig.PlainValue)
	}

	// Verify every AAD coordinate mismatch fails decryption.
	tamperCases := []struct {
		name string
		ws   domain.Workspace
		mod  func(*domain.EnvVarRecord)
	}{
		{
			name: "workspace_id",
			ws:   ws2,
			mod:  func(r *domain.EnvVarRecord) { r.WorkspaceID = "ws2" },
		},
		{
			name: "scope",
			ws:   ws1,
			mod:  func(r *domain.EnvVarRecord) { r.Scope = domain.ScopeShared; r.OwnerUserID = "" },
		},
		{
			name: "owner_user_id",
			ws:   ws1,
			mod:  func(r *domain.EnvVarRecord) { r.OwnerUserID = "usr_bob" },
		},
		{
			name: "env_name",
			ws:   ws1,
			mod:  func(r *domain.EnvVarRecord) { r.EnvName = "dev" },
		},
		{
			name: "key",
			ws:   ws1,
			mod:  func(r *domain.EnvVarRecord) { r.Key = "OTHER_KEY" },
		},
		{
			name: "ciphertext_bitflip",
			ws:   ws1,
			mod: func(r *domain.EnvVarRecord) {
				ct := append([]byte(nil), r.Ciphertext...)
				ct[0] ^= 0xFF
				r.Ciphertext = ct
			},
		},
		{
			name: "nonce_bitflip",
			ws:   ws1,
			mod: func(r *domain.EnvVarRecord) {
				n := append([]byte(nil), r.Nonce...)
				n[0] ^= 0xFF
				r.Nonce = n
			},
		},
	}

	for _, tc := range tamperCases {
		t.Run("tamper_"+tc.name, func(t *testing.T) {
			tampered := enc
			tc.mod(&tampered)
			if _, err := v.DecryptEnvVar(tc.ws, tampered); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("expected ErrDecryptionFailed on %s tampering, got %v", tc.name, err)
			}
		})
	}
}

func TestBoltStoreAndReopenDurability(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "httli.db")
	auditPath := filepath.Join(dir, "audit.jsonl")

	masterKey := mustTestKey(t)
	vault, err := NewVault(masterKey)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	audit, err := NewAuditLogger(auditPath)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}

	st, err := NewBoltStore(dbPath, vault, audit)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}

	// Users
	user := domain.User{
		ID:           "usr_1",
		Username:     "Alice",
		Email:        "alice@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		OIDCIssuer:   "https://idp.example.com",
		OIDCSubject:  "sub-123",
		SystemRole:   domain.RoleAdmin,
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.CreateUser(ctx, domain.User{ID: "usr_2", Username: "alice", SystemRole: domain.RoleViewer}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate username, got %v", err)
	}
	gotUser, err := st.GetUserByUsername(ctx, "ALICE")
	if err != nil || gotUser.PasswordHash != user.PasswordHash {
		t.Fatalf("GetUserByUsername: got %+v, err=%v", gotUser, err)
	}
	gotOIDC, err := st.GetUserByOIDC(ctx, "https://idp.example.com/", "sub-123")
	if err != nil || gotOIDC.ID != user.ID {
		t.Fatalf("GetUserByOIDC: got %+v, err=%v", gotOIDC, err)
	}

	// Workspaces
	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_1", Slug: "acme", Name: "Acme"}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_2", Slug: "beta", Name: "Beta"}); err != nil {
		t.Fatalf("CreateWorkspace 2: %v", err)
	}

	// Per-env RBAC with wildcard fallback + exact override
	if err := st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_1", EnvName: "*", Role: domain.RoleEditor}); err != nil {
		t.Fatalf("SetEnvMembership *: %v", err)
	}
	if err := st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_1", EnvName: "prod", Role: domain.RoleRunner}); err != nil {
		t.Fatalf("SetEnvMembership prod: %v", err)
	}
	if r, err := st.GetEnvRole(ctx, "ws_1", "usr_1", "dev"); err != nil || r != domain.RoleEditor {
		t.Fatalf("expected dev fallback role editor, got %q, err=%v", r, err)
	}
	if r, err := st.GetEnvRole(ctx, "ws_1", "usr_1", "prod"); err != nil || r != domain.RoleRunner {
		t.Fatalf("expected exact prod role runner, got %q, err=%v", r, err)
	}

	// PAT
	tok := domain.TokenRecord{
		ID:          "tok_1",
		Prefix:      "abcd1234",
		TokenHash:   "sha256-deadbeef",
		UserID:      "usr_1",
		WorkspaceID: "ws_1",
		Name:        "ci-pat",
		EnvRoles:    map[string]string{"dev": domain.RoleEditor, "prod": domain.RoleRunner},
	}
	if err := st.CreateToken(ctx, tok); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	// Encrypted secret + non-secret var
	secretVal := "sk-live-secret-plaintext-0011223344"
	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: "ws_1",
		EnvName:     "prod",
		Scope:       domain.ScopeShared,
		Key:         "API_KEY",
		IsSecret:    true,
		AdminOnly:   true,
		PlainValue:  secretVal,
		UpdatedBy:   "usr_1",
	}); err != nil {
		t.Fatalf("PutEnvVar secret: %v", err)
	}
	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: "ws_1",
		EnvName:     "prod",
		Scope:       domain.ScopeShared,
		Key:         "BASE_URL",
		IsSecret:    false,
		PlainValue:  "https://api.example.com",
		UpdatedBy:   "usr_1",
	}); err != nil {
		t.Fatalf("PutEnvVar non-secret: %v", err)
	}

	// Optimistic version conflict check
	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: "ws_1",
		EnvName:     "prod",
		Scope:       domain.ScopeShared,
		Key:         "BASE_URL",
		IsSecret:    false,
		PlainValue:  "https://v2.example.com",
		Version:     99,
	}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on stale version, got %v", err)
	}

	// Collection & Connection summaries
	if err := st.PutCollectionRequest(ctx, "ws_1", "openai", "chat", domain.RequestData{
		Method:      "POST",
		URL:         "https://api.openai.com/v1/chat/completions",
		BearerToken: "{{OPENAI_API_KEY}}",
		Headers:     map[string]string{"Content-Type": "application/json", "X-Env": "{{ENV_TAG}}"},
		Body:        `{"model":"{{MODEL}}"}`,
		Connection:  "openai-prod",
	}); err != nil {
		t.Fatalf("PutCollectionRequest: %v", err)
	}
	if err := st.PutConnection(ctx, "ws_1", domain.ConnectionProfile{
		Name:       "openai-prod",
		BaseURL:    "https://api.openai.com",
		DefaultEnv: "prod",
		Auth:       &domain.AuthProfile{Type: "bearer", TokenRef: "OPENAI_API_KEY"},
	}); err != nil {
		t.Fatalf("PutConnection: %v", err)
	}

	// Audit events
	if err := st.AppendAudit(ctx, domain.AuditEvent{WorkspaceID: "ws_1", EnvName: "prod", ActorUserID: "usr_1", Action: "secret.write", Outcome: "success"}); err != nil {
		t.Fatalf("AppendAudit 1: %v", err)
	}
	if err := st.AppendAudit(ctx, domain.AuditEvent{WorkspaceID: "ws_1", EnvName: "dev", ActorUserID: "usr_1", Action: "run.execute", Outcome: "success"}); err != nil {
		t.Fatalf("AppendAudit 2: %v", err)
	}

	// Close store & audit, verify raw db file does not contain plaintext secret, then reopen!
	if err := st.Close(); err != nil {
		t.Fatalf("Close store: %v", err)
	}
	if err := audit.Close(); err != nil {
		t.Fatalf("Close audit: %v", err)
	}

	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile db: %v", err)
	}
	if bytes.Contains(dbBytes, []byte(secretVal)) {
		t.Fatal("bbolt database file on disk must NEVER contain plaintext secret!")
	}

	vault2, err := NewVault(masterKey)
	if err != nil {
		t.Fatalf("reopen NewVault: %v", err)
	}
	audit2, err := NewAuditLogger(auditPath)
	if err != nil {
		t.Fatalf("reopen AuditLogger: %v", err)
	}
	defer audit2.Close()

	st2, err := NewBoltStore(dbPath, vault2, audit2)
	if err != nil {
		t.Fatalf("reopen NewBoltStore: %v", err)
	}
	defer st2.Close()

	ws, err := st2.GetWorkspace(ctx, "acme")
	if err != nil || ws.ID != "ws_1" {
		t.Fatalf("reopen GetWorkspace by slug: got %+v, err=%v", ws, err)
	}

	// ListEnvVars must not decrypt secret PlainValue
	listed, err := st2.ListEnvVars(ctx, "ws_1", "prod")
	if err != nil || len(listed) != 2 {
		t.Fatalf("reopen ListEnvVars: got %d items, err=%v", len(listed), err)
	}
	for _, item := range listed {
		if item.Key == "API_KEY" && item.PlainValue != "" {
			t.Fatalf("ListEnvVars leaked secret plaintext: %q", item.PlainValue)
		}
		if item.Key == "BASE_URL" && item.PlainValue != "https://api.example.com" {
			t.Fatalf("ListEnvVars non-secret mismatch: %q", item.PlainValue)
		}
	}

	// GetEnvVar decrypts secret properly after reopen
	gotSec, err := st2.GetEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "API_KEY")
	if err != nil || gotSec.PlainValue != secretVal || !gotSec.AdminOnly {
		t.Fatalf("reopen GetEnvVar: got %+v, err=%v", gotSec, err)
	}

	// Cross-slot AAD tampering via store fails decryption
	if err := st2.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: "ws_2",
		EnvName:     "prod",
		Scope:       domain.ScopeShared,
		Key:         "API_KEY",
		IsSecret:    true,
		Ciphertext:  gotSec.Ciphertext,
		Nonce:       gotSec.Nonce,
		KeyVersion:  gotSec.KeyVersion,
	}); err != nil {
		t.Fatalf("PutEnvVar tampered blob: %v", err)
	}
	if _, err := st2.GetEnvVar(ctx, "ws_2", "prod", domain.ScopeShared, "", "API_KEY"); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on cross-workspace copied blob, got %v", err)
	}

	// PAT lookup & revocation durability
	gotTok, err := st2.GetTokenByHash(ctx, "sha256-deadbeef")
	if err != nil || gotTok.ID != "tok_1" {
		t.Fatalf("reopen GetTokenByHash: got %+v, err=%v", gotTok, err)
	}
	if err := st2.RevokeToken(ctx, "tok_1"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	revokedTok, err := st2.GetTokenByHash(ctx, "sha256-deadbeef")
	if err != nil || revokedTok.RevokedAt == nil {
		t.Fatalf("expected RevokedAt populated, got %+v, err=%v", revokedTok, err)
	}

	// Collections & Connections
	cols, err := st2.ListCollections(ctx, "ws_1")
	if err != nil || len(cols) != 1 || len(cols[0].Requests) != 1 {
		t.Fatalf("ListCollections: got %+v, err=%v", cols, err)
	}
	reqSum, err := st2.GetRequestSummary(ctx, "ws_1", "openai", "chat")
	if err != nil || len(reqSum.RequiredEnvs) != 3 {
		t.Fatalf("GetRequestSummary: got %+v, err=%v", reqSum, err)
	}
	conns, err := st2.ListConnections(ctx, "ws_1")
	if err != nil || len(conns) != 1 || conns[0].Origin != "https://api.openai.com" {
		t.Fatalf("ListConnections: got %+v, err=%v", conns, err)
	}

	// Audit reopen durability + newest-first + limit
	events, err := st2.ListAudit(ctx, "ws_1", 1)
	if err != nil || len(events) != 1 || events[0].Action != "run.execute" {
		t.Fatalf("reopen ListAudit limit=1: got %+v, err=%v", events, err)
	}
	allEvents, err := st2.ListAudit(ctx, "ws_1", 0)
	if err != nil || len(allEvents) != 2 {
		t.Fatalf("reopen ListAudit all: got %d, err=%v", len(allEvents), err)
	}

	// Delete with optimistic lock
	if err := st2.DeleteEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "BASE_URL", 99); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on DeleteEnvVar wrong version, got %v", err)
	}
	if err := st2.DeleteEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "BASE_URL", 1); err != nil {
		t.Fatalf("DeleteEnvVar: %v", err)
	}
	if _, err := st2.GetEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "BASE_URL"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestAuditLoggerConcurrencyAndPermissions(t *testing.T) {
	ctx := context.Background()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	al, err := NewAuditLogger(auditPath)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	defer al.Close()

	al.SetScrubber(testScrubber{secret: "super-secret-token"})

	if runtime.GOOS != "windows" {
		info, err := os.Stat(auditPath)
		if err != nil {
			t.Fatalf("Stat audit log: %v", err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := al.Append(ctx, domain.AuditEvent{
				WorkspaceID: "ws_race",
				Action:      "run.execute",
				Outcome:     "success",
				Summary:     map[string]string{"note": fmt.Sprintf("i=%d leak=super-secret-token", idx)},
			})
			if err != nil {
				t.Errorf("concurrent Append %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	events, err := al.List(ctx, "ws_race", 50)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(events) != 20 {
		t.Fatalf("expected 20 events, got %d", len(events))
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if bytes.Contains(raw, []byte("super-secret-token")) {
		t.Fatal("audit log contains unscrubbed secret")
	}
}

func TestPutEnvVarsAtomicBatchRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	vault, err := NewVault(mustTestKey(t))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	st, err := NewBoltStore(filepath.Join(dir, "atomic.db"), vault, nil)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}
	defer st.Close()

	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_batch", Slug: "batch", Name: "Batch"}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: "ws_batch",
		EnvName:     "dev",
		Scope:       domain.ScopeShared,
		Key:         "EXISTING_KEY",
		IsSecret:    true,
		PlainValue:  "initial-secret",
	}); err != nil {
		t.Fatalf("seed PutEnvVar: %v", err)
	}

	// Batch with 2 new keys + 1 stale-version existing key must atomically roll back on ErrConflict.
	err = st.PutEnvVars(ctx, []domain.EnvVarRecord{
		{
			WorkspaceID: "ws_batch", EnvName: "dev", Scope: domain.ScopeShared,
			Key: "NEW_KEY_1", IsSecret: true, PlainValue: "secret-1",
		},
		{
			WorkspaceID: "ws_batch", EnvName: "dev", Scope: domain.ScopeShared,
			Key: "NEW_KEY_2", IsSecret: false, PlainValue: "plain-2",
		},
		{
			WorkspaceID: "ws_batch", EnvName: "dev", Scope: domain.ScopeShared,
			Key: "EXISTING_KEY", IsSecret: true, PlainValue: "updated-secret", Version: 99,
		},
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on stale batch item, got %v", err)
	}

	// Verify zero partial commits occurred.
	if _, err := st.GetEnvVar(ctx, "ws_batch", "dev", domain.ScopeShared, "", "NEW_KEY_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("NEW_KEY_1 must not be committed on rollback, got err=%v", err)
	}
	if _, err := st.GetEnvVar(ctx, "ws_batch", "dev", domain.ScopeShared, "", "NEW_KEY_2"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("NEW_KEY_2 must not be committed on rollback, got err=%v", err)
	}
	existing, err := st.GetEnvVar(ctx, "ws_batch", "dev", domain.ScopeShared, "", "EXISTING_KEY")
	if err != nil || existing.PlainValue != "initial-secret" || existing.Version != 1 {
		t.Fatalf("EXISTING_KEY altered on rollback: got %+v err=%v", existing, err)
	}

	// Matching version succeeds atomically.
	err = st.PutEnvVars(ctx, []domain.EnvVarRecord{
		{
			WorkspaceID: "ws_batch", EnvName: "dev", Scope: domain.ScopeShared,
			Key: "NEW_KEY_1", IsSecret: true, PlainValue: "secret-1",
		},
		{
			WorkspaceID: "ws_batch", EnvName: "dev", Scope: domain.ScopeShared,
			Key: "EXISTING_KEY", IsSecret: true, PlainValue: "updated-secret", Version: 1,
		},
	})
	if err != nil {
		t.Fatalf("PutEnvVars valid batch failed: %v", err)
	}
	gotNew, err := st.GetEnvVar(ctx, "ws_batch", "dev", domain.ScopeShared, "", "NEW_KEY_1")
	if err != nil || gotNew.PlainValue != "secret-1" || gotNew.Version != 1 {
		t.Fatalf("NEW_KEY_1 after commit: got %+v err=%v", gotNew, err)
	}
	gotUpd, err := st.GetEnvVar(ctx, "ws_batch", "dev", domain.ScopeShared, "", "EXISTING_KEY")
	if err != nil || gotUpd.PlainValue != "updated-secret" || gotUpd.Version != 2 {
		t.Fatalf("EXISTING_KEY after commit: got %+v err=%v", gotUpd, err)
	}
}

func TestBoltStoreExternalAuditLoggerClose(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	vault, err := NewVault(mustTestKey(t))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}

	// Nil AuditLogger Close must be safe.
	var nilLogger *AuditLogger
	if err := nilLogger.Close(); err != nil {
		t.Fatalf("nil AuditLogger.Close: %v", err)
	}

	// External AuditLogger: BoltStore.Close() leaves external logger open for owner; double Close is idempotent.
	extPath := filepath.Join(dir, "ext-audit.jsonl")
	extAudit, err := NewAuditLogger(extPath)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	stExt, err := NewBoltStore(filepath.Join(dir, "ext.db"), vault, extAudit)
	if err != nil {
		t.Fatalf("NewBoltStore external audit: %v", err)
	}
	if err := stExt.AppendAudit(ctx, domain.AuditEvent{WorkspaceID: "ws1", Action: "a1", Outcome: "success"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if err := stExt.Close(); err != nil {
		t.Fatalf("BoltStore.Close: %v", err)
	}
	if err := extAudit.Append(ctx, domain.AuditEvent{WorkspaceID: "ws1", Action: "a2", Outcome: "success"}); err != nil {
		t.Fatalf("external AuditLogger should remain open after BoltStore.Close: %v", err)
	}
	if err := extAudit.Close(); err != nil {
		t.Fatalf("extAudit.Close: %v", err)
	}
	if err := extAudit.Close(); err != nil {
		t.Fatalf("idempotent second extAudit.Close: %v", err)
	}

	// Owned AuditLogger (nil passed): BoltStore.Close() closes owned logger cleanly.
	stOwned, err := NewBoltStore(filepath.Join(dir, "owned.db"), vault, nil)
	if err != nil {
		t.Fatalf("NewBoltStore owned audit: %v", err)
	}
	ownedAudit := stOwned.AuditLogger()
	if err := stOwned.Close(); err != nil {
		t.Fatalf("BoltStore.Close owned: %v", err)
	}
	if err := ownedAudit.Append(ctx, domain.AuditEvent{WorkspaceID: "ws1", Action: "a3", Outcome: "success"}); err == nil {
		t.Fatal("expected owned AuditLogger to be closed after BoltStore.Close")
	}
}

func TestManagementStore_UsersWorkspacesMembershipsCollectionsConnections(t *testing.T) {
	ctx := context.Background()
	vault, err := NewVault(mustTestKey(t))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	st, err := NewBoltStore(filepath.Join(t.TempDir(), "mgmt.db"), vault, nil)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}
	defer st.Close()

	var mgmt domain.ManagementStore = st

	// Users: ListUsers strips PasswordHash and sorts deterministically; SetUserDisabled toggles DisabledAt.
	if err := mgmt.CreateUser(ctx, domain.User{
		ID: "usr_b", Username: "Zed", Email: "zed@example.com",
		PasswordHash: "secret-hash-z", SystemRole: domain.RoleViewer,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgmt.CreateUser(ctx, domain.User{
		ID: "usr_a", Username: "alice", Email: "alice@example.com",
		PasswordHash: "secret-hash-a", SystemRole: domain.RoleAdmin,
	}); err != nil {
		t.Fatal(err)
	}

	users, err := mgmt.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 2 || users[0].Username != "alice" || users[1].Username != "Zed" {
		t.Fatalf("unexpected ListUsers order: %+v", users)
	}
	for _, u := range users {
		if u.PasswordHash != "" {
			t.Fatalf("ListUsers leaked PasswordHash on %s", u.ID)
		}
	}

	if err := mgmt.SetUserDisabled(ctx, "usr_missing", true); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing user, got %v", err)
	}
	if err := mgmt.SetUserDisabled(ctx, "usr_b", true); err != nil {
		t.Fatalf("SetUserDisabled(true): %v", err)
	}
	uDisabled, err := mgmt.GetUserByID(ctx, "usr_b")
	if err != nil || uDisabled.DisabledAt == nil {
		t.Fatalf("expected DisabledAt set, got %+v err=%v", uDisabled, err)
	}
	if err := mgmt.SetUserDisabled(ctx, "usr_b", false); err != nil {
		t.Fatalf("SetUserDisabled(false): %v", err)
	}
	uEnabled, err := mgmt.GetUserByID(ctx, "usr_b")
	if err != nil || uEnabled.DisabledAt != nil {
		t.Fatalf("expected DisabledAt cleared, got %+v err=%v", uEnabled, err)
	}

	// Workspaces & Memberships.
	if err := mgmt.CreateWorkspace(ctx, domain.Workspace{ID: "ws_2", Slug: "beta", Name: "Beta"}); err != nil {
		t.Fatal(err)
	}
	if err := mgmt.CreateWorkspace(ctx, domain.Workspace{ID: "ws_1", Slug: "alpha", Name: "Alpha"}); err != nil {
		t.Fatal(err)
	}
	if err := mgmt.CreateWorkspace(ctx, domain.Workspace{ID: "ws_3", Slug: "gamma", Name: "Gamma"}); err != nil {
		t.Fatal(err)
	}

	allWS, err := mgmt.ListWorkspaces(ctx)
	if err != nil || len(allWS) != 3 {
		t.Fatalf("ListWorkspaces: got %d err=%v", len(allWS), err)
	}
	if allWS[0].Slug != "alpha" || allWS[1].Slug != "beta" || allWS[2].Slug != "gamma" {
		t.Fatalf("unexpected ListWorkspaces sort order: %+v", allWS)
	}

	if err := mgmt.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_a", EnvName: "dev", Role: domain.RoleEditor}); err != nil {
		t.Fatal(err)
	}
	if err := mgmt.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_a", EnvName: "prod", Role: domain.RoleRunner}); err != nil {
		t.Fatal(err)
	}
	if err := mgmt.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_3", UserID: "usr_a", EnvName: "*", Role: domain.RoleOwner}); err != nil {
		t.Fatal(err)
	}
	if err := mgmt.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_2", UserID: "usr_b", EnvName: "dev", Role: domain.RoleViewer}); err != nil {
		t.Fatal(err)
	}

	userWS, err := mgmt.ListUserWorkspaces(ctx, "usr_a")
	if err != nil || len(userWS) != 2 || userWS[0].Slug != "alpha" || userWS[1].Slug != "gamma" {
		t.Fatalf("ListUserWorkspaces(usr_a): got %+v err=%v", userWS, err)
	}

	memsBySlug, err := mgmt.ListEnvMemberships(ctx, "alpha")
	if err != nil || len(memsBySlug) != 2 || memsBySlug[0].EnvName != "dev" || memsBySlug[1].EnvName != "prod" {
		t.Fatalf("ListEnvMemberships(alpha): got %+v err=%v", memsBySlug, err)
	}

	if err := mgmt.DeleteEnvMembership(ctx, "ws_3", "usr_a", "*"); err != nil {
		t.Fatalf("DeleteEnvMembership: %v", err)
	}
	if err := mgmt.DeleteEnvMembership(ctx, "ws_3", "usr_a", "*"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on repeated DeleteEnvMembership, got %v", err)
	}
	userWSAfterDelete, err := mgmt.ListUserWorkspaces(ctx, "usr_a")
	if err != nil || len(userWSAfterDelete) != 1 || userWSAfterDelete[0].ID != "ws_1" {
		t.Fatalf("ListUserWorkspaces after membership removal: got %+v err=%v", userWSAfterDelete, err)
	}

	// Collections: normalization, optimistic Version, CreatedAt preservation, defensive copy, DeleteCollectionRequest.
	if err := mgmt.PutCollectionRequest(ctx, "ws_1", "  Users ", " Get-User ", domain.RequestData{
		Method:  "GET",
		URL:     "https://api.example.com/users/{{USER_ID}}",
		Headers: map[string]string{"Accept": "application/json"},
	}); err != nil {
		t.Fatalf("PutCollectionRequest initial: %v", err)
	}
	gotReq, err := mgmt.GetCollectionRequest(ctx, "alpha", "users", "get-user")
	if err != nil {
		t.Fatalf("GetCollectionRequest: %v", err)
	}
	if gotReq.Version != 1 || gotReq.CreatedAt == "" || gotReq.UpdatedAt == "" {
		t.Fatalf("unexpected initial version/timestamps: %+v", gotReq)
	}
	origCreatedAt := gotReq.CreatedAt

	// Valid optimistic update increments version and preserves CreatedAt.
	gotReq.Description = "Updated description"
	if err := mgmt.PutCollectionRequest(ctx, "ws_1", "users", "get-user", *gotReq); err != nil {
		t.Fatalf("PutCollectionRequest update v1: %v", err)
	}
	gotReq2, err := mgmt.GetCollectionRequest(ctx, "ws_1", "users", "get-user")
	if err != nil || gotReq2.Version != 2 || gotReq2.CreatedAt != origCreatedAt || gotReq2.Description != "Updated description" {
		t.Fatalf("unexpected v2 request: %+v err=%v", gotReq2, err)
	}

	// Stale version fails with ErrConflict.
	staleReq := *gotReq2
	staleReq.Version = 1
	if err := mgmt.PutCollectionRequest(ctx, "ws_1", "users", "get-user", staleReq); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on stale request version, got %v", err)
	}

	if err := mgmt.DeleteCollectionRequest(ctx, "ws_1", "users", "get-user"); err != nil {
		t.Fatalf("DeleteCollectionRequest: %v", err)
	}
	if err := mgmt.DeleteCollectionRequest(ctx, "ws_1", "users", "get-user"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on repeated DeleteCollectionRequest, got %v", err)
	}
	if colsAfter, err := mgmt.ListCollections(ctx, "ws_1"); err != nil || len(colsAfter) != 0 {
		t.Fatalf("expected 0 collections after deleting last request, got %+v err=%v", colsAfter, err)
	}

	// Connections: case-insensitive Put/Get/Delete + Version check.
	if err := mgmt.PutConnection(ctx, "ws_1", domain.ConnectionProfile{
		Name:    "OpenAI-Prod",
		BaseURL: "https://api.openai.com",
		Auth:    &domain.AuthProfile{Type: "bearer", TokenRef: "OPENAI_API_KEY"},
	}); err != nil {
		t.Fatalf("PutConnection: %v", err)
	}
	connGot, err := mgmt.GetConnection(ctx, "alpha", "openai-prod")
	if err != nil || connGot.Name != "OpenAI-Prod" || connGot.Version != 1 {
		t.Fatalf("GetConnection case-insensitive: %+v err=%v", connGot, err)
	}
	connGot.DefaultEnv = "prod"
	if err := mgmt.PutConnection(ctx, "ws_1", *connGot); err != nil {
		t.Fatalf("PutConnection v1->v2: %v", err)
	}
	connStale := *connGot
	connStale.Version = 1
	if err := mgmt.PutConnection(ctx, "ws_1", connStale); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on stale connection version, got %v", err)
	}
	if err := mgmt.DeleteConnection(ctx, "ws_1", "OPENAI-PROD"); err != nil {
		t.Fatalf("DeleteConnection: %v", err)
	}
	if err := mgmt.DeleteConnection(ctx, "ws_1", "openai-prod"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on repeated DeleteConnection, got %v", err)
	}
}

func TestBoltStore_RotateKEK(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rotate.db")

	oldKey := mustTestKey(t)
	newKey := mustTestKey(t)
	thirdKey := mustTestKey(t)

	oldVault, err := NewVault(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewBoltStore(dbPath, oldVault, nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_1", Slug: "one", Name: "One"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_2", Slug: "two", Name: "Two"}); err != nil {
		t.Fatal(err)
	}

	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: "ws_1", EnvName: "prod", Scope: domain.ScopeShared,
		Key: "API_KEY", IsSecret: true, PlainValue: "secret-ws1-shared",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: "ws_2", EnvName: "dev", Scope: domain.ScopeUserOverride, OwnerUserID: "usr_alice",
		Key: "USER_TOKEN", IsSecret: true, PlainValue: "secret-ws2-alice",
	}); err != nil {
		t.Fatal(err)
	}

	// Reject invalid newMasterKey.
	if _, err := st.RotateKEK(ctx, []byte("short")); !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("expected ErrInvalidMasterKey on invalid RotateKEK key, got %v", err)
	}

	rotated, err := st.RotateKEK(ctx, newKey)
	if err != nil {
		t.Fatalf("RotateKEK: %v", err)
	}
	if rotated != 2 {
		t.Fatalf("rotated = %d, want 2", rotated)
	}

	ws1, err := st.GetWorkspace(ctx, "ws_1")
	if err != nil || ws1.KEKVersion != 2 {
		t.Fatalf("ws_1 KEKVersion = %d, want 2 (err=%v)", ws1.KEKVersion, err)
	}

	// Existing encrypted secrets still decrypt cleanly without touching env rows.
	v1, err := st.GetEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "API_KEY")
	if err != nil || v1.PlainValue != "secret-ws1-shared" {
		t.Fatalf("GetEnvVar ws_1 after RotateKEK: %+v err=%v", v1, err)
	}
	v2, err := st.GetEnvVar(ctx, "ws_2", "dev", domain.ScopeUserOverride, "usr_alice", "USER_TOKEN")
	if err != nil || v2.PlainValue != "secret-ws2-alice" {
		t.Fatalf("GetEnvVar ws_2 after RotateKEK: %+v err=%v", v2, err)
	}

	// Verify audit event was logged.
	audits, err := st.ListAudit(ctx, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	foundRotateAudit := false
	for _, ev := range audits {
		if ev.Action == "vault.rotate_kek" && ev.Summary["workspaces_rotated"] == "2" {
			foundRotateAudit = true
		}
	}
	if !foundRotateAudit {
		t.Fatalf("expected vault.rotate_kek audit event, got %+v", audits)
	}

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening with the OLD master key must fail to unwrap / decrypt pre-existing secrets.
	staleVault, err := NewVault(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	stOld, err := NewBoltStore(dbPath, staleVault, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stOld.GetEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "API_KEY"); !errors.Is(err, ErrDecryptionFailed) {
		_ = stOld.Close()
		t.Fatalf("expected ErrDecryptionFailed when opening rotated DB with old key, got %v", err)
	}
	_ = stOld.Close()

	// Reopening with NewVault(newKey) succeeds and supports a second rotation.
	newVaultReopen, err := NewVault(newKey)
	if err != nil {
		t.Fatal(err)
	}
	stNew, err := NewBoltStore(dbPath, newVaultReopen, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stNew.Close()

	v1Reopen, err := stNew.GetEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "API_KEY")
	if err != nil || v1Reopen.PlainValue != "secret-ws1-shared" {
		t.Fatalf("reopened GetEnvVar ws_1: %+v err=%v", v1Reopen, err)
	}
	if rotated2, err := stNew.RotateKEK(ctx, thirdKey); err != nil || rotated2 != 2 {
		t.Fatalf("second RotateKEK: rotated=%d err=%v", rotated2, err)
	}
	ws1After2, err := stNew.GetWorkspace(ctx, "ws_1")
	if err != nil || ws1After2.KEKVersion != 3 {
		t.Fatalf("ws_1 KEKVersion after 2nd rotation = %d, want 3 (err=%v)", ws1After2.KEKVersion, err)
	}
	v1After2, err := stNew.GetEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "API_KEY")
	if err != nil || v1After2.PlainValue != "secret-ws1-shared" {
		t.Fatalf("GetEnvVar ws_1 after 2nd rotation: %+v err=%v", v1After2, err)
	}
}

func TestAuditLogger_GroupCommitBatchFlushCloseAndBackpressure(t *testing.T) {
	ctx := context.Background()
	auditPath := filepath.Join(t.TempDir(), "group-audit.jsonl")
	al, err := NewAuditLogger(auditPath)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}

	const routineWorkers = 8
	const routinePerWorker = 40
	const criticalCount = 20

	var wg sync.WaitGroup
	for w := 0; w < routineWorkers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < routinePerWorker; i++ {
				if err := al.Append(ctx, domain.AuditEvent{
					WorkspaceID: "ws_group",
					Action:      "run.execute",
					Outcome:     "success",
					Summary:     map[string]string{"w": fmt.Sprintf("%d-%d", worker, i)},
				}); err != nil {
					t.Errorf("routine Append: %v", err)
				}
			}
		}(w)
	}

	for c := 0; c < criticalCount; c++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			action := "auth.login"
			if idx%2 == 1 {
				action = "secret.write"
			}
			if err := al.Append(ctx, domain.AuditEvent{
				WorkspaceID: "ws_group",
				Action:      action,
				Outcome:     "success",
				TargetID:    fmt.Sprintf("crit-%d", idx),
			}); err != nil {
				t.Errorf("critical Append: %v", err)
			}
		}(c)
	}

	// Explicit AppendSync for a routine action.
	if err := al.AppendSync(ctx, domain.AuditEvent{
		WorkspaceID: "ws_group",
		Action:      "audit.read",
		Outcome:     "success",
		TargetID:    "sync-explicit",
	}); err != nil {
		t.Fatalf("AppendSync: %v", err)
	}

	// Concurrent List calls while writers are active.
	for r := 0; r < 5; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := al.List(ctx, "ws_group", 25); err != nil {
				t.Errorf("concurrent List: %v", err)
			}
		}()
	}

	wg.Wait()

	if dropped := al.DroppedCount(); dropped != 0 {
		t.Fatalf("DroppedCount = %d, want 0", dropped)
	}

	// Immediate List visibility without waiting for periodic ticker.
	wantTotal := routineWorkers*routinePerWorker + criticalCount + 1
	listed, err := al.List(ctx, "ws_group", 0)
	if err != nil {
		t.Fatalf("List all: %v", err)
	}
	if len(listed) != wantTotal {
		t.Fatalf("listed %d events, want %d", len(listed), wantTotal)
	}

	if err := al.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// Close is idempotent and rejects subsequent writes/syncs with ErrAuditClosed.
	if err := al.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	if err := al.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}
	if err := al.Append(ctx, domain.AuditEvent{Action: "run.execute", Outcome: "success"}); !errors.Is(err, ErrAuditClosed) {
		t.Fatalf("expected ErrAuditClosed after Close, got %v", err)
	}
	if err := al.AppendSync(ctx, domain.AuditEvent{Action: "run.execute", Outcome: "success"}); !errors.Is(err, ErrAuditClosed) {
		t.Fatalf("expected ErrAuditClosed from AppendSync after Close, got %v", err)
	}
	if err := al.Sync(ctx); !errors.Is(err, ErrAuditClosed) {
		t.Fatalf("expected ErrAuditClosed from Sync after Close, got %v", err)
	}

	// List on closed logger still reads all persisted events cleanly.
	afterClose, err := al.List(ctx, "ws_group", 0)
	if err != nil || len(afterClose) != wantTotal {
		t.Fatalf("List after Close: got %d err=%v, want %d", len(afterClose), err, wantTotal)
	}
}
