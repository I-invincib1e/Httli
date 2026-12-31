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

	dek1, err := v.GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	wrapped1, err := v.WrapDEK("ws1", dek1, 1)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	ws1 := domain.Workspace{ID: "ws1", Slug: "ws1", Name: "WS1", WrappedDEK: wrapped1, KEKVersion: 1}

	// Wrong workspace ID fails DEK unwrap.
	if _, err := v.UnwrapDEK("ws2", wrapped1, 1); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on wrong workspace DEK unwrap, got %v", err)
	}
	// Wrong KEK version fails DEK unwrap.
	if _, err := v.UnwrapDEK("ws1", wrapped1, 2); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on wrong kek version DEK unwrap, got %v", err)
	}

	dek2, err := v.GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK 2: %v", err)
	}
	wrapped2, err := v.WrapDEK("ws2", dek2, 1)
	if err != nil {
		t.Fatalf("WrapDEK 2: %v", err)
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
