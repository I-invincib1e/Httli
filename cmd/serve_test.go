package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/store"
)

func TestServerRotateKEKCLI(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rotate.db")
	auditPath := filepath.Join(dir, "rotate-audit.jsonl")

	oldKeyB64, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey old: %v", err)
	}
	newKeyB64, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey new: %v", err)
	}
	newKey2B64, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey new2: %v", err)
	}

	oldKeyBytes, _ := store.ParseMasterKey(oldKeyB64)
	oldVault, err := store.NewVault(oldKeyBytes)
	if err != nil {
		t.Fatalf("NewVault old: %v", err)
	}
	bs, err := store.NewBoltStore(dbPath, oldVault, nil)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}

	for _, ws := range []domain.Workspace{
		{ID: "ws_1", Slug: "alpha", Name: "Alpha"},
		{ID: "ws_2", Slug: "beta", Name: "Beta"},
	} {
		if err := bs.CreateWorkspace(ctx, ws); err != nil {
			t.Fatalf("CreateWorkspace %s: %v", ws.ID, err)
		}
		if err := bs.PutEnvVar(ctx, domain.EnvVarRecord{
			WorkspaceID: ws.ID,
			EnvName:     "prod",
			Scope:       domain.ScopeShared,
			Key:         "API_SECRET",
			IsSecret:    true,
			PlainValue:  "secret-for-" + ws.Slug,
		}); err != nil {
			t.Fatalf("PutEnvVar %s: %v", ws.ID, err)
		}
	}
	if err := bs.Close(); err != nil {
		t.Fatalf("Close seed store: %v", err)
	}

	// Missing new key fails cleanly.
	t.Setenv("HTTLI_MASTER_KEY", oldKeyB64)
	t.Setenv("HTTLI_NEW_MASTER_KEY", "")
	if err := ServerRotateKEKCmd.RunE([]string{"--db", dbPath}); err == nil {
		t.Fatal("expected error when new master key is missing")
	}

	// Capture stdout to verify message and ensure NO key material is ever printed.
	origStdout := os.Stdout
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = wPipe
	runErr := ServerRotateKEKCmd.RunE([]string{
		"--db", dbPath,
		"--audit", auditPath,
		"--new-master-key", newKeyB64,
	})
	_ = wPipe.Close()
	os.Stdout = origStdout
	var outBuf bytes.Buffer
	_, _ = io.Copy(&outBuf, rPipe)
	_ = rPipe.Close()

	if runErr != nil {
		t.Fatalf("ServerRotateKEKCmd failed: %v", runErr)
	}
	outStr := outBuf.String()
	if !strings.Contains(outStr, "Rotated master KEK across 2 workspace(s)") {
		t.Fatalf("unexpected rotate-kek output: %q", outStr)
	}
	if strings.Contains(outStr, oldKeyB64) || strings.Contains(outStr, newKeyB64) {
		t.Fatal("rotate-kek output leaked master key material")
	}

	// Old key MUST fail to decrypt secrets after rotation.
	t.Setenv("HTTLI_MASTER_KEY", oldKeyB64)
	oldVaultCheck, _ := store.NewVaultFromEnv()
	bsOld, err := store.NewBoltStore(dbPath, oldVaultCheck, nil)
	if err != nil {
		t.Fatalf("reopen old vault store: %v", err)
	}
	if _, err := bsOld.GetEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "API_SECRET"); !errors.Is(err, store.ErrDecryptionFailed) {
		_ = bsOld.Close()
		t.Fatalf("expected ErrDecryptionFailed with old master key after rotation, got %v", err)
	}
	_ = bsOld.Close()

	// New key decrypts all rotated workspace secrets cleanly!
	t.Setenv("HTTLI_MASTER_KEY", newKeyB64)
	newVaultCheck, _ := store.NewVaultFromEnv()
	bsNew, err := store.NewBoltStore(dbPath, newVaultCheck, nil)
	if err != nil {
		t.Fatalf("reopen new vault store: %v", err)
	}
	for _, tc := range []struct {
		wsID string
		want string
	}{
		{"ws_1", "secret-for-alpha"},
		{"ws_2", "secret-for-beta"},
	} {
		rec, err := bsNew.GetEnvVar(ctx, tc.wsID, "prod", domain.ScopeShared, "", "API_SECRET")
		if err != nil || rec.PlainValue != tc.want {
			_ = bsNew.Close()
			t.Fatalf("GetEnvVar(%s) after rotation: got %+v err=%v", tc.wsID, rec, err)
		}
	}
	_ = bsNew.Close()

	// Verify audit trail recorded vault.rotate_kek
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("ReadFile auditPath: %v", err)
	}
	if !strings.Contains(string(auditRaw), `"vault.rotate_kek"`) {
		t.Fatalf("expected vault.rotate_kek in audit log, got:\n%s", string(auditRaw))
	}

	// Second rotation via HTTLI_NEW_MASTER_KEY env var also succeeds!
	t.Setenv("HTTLI_NEW_MASTER_KEY", newKey2B64)
	if err := ServerRotateKEKCmd.RunE([]string{"--db", dbPath, "--audit", auditPath}); err != nil {
		t.Fatalf("second rotate-kek via HTTLI_NEW_MASTER_KEY failed: %v", err)
	}
	newKey2Bytes, _ := store.ParseMasterKey(newKey2B64)
	v2, _ := store.NewVault(newKey2Bytes)
	bs2, _ := store.NewBoltStore(dbPath, v2, nil)
	defer bs2.Close()
	rec2, err := bs2.GetEnvVar(ctx, "ws_1", "prod", domain.ScopeShared, "", "API_SECRET")
	if err != nil || rec2.PlainValue != "secret-for-alpha" {
		t.Fatalf("GetEnvVar after second rotation failed: got %+v err=%v", rec2, err)
	}
}
