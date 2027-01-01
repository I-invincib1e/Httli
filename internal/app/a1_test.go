package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/store"
)

func TestA1_RunnerShapeAndExtractRunPostScrubBeforeMaxBytes(t *testing.T) {
	ctx := context.Background()
	b64Key, _ := store.GenerateMasterKey()
	masterKey, _ := store.ParseMasterKey(b64Key)
	vault, _ := store.NewVault(masterKey)
	st, err := store.NewBoltStore(t.TempDir()+"/a1.db", vault, nil)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	const secretVal = "sk_a1_runner_secret_888"
	ws := domain.Workspace{ID: "ws_a1", Slug: "a1", Name: "A1"}
	_ = st.CreateWorkspace(ctx, ws)
	_ = st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: ws.ID,
		EnvName:     "dev",
		Scope:       domain.ScopeShared,
		Key:         "API_SECRET",
		IsSecret:    true,
		PlainValue:  secretVal,
	})

	bigPadding := strings.Repeat("A", 512)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"padding": bigPadding,
			"meta": map[string]interface{}{
				"count":  42,
				"leaked": secretVal,
			},
			"items": []map[string]string{
				{"id": "ord_123", "echo": secretVal},
			},
		})
	}))
	defer srv.Close()

	_ = st.PutCollectionRequest(ctx, ws.ID, "orders", "detail", domain.RequestData{
		Method:      "GET",
		URL:         srv.URL + "/orders",
		BearerToken: "{{API_SECRET}}",
	})

	runner, err := NewCollectionRunner(RunnerConfig{Store: st})
	if err != nil {
		t.Fatalf("NewCollectionRunner: %v", err)
	}
	runnerPolicy := domain.SecurityPolicy{
		Mode:                    domain.ModeMCP,
		Role:                    domain.RoleRunner,
		AllowPrivilegedMutators: false,
		SSRFMode:                domain.SSRFModeOff, // httptest loopback only
		MaxBufferedBodyBytes:    64 * 1024,
	}

	// 1. Shape succeeds even though max_bytes=80 is smaller than the raw 700+ byte upstream body.
	shapeRes, err := runner.RunCollectionRequest(ctx, runnerPolicy, domain.RunRequest{
		WorkspaceID:  ws.ID,
		CollectionID: "orders",
		RequestID:    "detail",
		EnvName:      "dev",
		Overrides: &domain.SafeOverrides{
			Shape:    true,
			MaxBytes: 120,
		},
	})
	if err != nil {
		t.Fatalf("runner Shape failed: %v", err)
	}
	shapeBody := string(shapeRes.Body)
	if !strings.Contains(shapeBody, "padding") || strings.Contains(shapeBody, bigPadding) || strings.Contains(shapeBody, secretVal) {
		t.Fatalf("unexpected shaped output: %q", shapeBody)
	}

	// 2. Extract extracts field near end of large body (> max_bytes=40) AND scrubs secret if present.
	extRes, err := runner.RunCollectionRequest(ctx, runnerPolicy, domain.RunRequest{
		WorkspaceID:  ws.ID,
		CollectionID: "orders",
		RequestID:    "detail",
		EnvName:      "dev",
		Overrides: &domain.SafeOverrides{
			Extract:  ".items[0]",
			MaxBytes: 40,
		},
	})
	if err != nil {
		t.Fatalf("runner Extract failed: %v", err)
	}
	extBody := string(extRes.Body)
	if strings.Contains(extBody, secretVal) {
		t.Fatalf("runner Extract leaked secret: %q", extBody)
	}
	if !strings.Contains(extBody, "ord_123") && !strings.Contains(extBody, redact.DefaultMask) {
		t.Fatalf("expected extracted field in capped output, got %q", extBody)
	}
}
