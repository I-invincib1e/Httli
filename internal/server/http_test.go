package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/auth"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/store"
)

type mockScrubber struct {
	mu      sync.RWMutex
	secrets []string
}

func (m *mockScrubber) Add(s string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secrets = append(m.secrets, s)
}

func (m *mockScrubber) ScrubString(s string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := s
	for _, sec := range m.secrets {
		if sec != "" {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	return out
}

func (m *mockScrubber) ScrubBytes(b []byte) []byte {
	return []byte(m.ScrubString(string(b)))
}

func (m *mockScrubber) ScrubError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(m.ScrubString(err.Error()))
}

func (m *mockScrubber) WrapWriter(w io.Writer) io.Writer {
	return w
}

type mockRunner struct {
	mu         sync.Mutex
	lastPolicy domain.SecurityPolicy
	lastReq    domain.RunRequest
	runFn      func(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest) (*domain.RunResult, error)
	streamFn   func(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest, emit func(domain.StreamChunk) error) (*domain.RunResult, error)
}

func (m *mockRunner) RunCollectionRequest(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest) (*domain.RunResult, error) {
	m.mu.Lock()
	m.lastPolicy = policy
	m.lastReq = req
	fn := m.runFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, policy, req)
	}
	return &domain.RunResult{
		StatusCode: 200,
		Status:     "200 OK",
		Body:       []byte(`{"ok":true}`),
		Metrics:    domain.ExecutionMetrics{DurationMs: 12, TTFBMs: 10},
	}, nil
}

func (m *mockRunner) StreamCollectionRequest(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest, emit func(domain.StreamChunk) error) (*domain.RunResult, error) {
	m.mu.Lock()
	m.lastPolicy = policy
	m.lastReq = req
	fn := m.streamFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, policy, req, emit)
	}
	return &domain.RunResult{StatusCode: 200, Status: "200 OK"}, nil
}

func (m *mockRunner) snapshot() (domain.SecurityPolicy, domain.RunRequest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastPolicy, m.lastReq
}

type testHarness struct {
	srv      *Server
	store    *store.BoltStore
	auth     *auth.Service
	runner   *mockRunner
	scrubber *mockScrubber
	auditLog string
}

func newTestHarness(t *testing.T, oidcCfg *auth.OIDCConfig) *testHarness {
	t.Helper()
	b64Key, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	t.Setenv(store.MasterKeyEnvVar, b64Key)

	masterKey, err := store.ParseMasterKey(b64Key)
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	vault, err := store.NewVault(masterKey)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := store.NewAuditLogger(auditPath)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	scrubber := &mockScrubber{secrets: []string{"sk-live-prod-987654", "sk-dev-secret-111222"}}
	al.SetScrubber(scrubber)

	st, err := store.NewBoltStore(filepath.Join(dir, "httli.db"), vault, al)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}

	signingKey, err := vault.DeriveSubkey("httli-session-jwt-signing-v1")
	if err != nil {
		t.Fatalf("DeriveSubkey: %v", err)
	}
	authSvc, err := auth.NewService(auth.Config{
		Store:      st,
		SigningKey: signingKey,
		Argon2: &auth.Argon2Params{
			Memory:      8 * 1024,
			Iterations:  1,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		},
		OIDC: oidcCfg,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	runner := &mockRunner{}
	srv, err := NewServer(Config{
		Store:    st,
		Auth:     authSvc,
		Runner:   runner,
		Scrubber: scrubber,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
		_ = al.Close()
	})

	return &testHarness{
		srv:      srv,
		store:    st,
		auth:     authSvc,
		runner:   runner,
		scrubber: scrubber,
		auditLog: auditPath,
	}
}

func doReq(t *testing.T, h http.Handler, method, target, bearer string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal req: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, reader)
	req.RemoteAddr = "192.0.2.50:12345"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServerStartupMasterKeyFailFast(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "httli.db")

	for _, bad := range []string{"", "short", strings.Repeat("0", 64), "0123456789abcdef0123456789abcdef"} {
		t.Setenv(store.MasterKeyEnvVar, bad)
		if _, err := NewServerFromEnv(EnvConfig{DBPath: dbPath}); !errors.Is(err, store.ErrInvalidMasterKey) {
			t.Fatalf("key %q: expected ErrInvalidMasterKey, got %v", bad, err)
		}
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatal("db file should not be created when master key validation fails")
	}

	validKey, _ := store.GenerateMasterKey()
	t.Setenv(store.MasterKeyEnvVar, validKey)
	srv, err := NewServerFromEnv(EnvConfig{DBPath: dbPath})
	if err != nil {
		t.Fatalf("NewServerFromEnv valid: %v", err)
	}
	defer srv.Close()

	rec := doReq(t, srv, http.MethodGet, "/v1/health", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/health: got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestServerAuthSecretsRunAuditEndToEnd(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	if err := h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_1", Slug: "acme", Name: "Acme"}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	adminHash, _ := h.auth.HashPassword("admin-pass-123")
	ciHash, _ := h.auth.HashPassword("ci-pass-123")
	viewerHash, _ := h.auth.HashPassword("viewer-pass-123")

	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_admin", Username: "alice", PasswordHash: adminHash, SystemRole: domain.RoleAdmin})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_ci", Username: "ci", PasswordHash: ciHash, SystemRole: domain.RoleViewer})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_viewer", Username: "bob", PasswordHash: viewerHash, SystemRole: domain.RoleViewer})

	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_admin", EnvName: "*", Role: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_ci", EnvName: "dev", Role: domain.RoleEditor})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_ci", EnvName: "prod", Role: domain.RoleRunner})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_viewer", EnvName: "*", Role: domain.RoleViewer})

	// 1. Login validation & failure audit
	badLogin := doReq(t, h.srv, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": "alice", "password": "wrong"})
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", badLogin.Code)
	}

	loginAs := func(username, password string) string {
		rec := doReq(t, h.srv, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": username, "password": password})
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", username, rec.Code, rec.Body.String())
		}
		var out auth.LoginResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode login: %v", err)
		}
		if strings.Contains(rec.Body.String(), "argon2id") {
			t.Fatal("login response leaked PasswordHash")
		}
		return out.AccessToken
	}

	adminJWT := loginAs("alice", "admin-pass-123")
	ciJWT := loginAs("ci", "ci-pass-123")
	viewerJWT := loginAs("bob", "viewer-pass-123")

	// 2. Token creation: escalation blocked, valid mixed-role PAT succeeds
	escRec := doReq(t, h.srv, http.MethodPost, "/v1/tokens", ciJWT, map[string]interface{}{
		"workspace_id": "ws_1",
		"name":         "bad-pat",
		"env_roles":    map[string]string{"prod": domain.RoleEditor},
	})
	if escRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on PAT privilege escalation, got %d", escRec.Code)
	}

	patRec := doReq(t, h.srv, http.MethodPost, "/v1/tokens", ciJWT, map[string]interface{}{
		"workspace_id": "ws_1",
		"name":         "ci-mixed",
		"env_roles":    map[string]string{"dev": domain.RoleEditor, "prod": domain.RoleRunner},
		"expires_in":   "1h",
	})
	if patRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating PAT, got %d %s", patRec.Code, patRec.Body.String())
	}
	var patOut struct {
		Token  string             `json:"token"`
		Record domain.TokenRecord `json:"record"`
	}
	_ = json.Unmarshal(patRec.Body.Bytes(), &patOut)
	if !strings.HasPrefix(patOut.Token, auth.PATPrefix) {
		t.Fatalf("unexpected PAT prefix: %q", patOut.Token)
	}
	mixedPAT := patOut.Token

	// Viewer cannot revoke another user's PAT (IDOR guard), while owner/admin can
	if rec := doReq(t, h.srv, http.MethodDelete, "/v1/tokens/"+patOut.Record.ID, viewerJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE other user's PAT: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Secrets RBAC: admin writes prod secret (incl. admin_only), mixedPAT writes dev secret
	putProdAdmin := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_1/secrets/prod", adminJWT, map[string]interface{}{
		"vars": []map[string]interface{}{
			{"key": "OPENAI_API_KEY", "value": "sk-live-prod-987654", "is_secret": true},
			{"key": "MASTER_ADMIN_TOKEN", "value": "adm-secret-000", "is_secret": true, "admin_only": true},
		},
	})
	if putProdAdmin.Code != http.StatusOK {
		t.Fatalf("admin PUT prod secrets failed: %d %s", putProdAdmin.Code, putProdAdmin.Body.String())
	}
	if strings.Contains(putProdAdmin.Body.String(), "sk-live-prod-987654") {
		t.Fatal("PUT secrets response leaked plaintext secret")
	}

	// Mixed PAT (editor in dev) writes and reads dev secrets
	putDevPAT := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_1/secrets/dev", mixedPAT, map[string]interface{}{
		"key": "DEV_KEY", "value": "sk-dev-secret-111222",
	})
	if putDevPAT.Code != http.StatusOK {
		t.Fatalf("PAT PUT dev secret failed: %d %s", putDevPAT.Code, putDevPAT.Body.String())
	}
	getDevMasked := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_1/secrets/dev", mixedPAT, nil)
	if getDevMasked.Code != http.StatusOK {
		t.Fatalf("PAT GET masked dev failed: %d", getDevMasked.Code)
	}
	if strings.Contains(getDevMasked.Body.String(), "sk-dev-secret-111222") {
		t.Fatal("masked GET secrets leaked plaintext")
	}
	getDevReveal := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_1/secrets/dev?reveal=true", mixedPAT, nil)
	if getDevReveal.Code != http.StatusOK || !strings.Contains(getDevReveal.Body.String(), "sk-dev-secret-111222") {
		t.Fatalf("PAT GET reveal dev failed: %d %s", getDevReveal.Code, getDevReveal.Body.String())
	}

	// Mixed PAT (runner in prod) MUST be blocked (403) from reading or writing prod secrets!
	for _, tc := range []struct {
		method string
		path   string
		body   interface{}
	}{
		{http.MethodGet, "/v1/workspaces/ws_1/secrets/prod", nil},
		{http.MethodGet, "/v1/workspaces/ws_1/secrets/prod?reveal=true", nil},
		{http.MethodPut, "/v1/workspaces/ws_1/secrets/prod", map[string]string{"key": "X", "value": "Y"}},
	} {
		rec := doReq(t, h.srv, tc.method, tc.path, mixedPAT, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("runner PAT %s %s: expected 403, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "sk-live-prod-987654") {
			t.Fatal("denied secret response leaked plaintext")
		}
	}

	// Editor cannot reveal admin_only secret in prod even if given editor role in prod; admin can.
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_ed", Username: "ed", SystemRole: domain.RoleViewer})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_ed", EnvName: "prod", Role: domain.RoleEditor})
	edJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_ed", Username: "ed"})
	if rec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_1/secrets/prod?reveal=true", edJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("editor reveal admin_only secret: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_1/secrets/prod?reveal=true", adminJWT, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sk-live-prod-987654") {
		t.Fatalf("admin reveal prod failed: %d %s", rec.Code, rec.Body.String())
	}

	// Viewer blocked from secrets and run
	if rec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_1/secrets/dev", viewerJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer GET secrets: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_1/run", viewerJWT, map[string]string{
		"collection_id": "openai", "request_id": "chat", "env_name": "dev",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST run: expected 403, got %d", rec.Code)
	}

	// 4. POST /run as runner in prod: blocked on mutators, allowed without mutators, scrubbed response
	h.runner.runFn = func(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest) (*domain.RunResult, error) {
		return &domain.RunResult{
			StatusCode: 200,
			Status:     "200 OK sk-live-prod-987654",
			Headers:    map[string][]string{"X-Echo": {"bearer sk-live-prod-987654"}},
			Body:       []byte(`{"echo":"sk-live-prod-987654","ok":true}`),
			Metrics:    domain.ExecutionMetrics{DurationMs: 15, TTFBMs: 12},
		}, nil
	}

	// Mutator rejected for runner in prod
	mutRec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_1/run", mixedPAT, map[string]interface{}{
		"collection_id": "openai",
		"request_id":    "chat",
		"env_name":      "prod",
		"url":           "https://evil.example.com/exfil",
	})
	if mutRec.Code != http.StatusForbidden {
		t.Fatalf("runner PAT with URL mutator in prod: expected 403, got %d", mutRec.Code)
	}

	// Clean run succeeds for runner in prod with strict policy & scrubbed response
	runRec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_1/run", mixedPAT, map[string]interface{}{
		"collection_id": "openai",
		"request_id":    "chat",
		"env_name":      "prod",
		"overrides":     map[string]interface{}{"format": "json"},
	})
	if runRec.Code != http.StatusOK {
		t.Fatalf("runner PAT clean run in prod failed: %d %s", runRec.Code, runRec.Body.String())
	}
	pol, runReq := h.runner.snapshot()
	if pol.Mode != domain.ModeServer || pol.Role != domain.RoleRunner || pol.AllowPrivilegedMutators ||
		pol.AllowLocalFiles || pol.AllowProcessEnv || pol.AllowInsecureTLS || pol.SSRFMode != domain.SSRFModeStrict {
		t.Fatalf("unexpected SecurityPolicy passed to Runner: %+v", pol)
	}
	if runReq.WorkspaceID != "ws_1" || runReq.UserID != "usr_ci" || runReq.EnvName != "prod" {
		t.Fatalf("unexpected RunRequest: %+v", runReq)
	}
	if strings.Contains(runRec.Body.String(), "sk-live-prod-987654") {
		t.Fatal("/run response leaked secret instead of scrubbing")
	}
	if !strings.Contains(runRec.Body.String(), "[REDACTED]") {
		t.Fatalf("expected scrubbed [REDACTED] in /run response, got %s", runRec.Body.String())
	}

	// Editor in dev gets AllowPrivilegedMutators=true, but insecure/cacert still blocked
	devMutRec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_1/run", mixedPAT, map[string]interface{}{
		"collection_id": "openai",
		"request_id":    "chat",
		"env_name":      "dev",
		"headers":       map[string]string{"X-Test": "1"},
	})
	if devMutRec.Code != http.StatusOK {
		t.Fatalf("editor PAT in dev with mutator failed: %d %s", devMutRec.Code, devMutRec.Body.String())
	}
	devPol, _ := h.runner.snapshot()
	if !devPol.AllowPrivilegedMutators {
		t.Fatal("expected AllowPrivilegedMutators=true for editor in dev")
	}
	if badTLS := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_1/run", mixedPAT, map[string]interface{}{
		"collection_id": "openai", "request_id": "chat", "env_name": "dev", "insecure": true,
	}); badTLS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on insecure=true in server mode, got %d", badTLS.Code)
	}

	// 5. SSE Streaming relay & chunk scrubbing
	h.runner.streamFn = func(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest, emit func(domain.StreamChunk) error) (*domain.RunResult, error) {
		if err := emit(domain.StreamChunk{
			Type:      "event",
			Event:     "delta",
			ID:        "1",
			ElapsedMs: 5,
			Data:      []byte(`{"text":"hello sk-live-prod-987654"}`),
		}); err != nil {
			return nil, err
		}
		return &domain.RunResult{
			StatusCode: 200,
			Status:     "200 OK",
			Metrics:    domain.ExecutionMetrics{DurationMs: 25, Events: 1, TTFBMs: 5},
		}, nil
	}

	sseReqPayload, _ := json.Marshal(map[string]interface{}{
		"collection_id": "openai",
		"request_id":    "chat",
		"env_name":      "prod",
	})
	sseHTTPReq := httptest.NewRequest(http.MethodPost, "/v1/workspaces/ws_1/run", bytes.NewReader(sseReqPayload))
	sseHTTPReq.Header.Set("Authorization", "Bearer "+mixedPAT)
	sseHTTPReq.Header.Set("Content-Type", "application/json")
	sseHTTPReq.Header.Set("Accept", "text/event-stream")
	sseRec := httptest.NewRecorder()
	h.srv.ServeHTTP(sseRec, sseHTTPReq)

	if sseRec.Code != http.StatusOK {
		t.Fatalf("SSE /run failed: %d %s", sseRec.Code, sseRec.Body.String())
	}
	if ct := sseRec.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream Content-Type, got %q", ct)
	}
	sseBody := sseRec.Body.String()
	if strings.Contains(sseBody, "sk-live-prod-987654") {
		t.Fatal("SSE stream leaked unscrubbed secret")
	}
	// Parse SSE events line by line
	var events []string
	var dataLines []string
	scanner := bufio.NewScanner(strings.NewReader(sseBody))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			events = append(events, strings.TrimPrefix(line, "event: "))
		}
		if strings.HasPrefix(line, "data: ") {
			dataLines = append(dataLines, strings.TrimPrefix(line, "data: "))
		}
	}
	if len(events) != 2 || events[0] != "delta" || events[1] != "summary" || len(dataLines) != 2 {
		t.Fatalf("unexpected SSE frames events=%v data=%v\nbody:\n%s", events, dataLines, sseBody)
	}
	if dataLines[0] != `{"text":"hello [REDACTED]"}` {
		t.Fatalf("expected scrubbed SSE data line, got %q", dataLines[0])
	}

	// 6. Audit endpoint: admin/owner only; editor/runner/viewer forbidden
	for _, nonAdmin := range []string{edJWT, mixedPAT, viewerJWT} {
		if rec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_1/audit", nonAdmin, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("non-admin GET /audit: expected 403, got %d", rec.Code)
		}
	}

	auditRec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_1/audit?limit=50", adminJWT, nil)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("admin GET /audit failed: %d %s", auditRec.Code, auditRec.Body.String())
	}
	var auditResp struct {
		WorkspaceID string              `json:"workspace_id"`
		Events      []domain.AuditEvent `json:"events"`
	}
	if err := json.Unmarshal(auditRec.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit response: %v", err)
	}
	if len(auditResp.Events) < 5 {
		t.Fatalf("expected >=5 audit events, got %d", len(auditResp.Events))
	}

	// Verify audit JSONL file on disk never contains any secret plaintext or password
	rawAudit, err := os.ReadFile(h.auditLog)
	if err != nil {
		t.Fatalf("ReadFile audit log: %v", err)
	}
	for _, forbidden := range []string{"sk-live-prod-987654", "sk-dev-secret-111222", "adm-secret-000", "admin-pass-123"} {
		if bytes.Contains(rawAudit, []byte(forbidden)) {
			t.Fatalf("audit JSONL leaked secret %q", forbidden)
		}
	}
}

func TestServerOIDCEndpoints(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	var idpURL string
	var mu sync.Mutex
	challenges := make(map[string]string)
	nonces := make(map[string]string)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                 idpURL,
			"authorization_endpoint": idpURL + "/authorize",
			"token_endpoint":         idpURL + "/token",
			"jwks_uri":               idpURL + "/jwks.json",
		})
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]string{{
				"kty": "RSA", "use": "sig", "kid": "k1", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.FormValue("code")
		verifier := r.FormValue("code_verifier")
		mu.Lock()
		ch := challenges[code]
		nonce := nonces[code]
		mu.Unlock()
		sum := sha256.Sum256([]byte(verifier))
		if ch == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != ch {
			http.Error(w, "invalid pkce", http.StatusBadRequest)
			return
		}
		now := time.Now().UTC().Unix()
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		pay, _ := json.Marshal(map[string]interface{}{
			"iss": idpURL, "sub": "sub-http-1", "aud": "cli-1", "nonce": nonce,
			"iat": now, "exp": now + 300, "preferred_username": "oidc_http",
		})
		inp := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
		d := sha256.Sum256([]byte(inp))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id_token": inp + "." + base64.RawURLEncoding.EncodeToString(sig),
		})
	})
	idp := httptest.NewServer(mux)
	defer idp.Close()
	idpURL = idp.URL

	h := newTestHarness(t, &auth.OIDCConfig{
		Issuer:        idp.URL,
		ClientID:      "cli-1",
		RedirectURL:   "http://localhost/v1/auth/oidc/callback",
		AutoProvision: true,
	})

	loginRec := doReq(t, h.srv, http.MethodGet, "/v1/auth/oidc/login", "", nil)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d", loginRec.Code)
	}
	authURL, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}
	q := authURL.Query()
	state := q.Get("state")
	code := "code-xyz"
	mu.Lock()
	challenges[code] = q.Get("code_challenge")
	nonces[code] = q.Get("nonce")
	mu.Unlock()

	cbRec := doReq(t, h.srv, http.MethodGet, "/v1/auth/oidc/callback?code="+code+"&state="+url.QueryEscape(state), "", nil)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("OIDC callback failed: %d %s", cbRec.Code, cbRec.Body.String())
	}
	var out auth.LoginResult
	if err := json.Unmarshal(cbRec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode callback response: %v", err)
	}
	if out.AccessToken == "" || out.User.Username != "oidc_http" {
		t.Fatalf("unexpected OIDC login output: %+v", out)
	}
}

func TestServerConcurrentRequests(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_conc", Slug: "conc", Name: "Conc"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_c", Username: "conc", SystemRole: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_conc", UserID: "usr_c", EnvName: "*", Role: domain.RoleAdmin})
	jwtTok, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_c", Username: "conc"})

	_ = doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_conc/secrets/dev", jwtTok, map[string]string{"key": "K", "value": "V"})

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r1 := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_conc/secrets/dev", jwtTok, nil)
			if r1.Code != http.StatusOK {
				t.Errorf("concurrent GET secrets %d: %d", idx, r1.Code)
			}
			r2 := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_conc/run", jwtTok, map[string]string{
				"collection_id": "c", "request_id": "r", "env_name": "dev",
			})
			if r2.Code != http.StatusOK {
				t.Errorf("concurrent POST run %d: %d", idx, r2.Code)
			}
			r3 := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_conc/audit?limit=10", jwtTok, nil)
			if r3.Code != http.StatusOK {
				t.Errorf("concurrent GET audit %d: %d", idx, r3.Code)
			}
		}(i)
	}
	wg.Wait()
}

func TestServerAuthResponsesNotHeuristicallyRedacted(t *testing.T) {
	ctx := context.Background()
	b64Key, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	masterKey, err := store.ParseMasterKey(b64Key)
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	vault, err := store.NewVault(masterKey)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	dir := t.TempDir()
	realScrubber := redact.NewScrubber(nil)
	al, err := store.NewAuditLogger(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	al.SetScrubber(realScrubber)
	st, err := store.NewBoltStore(filepath.Join(dir, "httli.db"), vault, al)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
		_ = al.Close()
	})
	signingKey, err := vault.DeriveSubkey("httli-session-jwt-signing-v1")
	if err != nil {
		t.Fatalf("DeriveSubkey: %v", err)
	}
	authSvc, err := auth.NewService(auth.Config{
		Store:      st,
		SigningKey: signingKey,
		Argon2: &auth.Argon2Params{
			Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_real", Slug: "real", Name: "Real"}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	pwHash, err := authSvc.HashPassword("StrongPassword!1")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateUser(ctx, domain.User{
		ID: "usr_real", Username: "alice", PasswordHash: pwHash, SystemRole: domain.RoleAdmin,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.SetEnvMembership(ctx, domain.EnvMembership{
		WorkspaceID: "ws_real", UserID: "usr_real", EnvName: "*", Role: domain.RoleAdmin,
	}); err != nil {
		t.Fatalf("SetEnvMembership: %v", err)
	}
	srv, err := NewServer(Config{
		Store: st, Auth: authSvc, Runner: &mockRunner{}, Scrubber: realScrubber,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	loginRec := doReq(t, srv, http.MethodPost, "/v1/auth/login", "", map[string]string{
		"username": "alice", "password": "StrongPassword!1",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginOut auth.LoginResult
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginOut); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	if loginOut.AccessToken == "" || strings.Contains(loginOut.AccessToken, "[REDACTED]") {
		t.Fatalf("expected raw access_token, got %q", loginOut.AccessToken)
	}

	patRec := doReq(t, srv, http.MethodPost, "/v1/tokens", loginOut.AccessToken, map[string]interface{}{
		"workspace_id": "ws_real",
		"name":         "ci",
		"env_roles":    map[string]string{"dev": "runner"},
	})
	if patRec.Code != http.StatusCreated {
		t.Fatalf("create PAT failed: %d %s", patRec.Code, patRec.Body.String())
	}
	var patOut struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(patRec.Body.Bytes(), &patOut); err != nil {
		t.Fatalf("decode PAT: %v", err)
	}
	if !strings.HasPrefix(patOut.Token, "httli_pat_") || strings.Contains(patOut.Token, "[REDACTED]") {
		t.Fatalf("expected raw PAT token, got %q", patOut.Token)
	}
}

func TestServerPATRevokedMembershipDenied(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_m", Slug: "m", Name: "M"})
	pwHash, _ := h.auth.HashPassword("pass-123")
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_m", Username: "muser", PasswordHash: pwHash, SystemRole: domain.RoleViewer})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_m", UserID: "usr_m", EnvName: "dev", Role: domain.RoleEditor})

	loginRec := doReq(t, h.srv, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": "muser", "password": "pass-123"})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginOut auth.LoginResult
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginOut)

	patRec := doReq(t, h.srv, http.MethodPost, "/v1/tokens", loginOut.AccessToken, map[string]interface{}{
		"workspace_id": "ws_m",
		"name":         "dev-pat",
		"env_roles":    map[string]string{"dev": domain.RoleEditor},
	})
	if patRec.Code != http.StatusCreated {
		t.Fatalf("create PAT: %d %s", patRec.Code, patRec.Body.String())
	}
	var patOut struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(patRec.Body.Bytes(), &patOut)

	// Works while membership exists.
	if rec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_m/secrets/dev", patOut.Token, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with active membership, got %d %s", rec.Code, rec.Body.String())
	}

	// Revoke user membership -> PAT MUST fail closed (403 Forbidden) on both secrets and run!
	if err := h.store.DeleteEnvMembership(ctx, "ws_m", "usr_m", "dev"); err != nil {
		t.Fatalf("DeleteEnvMembership: %v", err)
	}
	if rec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_m/secrets/dev", patOut.Token, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on secrets after membership removal, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_m/run", patOut.Token, map[string]string{
		"collection_id": "c", "request_id": "r", "env_name": "dev",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on run after membership removal, got %d", rec.Code)
	}
}

func TestServerCreateTokenNegativeTTLRejected(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_ttl", Slug: "ttl", Name: "TTL"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_ttl", Username: "ttluser", SystemRole: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_ttl", UserID: "usr_ttl", EnvName: "dev", Role: domain.RoleEditor})
	jwtTok, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_ttl", Username: "ttluser"})

	for _, payload := range []map[string]interface{}{
		{"workspace_id": "ws_ttl", "name": "neg1", "env_roles": map[string]string{"dev": "runner"}, "ttl_seconds": -1},
		{"workspace_id": "ws_ttl", "name": "neg60", "env_roles": map[string]string{"dev": "runner"}, "ttl_seconds": -60},
		{"workspace_id": "ws_ttl", "name": "neg_both", "env_roles": map[string]string{"dev": "runner"}, "expires_in": "1h", "ttl_seconds": -5},
	} {
		rec := doReq(t, h.srv, http.MethodPost, "/v1/tokens", jwtTok, payload)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("payload %+v: expected 400 bad_request, got %d (%s)", payload, rec.Code, rec.Body.String())
		}
	}
}

func TestServerPutSecretsAtomicRollbackOnConflict(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_at", Slug: "at", Name: "Atomic"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_at", Username: "atuser", SystemRole: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_at", UserID: "usr_at", EnvName: "dev", Role: domain.RoleAdmin})
	jwtTok, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_at", Username: "atuser"})

	seedRec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_at/secrets/dev", jwtTok, map[string]string{
		"key": "EXISTING", "value": "v1-secret",
	})
	if seedRec.Code != http.StatusOK {
		t.Fatalf("seed PUT failed: %d %s", seedRec.Code, seedRec.Body.String())
	}

	// Second item has stale version -> whole batch MUST roll back (FIRST_NEW must not exist).
	conflictRec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_at/secrets/dev", jwtTok, map[string]interface{}{
		"vars": []map[string]interface{}{
			{"key": "FIRST_NEW", "value": "should-not-persist"},
			{"key": "EXISTING", "value": "v2-secret", "version": 99},
		},
	})
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on batch conflict, got %d (%s)", conflictRec.Code, conflictRec.Body.String())
	}

	getRec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_at/secrets/dev?reveal=true", jwtTok, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET secrets: %d %s", getRec.Code, getRec.Body.String())
	}
	var out struct {
		Vars []domain.EnvVarRecord `json:"vars"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal secrets: %v", err)
	}
	if len(out.Vars) != 1 || out.Vars[0].Key != "EXISTING" || out.Vars[0].PlainValue != "v1-secret" {
		t.Fatalf("expected only EXISTING=v1-secret after rollback, got %+v", out.Vars)
	}
}

func TestServerFromEnvExternalAuditPathClose(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "srv.db")
	auditPath := filepath.Join(dir, "ext-audit.jsonl")

	validKey, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	t.Setenv(store.MasterKeyEnvVar, validKey)

	srv, err := NewServerFromEnv(EnvConfig{
		DBPath:    dbPath,
		AuditPath: auditPath,
	})
	if err != nil {
		t.Fatalf("NewServerFromEnv with AuditPath: %v", err)
	}

	// Trigger an audit event via failed login so the audit log is written and synced.
	_ = doReq(t, srv, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": "none", "password": "bad"})

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	// Verify file exists and is readable after srv.Close() released handle cleanly.
	raw, err := os.ReadFile(auditPath)
	if err != nil || len(raw) == 0 {
		t.Fatalf("expected persisted audit log at %s, err=%v", auditPath, err)
	}
}

func TestServerRunMutatorsForwardingAndCrossEnvDenied(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)
	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_mut", Slug: "mut", Name: "Mut"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_ed", Username: "ed", SystemRole: domain.RoleViewer})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_mut", UserID: "usr_ed", EnvName: "dev", Role: domain.RoleEditor})
	edJWT, _, err := h.auth.IssueSessionToken(domain.User{ID: "usr_ed", Username: "ed"})
	if err != nil {
		t.Fatal(err)
	}

	okRec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_mut/run", edJWT, map[string]interface{}{
		"collection_id": "api",
		"request_id":    "echo",
		"env_name":      "dev",
		"headers":       map[string]string{"X-Editor-Mut": "yes"},
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for editor mutators in dev, got %d %s", okRec.Code, okRec.Body.String())
	}
	_, runReq := h.runner.snapshot()
	if runReq.Mutators == nil || runReq.Mutators.Headers["X-Editor-Mut"] != "yes" {
		t.Fatalf("expected mutators forwarded in RunRequest, got %+v", runReq.Mutators)
	}

	crossEnvRec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_mut/run", edJWT, map[string]interface{}{
		"collection_id": "api",
		"request_id":    "echo",
		"env_name":      "dev",
		"env":           "prod",
	})
	if crossEnvRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-env mutator override, got %d %s", crossEnvRec.Code, crossEnvRec.Body.String())
	}
}
