package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
		Issuer:            idp.URL,
		ClientID:          "cli-1",
		RedirectURL:       "http://localhost/v1/auth/oidc/callback",
		AutoProvision:     true,
		AllowInsecureHTTP: true,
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

func TestServerAuthRateLimitingAndBoundedIPMap(t *testing.T) {
	h := newTestHarness(t, &auth.OIDCConfig{
		Issuer:      "https://idp.example.com",
		ClientID:    "cli",
		RedirectURL: "http://localhost/cb",
	})

	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	srv, err := NewServer(Config{
		Store:           h.store,
		Auth:            h.auth,
		Runner:          h.runner,
		Scrubber:        h.scrubber,
		AuthRateLimit:   2,
		AuthRateWindow:  time.Minute,
		MaxRateLimitIPs: 2,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	reqFrom := func(method, target, remoteAddr string, body interface{}) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.RemoteAddr = remoteAddr
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Burst of 2 allowed on /v1/auth/login, 3rd returns 429 with Retry-After.
	for i := 0; i < 2; i++ {
		rec := reqFrom(http.MethodPost, "/v1/auth/login", "198.51.100.10:1111", map[string]string{"username": "x", "password": "y"})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("req %d expected 401, got %d", i, rec.Code)
		}
	}
	rl := reqFrom(http.MethodPost, "/v1/auth/login", "198.51.100.10:2222", map[string]string{"username": "x", "password": "y"})
	if rl.Code != http.StatusTooManyRequests || rl.Header().Get("Retry-After") == "" || !strings.Contains(rl.Body.String(), "too_many_requests") {
		t.Fatalf("expected 429 too_many_requests with Retry-After, got %d headers=%v body=%s", rl.Code, rl.Header(), rl.Body.String())
	}

	// OIDC endpoints share per-IP auth throttling.
	if rec := reqFrom(http.MethodGet, "/v1/auth/oidc/callback?code=c&state=s", "198.51.100.10:3333", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on throttled OIDC callback, got %d", rec.Code)
	}

	// Other IPs are independent, and MaxRateLimitIPs=2 bounds memory on map growth.
	_ = reqFrom(http.MethodPost, "/v1/auth/login", "198.51.100.20:1111", map[string]string{"username": "x", "password": "y"})
	_ = reqFrom(http.MethodPost, "/v1/auth/login", "198.51.100.30:1111", map[string]string{"username": "x", "password": "y"})
	srv.authLimiter.mu.Lock()
	mapSize := len(srv.authLimiter.entries)
	srv.authLimiter.mu.Unlock()
	if mapSize > 2 {
		t.Fatalf("expected bounded authLimiter map <= 2, got %d", mapSize)
	}

	// Advance clock by 1 minute -> original IP refills cleanly.
	now = now.Add(time.Minute)
	afterReset := reqFrom(http.MethodPost, "/v1/auth/login", "198.51.100.10:4444", map[string]string{"username": "x", "password": "y"})
	if afterReset.Code != http.StatusUnauthorized {
		t.Fatalf("expected rate limit reset after window, got %d", afterReset.Code)
	}
}

func TestServerLoginArgon2ConcurrencyCap(t *testing.T) {
	ctx := context.Background()
	b64Key, _ := store.GenerateMasterKey()
	masterKey, _ := store.ParseMasterKey(b64Key)
	vault, _ := store.NewVault(masterKey)
	dir := t.TempDir()
	st, err := store.NewBoltStore(filepath.Join(dir, "cap.db"), vault, nil)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}
	defer st.Close()
	signingKey, _ := vault.DeriveSubkey("cap-test")

	// Heavy Argon2id + 1-slot concurrency + tiny queue timeout guarantees concurrent login saturates semaphore.
	authSvc, err := auth.NewService(auth.Config{
		Store:                st,
		SigningKey:           signingKey,
		MaxConcurrentAuthOps: 1,
		AuthQueueTimeout:     15 * time.Millisecond,
		Argon2: &auth.Argon2Params{
			Memory:      64 * 1024,
			Iterations:  8,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	pwHash, err := authSvc.HashPassword("StrongPassword!1")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	_ = st.CreateUser(ctx, domain.User{ID: "usr_a", Username: "alice", PasswordHash: pwHash, SystemRole: domain.RoleViewer})

	srv, err := NewServer(Config{
		Store:         st,
		Auth:          authSvc,
		AuthRateLimit: -1, // disable IP rate limit so Argon2 semaphore is tested directly
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	const workers = 4
	codes := make(chan int, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := doReq(t, srv, http.MethodPost, "/v1/auth/login", "", map[string]string{
				"username": "alice",
				"password": "StrongPassword!1",
			})
			codes <- rec.Code
		}()
	}
	wg.Wait()
	close(codes)

	okCount := 0
	capCount := 0
	for c := range codes {
		switch c {
		case http.StatusOK:
			okCount++
		case http.StatusTooManyRequests:
			capCount++
		default:
			t.Fatalf("unexpected HTTP status during Argon2 concurrency burst: %d", c)
		}
	}
	if okCount == 0 || capCount == 0 {
		t.Fatalf("expected mix of 200 OK and 429 capacity rejections under concurrency burst, got ok=%d cap=%d", okCount, capCount)
	}
}

func TestServerOIDCCookieAndSpamIsolation(t *testing.T) {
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
			"iss": idpURL, "sub": "sub-cookie-1", "aud": "cli-cookie", "nonce": nonce,
			"iat": now, "exp": now + 300, "preferred_username": "oidc_cookie",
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
		Issuer:                 idp.URL,
		ClientID:               "cli-cookie",
		RedirectURL:            "http://localhost/v1/auth/oidc/callback",
		AutoProvision:          true,
		MaxOIDCStates:          8,
		MaxOIDCStatesPerClient: 3,
		AllowInsecureHTTP:      true,
	})
	srv, err := NewServer(Config{
		Store:         h.store,
		Auth:          h.auth,
		AuthRateLimit: -1, // exercise OIDC state isolation directly
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Legitimate user initiates OIDC login and captures HttpOnly cookie.
	reqLegit := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil)
	reqLegit.RemoteAddr = "203.0.113.50:1111"
	recLegit := httptest.NewRecorder()
	srv.ServeHTTP(recLegit, reqLegit)
	if recLegit.Code != http.StatusFound {
		t.Fatalf("legit OIDC login expected 302, got %d", recLegit.Code)
	}
	var stateCookie *http.Cookie
	for _, c := range recLegit.Result().Cookies() {
		if c.Name == oidcStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil || !stateCookie.HttpOnly || stateCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax %s cookie, got %+v", oidcStateCookieName, stateCookie)
	}
	u, _ := url.Parse(recLegit.Header().Get("Location"))
	legitState := u.Query().Get("state")
	legitCode := "code-legit"
	mu.Lock()
	challenges[legitCode] = u.Query().Get("code_challenge")
	nonces[legitCode] = u.Query().Get("nonce")
	mu.Unlock()

	// 2. Attacker IP spams past per-client cap (3), gets 429; distributed bots fill global cap (8) evicting oldest server state!
	for i := 0; i < 3; i++ {
		rSpam := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil)
		rSpam.RemoteAddr = "198.51.100.99:1000"
		recSpam := httptest.NewRecorder()
		srv.ServeHTTP(recSpam, rSpam)
		if recSpam.Code != http.StatusFound {
			t.Fatalf("attacker req %d expected 302, got %d", i, recSpam.Code)
		}
	}
	rAttacker4 := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil)
	rAttacker4.RemoteAddr = "198.51.100.99:1000"
	recAttacker4 := httptest.NewRecorder()
	srv.ServeHTTP(recAttacker4, rAttacker4)
	if recAttacker4.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when attacker IP exceeds MaxOIDCStatesPerClient, got %d", recAttacker4.Code)
	}

	for i := 0; i < 12; i++ {
		rBot := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil)
		rBot.RemoteAddr = fmt.Sprintf("192.0.2.%d:1000", 10+i)
		recBot := httptest.NewRecorder()
		srv.ServeHTTP(recBot, rBot)
		if recBot.Code != http.StatusFound {
			t.Fatalf("bot %d expected 302 (never globally locked out), got %d", i, recBot.Code)
		}
	}

	// 3. Tampered cookie must fail with 401.
	badCookie := *stateCookie
	badCookie.Value = stateCookie.Value[:len(stateCookie.Value)-2] + "aa"
	reqTamper := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?code="+legitCode+"&state="+url.QueryEscape(legitState), nil)
	reqTamper.AddCookie(&badCookie)
	recTamper := httptest.NewRecorder()
	srv.ServeHTTP(recTamper, reqTamper)
	if recTamper.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered OIDC cookie, got %d", recTamper.Code)
	}

	// 4. Legitimate browser echoing its sealed cookie still succeeds even after server-side state eviction!
	reqCB := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?code="+legitCode+"&state="+url.QueryEscape(legitState), nil)
	reqCB.AddCookie(stateCookie)
	recCB := httptest.NewRecorder()
	srv.ServeHTTP(recCB, reqCB)
	if recCB.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for legit cookie-backed OIDC callback after eviction, got %d (%s)", recCB.Code, recCB.Body.String())
	}

	// 5. Replaying the same state + cookie MUST fail with 401!
	reqReplay := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?code="+legitCode+"&state="+url.QueryEscape(legitState), nil)
	reqReplay.AddCookie(stateCookie)
	recReplay := httptest.NewRecorder()
	srv.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on OIDC state+cookie replay, got %d", recReplay.Code)
	}
}

func TestServerBodyReadTimeoutAndKeepAlive(t *testing.T) {
	h := newTestHarness(t, nil)
	srv, err := NewServer(Config{
		Store:           h.store,
		Auth:            h.auth,
		BodyReadTimeout: 80 * time.Millisecond,
		AuthRateLimit:   -1,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(ctx, ln)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// 1. Slowloris partial JSON body must time out cleanly rather than hanging.
	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer rawConn.Close()
	_, _ = io.WriteString(rawConn, "POST /v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"username\":\"slow")

	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBuf := make([]byte, 512)
	n, readErr := rawConn.Read(respBuf)
	if n == 0 && readErr == nil {
		t.Fatal("expected timeout error or 400 response from stalled body")
	}
	if n > 0 && !strings.Contains(string(respBuf[:n]), "400 Bad Request") {
		t.Fatalf("expected 400 Bad Request on slow body timeout, got %q", string(respBuf[:n]))
	}

	// 2. Keep-alive connection reuse after decodeJSONBody succeeds MUST clear read deadline
	// so waiting longer than BodyReadTimeout between requests still works!
	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        1,
			MaxIdleConnsPerHost: 1,
		},
	}
	defer client.CloseIdleConnections()

	baseURL := "http://" + ln.Addr().String()
	r1, err := client.Post(baseURL+"/v1/auth/login", "application/json", strings.NewReader(`{"username":"missing","password":"bad"}`))
	if err != nil {
		t.Fatalf("first keep-alive POST failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, r1.Body)
	r1.Body.Close()

	time.Sleep(120 * time.Millisecond) // > BodyReadTimeout (80ms)

	r2, err := client.Post(baseURL+"/v1/auth/login", "application/json", strings.NewReader(`{"username":"missing","password":"bad"}`))
	if err != nil {
		t.Fatalf("keep-alive second POST failed (read deadline leaked?): %v", err)
	}
	_, _ = io.Copy(io.Discard, r2.Body)
	r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused keep-alive connection, got %d", r2.StatusCode)
	}
}

func TestServerTrustedProxyCIDRRightmostUntrusted(t *testing.T) {
	h := newTestHarness(t, nil)

	// 1. TrustedProxyCIDRs configured: 10.0.0.0/8
	srvCIDR, err := NewServer(Config{
		Store:             h.store,
		Auth:              h.auth,
		TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	})
	if err != nil {
		t.Fatalf("NewServer CIDR: %v", err)
	}

	makeReq := func(remoteAddr, xff, xri string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
		r.RemoteAddr = remoteAddr
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if xri != "" {
			r.Header.Set("X-Real-IP", xri)
		}
		return r
	}

	// Untrusted direct peer -> ignore XFF/XRI completely.
	if got := srvCIDR.clientIP(makeReq("203.0.113.5:9000", "1.2.3.4", "5.6.7.8")); got != "203.0.113.5" {
		t.Fatalf("untrusted peer: expected 203.0.113.5, got %q", got)
	}
	// Trusted peer with spoofed leftmost + real client + internal trusted proxy -> pick rightmost untrusted!
	if got := srvCIDR.clientIP(makeReq("10.1.2.3:9000", "1.2.3.4, 198.51.100.77, 10.9.8.7", "")); got != "198.51.100.77" {
		t.Fatalf("trusted peer XFF: expected rightmost untrusted 198.51.100.77, got %q", got)
	}
	// Trusted peer with IPv4-mapped IPv6 address -> still matches 10.0.0.0/8!
	if got := srvCIDR.clientIP(makeReq("[::ffff:10.1.2.3]:9000", "1.2.3.4, 198.51.100.88", "")); got != "198.51.100.88" {
		t.Fatalf("v4-mapped trusted peer: expected 198.51.100.88, got %q", got)
	}
	// Malformed entry stops walk -> falls back to peer IP instead of trusting anything left of garbage.
	if got := srvCIDR.clientIP(makeReq("10.1.2.3:9000", "198.51.100.77, not-an-ip, 10.9.8.7", "")); got != "10.1.2.3" {
		t.Fatalf("malformed XFF entry: expected fallback 10.1.2.3, got %q", got)
	}

	// 2. TrustProxyHeaders=true without CIDRs -> picks rightmost valid XFF (not spoofable leftmost).
	srvTrust, err := NewServer(Config{
		Store:             h.store,
		Auth:              h.auth,
		TrustProxyHeaders: true,
	})
	if err != nil {
		t.Fatalf("NewServer TrustProxy: %v", err)
	}
	if got := srvTrust.clientIP(makeReq("10.1.2.3:9000", "1.2.3.4, 198.51.100.42", "")); got != "198.51.100.42" {
		t.Fatalf("trustProxy rightmost XFF: expected 198.51.100.42, got %q", got)
	}
}

func TestServerOptionalTLSValidationAndHandshake(t *testing.T) {
	h := newTestHarness(t, nil)

	// Partial TLS config must fail validation cleanly.
	if _, err := NewServer(Config{Store: h.store, Auth: h.auth, TLSCertFile: "cert.pem"}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation when only TLSCertFile set, got %v", err)
	}
	if _, err := NewServer(Config{Store: h.store, Auth: h.auth, TLSKeyFile: "key.pem"}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation when only TLSKeyFile set, got %v", err)
	}

	// Generate self-signed cert+key for 127.0.0.1
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}), 0600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}), 0600)

	srv, err := NewServer(Config{
		Store:       h.store,
		Auth:        h.auth,
		TLSCertFile: certPath,
		TLSKeyFile:  keyPath,
	})
	if err != nil {
		t.Fatalf("NewServer TLS: %v", err)
	}
	if !srv.TLSEnabled() {
		t.Fatal("expected TLSEnabled() == true")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ServeListener(ctx, ln)
	}()
	defer func() {
		cancel()
		<-errCh
	}()

	pool := x509.NewCertPool()
	cert, _ := x509.ParseCertificate(derBytes)
	pool.AddCert(cert)

	// TLS 1.2+ succeeds.
	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
	resp, err := tlsClient.Get("https://" + ln.Addr().String() + "/v1/health")
	if err != nil {
		t.Fatalf("HTTPS GET /v1/health failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK over TLS, got %d", resp.StatusCode)
	}

	// TLS 1.1 MUST be rejected by MinVersion: tls.VersionTLS12.
	oldClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS11},
		},
	}
	if _, err := oldClient.Get("https://" + ln.Addr().String() + "/v1/health"); err == nil {
		t.Fatal("expected TLS 1.1 handshake to be rejected when MinVersion=TLS1.2")
	}
}

func TestServerManagementWorkspacesUsersAndAntiEscalation(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	ownerHash, _ := h.auth.HashPassword("owner-pass-1")
	adminHash, _ := h.auth.HashPassword("admin-pass-1")
	viewerHash, _ := h.auth.HashPassword("viewer-pass-1")

	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_owner", Username: "gowner", PasswordHash: ownerHash, SystemRole: domain.RoleOwner})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_admin", Username: "gadmin", PasswordHash: adminHash, SystemRole: domain.RoleAdmin})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_viewer", Username: "gviewer", PasswordHash: viewerHash, SystemRole: domain.RoleViewer})
	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_existing", Slug: "existing", Name: "Existing"})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_existing", UserID: "usr_admin", EnvName: "*", Role: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_existing", UserID: "usr_viewer", EnvName: "dev", Role: domain.RoleViewer})

	ownerJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_owner", Username: "gowner"})
	adminJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_admin", Username: "gadmin"})
	viewerJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_viewer", Username: "gviewer"})

	// Create PAT for admin -> PAT must be blocked from global user/workspace admin endpoints!
	patRec := doReq(t, h.srv, http.MethodPost, "/v1/tokens", adminJWT, map[string]interface{}{
		"workspace_id": "ws_existing",
		"name":         "admin-pat",
		"env_roles":    map[string]string{"*": domain.RoleAdmin},
	})
	if patRec.Code != http.StatusCreated {
		t.Fatalf("create admin PAT: %d %s", patRec.Code, patRec.Body.String())
	}
	var patOut struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(patRec.Body.Bytes(), &patOut)
	adminPAT := patOut.Token

	for _, tc := range []struct {
		method string
		path   string
		token  string
		body   interface{}
	}{
		{http.MethodGet, "/v1/users", viewerJWT, nil},
		{http.MethodGet, "/v1/users", adminPAT, nil},
		{http.MethodPost, "/v1/users", viewerJWT, map[string]string{"username": "u1", "password": "p1"}},
		{http.MethodPost, "/v1/users", adminPAT, map[string]string{"username": "u1", "password": "p1"}},
		{http.MethodPatch, "/v1/users/usr_viewer", adminPAT, map[string]bool{"disabled": true}},
		{http.MethodPost, "/v1/workspaces", viewerJWT, map[string]string{"slug": "new-ws"}},
		{http.MethodPost, "/v1/workspaces", adminPAT, map[string]string{"slug": "new-ws"}},
	} {
		rec := doReq(t, h.srv, tc.method, tc.path, tc.token, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with restricted token: expected 403, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Workspace creation: invalid slugs rejected (400), valid succeeds (201, no wrapped_dek), duplicate 409.
	for _, badSlug := range []string{"", "UpperCase", "-leading-dash", "has space"} {
		rec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces", adminJWT, map[string]string{"slug": badSlug})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad slug %q: expected 400, got %d", badSlug, rec.Code)
		}
	}
	wsCreate := doReq(t, h.srv, http.MethodPost, "/v1/workspaces", adminJWT, map[string]string{"slug": "team-alpha", "name": "Team Alpha"})
	if wsCreate.Code != http.StatusCreated {
		t.Fatalf("POST /v1/workspaces: expected 201, got %d (%s)", wsCreate.Code, wsCreate.Body.String())
	}
	if strings.Contains(wsCreate.Body.String(), "wrapped_dek") {
		t.Fatal("POST /v1/workspaces response leaked wrapped_dek")
	}
	if dup := doReq(t, h.srv, http.MethodPost, "/v1/workspaces", adminJWT, map[string]string{"slug": "team-alpha"}); dup.Code != http.StatusConflict {
		t.Fatalf("duplicate workspace slug: expected 409, got %d", dup.Code)
	}

	// GET /v1/workspaces scoping: global admin sees all (2), viewer sees existing (1), PAT sees bound workspace only (1).
	for _, tc := range []struct {
		name      string
		tok       string
		wantCount int
	}{
		{"global_admin", adminJWT, 2},
		{"viewer", viewerJWT, 1},
		{"pat_scoped", adminPAT, 1},
	} {
		rec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces", tc.tok, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/workspaces (%s): %d %s", tc.name, rec.Code, rec.Body.String())
		}
		var out struct {
			Workspaces []WorkspaceSummary `json:"workspaces"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if len(out.Workspaces) != tc.wantCount {
			t.Fatalf("GET /v1/workspaces (%s): got %d, want %d", tc.name, len(out.Workspaces), tc.wantCount)
		}
	}

	// User creation anti-escalation & validation
	if rec := doReq(t, h.srv, http.MethodPost, "/v1/users", adminJWT, map[string]string{"username": "bad user!", "password": "pw"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad username: expected 400, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPost, "/v1/users", adminJWT, map[string]string{"username": "newowner", "password": "pw", "system_role": domain.RoleOwner}); rec.Code != http.StatusForbidden {
		t.Fatalf("global admin creating owner: expected 403, got %d", rec.Code)
	}

	uCreate := doReq(t, h.srv, http.MethodPost, "/v1/users", adminJWT, map[string]string{
		"username": "new.dev_1", "email": "dev1@example.com", "password": "DevPassword!1", "system_role": domain.RoleEditor,
	})
	if uCreate.Code != http.StatusCreated {
		t.Fatalf("POST /v1/users: expected 201, got %d (%s)", uCreate.Code, uCreate.Body.String())
	}
	if strings.Contains(uCreate.Body.String(), "password_hash") || strings.Contains(uCreate.Body.String(), "argon2id") {
		t.Fatal("POST /v1/users response leaked password hash")
	}
	var createdUser UserSummary
	_ = json.Unmarshal(uCreate.Body.Bytes(), &createdUser)

	// New user can log in immediately
	if rec := doReq(t, h.srv, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": "new.dev_1", "password": "DevPassword!1"}); rec.Code != http.StatusOK {
		t.Fatalf("new user login failed: %d %s", rec.Code, rec.Body.String())
	}

	// PATCH /v1/users/{id}: self-disable blocked, higher role blocked, equal/lower role disable/enable works
	if rec := doReq(t, h.srv, http.MethodPatch, "/v1/users/usr_admin", adminJWT, map[string]bool{"disabled": true}); rec.Code != http.StatusBadRequest {
		t.Fatalf("self-disable: expected 400, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPatch, "/v1/users/usr_owner", adminJWT, map[string]bool{"disabled": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin disabling owner: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPatch, "/v1/users/"+createdUser.ID, adminJWT, map[string]bool{"disabled": true}); rec.Code != http.StatusOK {
		t.Fatalf("admin disabling new user: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h.srv, http.MethodPost, "/v1/auth/login", "", map[string]string{"username": "new.dev_1", "password": "DevPassword!1"}); rec.Code != http.StatusForbidden {
		t.Fatalf("disabled user login: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPatch, "/v1/users/"+createdUser.ID, ownerJWT, map[string]bool{"disabled": false}); rec.Code != http.StatusOK {
		t.Fatalf("owner re-enabling user: expected 200, got %d", rec.Code)
	}

	// GET /v1/users contains no password hashes
	listUsers := doReq(t, h.srv, http.MethodGet, "/v1/users", ownerJWT, nil)
	if listUsers.Code != http.StatusOK || strings.Contains(listUsers.Body.String(), "argon2id") {
		t.Fatalf("GET /v1/users invalid: %d %s", listUsers.Code, listUsers.Body.String())
	}
}

func TestServerManagementMembershipsAndLastOwnerGuard(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_mem", Slug: "mem", Name: "Mem"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_own1", Username: "own1", SystemRole: domain.RoleViewer})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_own2", Username: "own2", SystemRole: domain.RoleViewer})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_adm", Username: "adm", SystemRole: domain.RoleViewer})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_devadm", Username: "devadm", SystemRole: domain.RoleViewer})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_target", Username: "target", SystemRole: domain.RoleViewer})

	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_mem", UserID: "u_own1", EnvName: "*", Role: domain.RoleOwner})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_mem", UserID: "u_adm", EnvName: "*", Role: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_mem", UserID: "u_devadm", EnvName: "dev", Role: domain.RoleAdmin})

	own1JWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "u_own1", Username: "own1"})
	admJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "u_adm", Username: "adm"})
	devAdmJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "u_devadm", Username: "devadm"})

	// Workspace admin CANNOT grant owner, CANNOT self-escalate to owner, CANNOT overwrite or delete owner!
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_mem/memberships", admJWT, map[string]string{
		"user": "target", "env_name": "*", "role": domain.RoleOwner,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin granting owner: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_mem/memberships", admJWT, map[string]string{
		"user": "u_adm", "env_name": "*", "role": domain.RoleOwner,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin self-escalating to owner: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_mem/memberships", admJWT, map[string]string{
		"user": "u_own1", "env_name": "dev", "role": domain.RoleViewer,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin modifying owner: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodDelete, "/v1/workspaces/ws_mem/memberships/u_own1/*", admJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("admin deleting owner: expected 403, got %d", rec.Code)
	}

	// dev-only admin can manage dev memberships, blocked from prod or "*"
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_mem/memberships", devAdmJWT, map[string]string{
		"user": "target", "env_name": "dev", "role": domain.RoleRunner,
	}); rec.Code != http.StatusOK {
		t.Fatalf("dev admin setting dev runner: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_mem/memberships", devAdmJWT, map[string]string{
		"user": "target", "env_name": "prod", "role": domain.RoleRunner,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("dev admin setting prod membership: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_mem/memberships", devAdmJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("dev admin listing workspace memberships: expected 403, got %d", rec.Code)
	}

	// Last owner protection on both PUT downgrade and DELETE
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_mem/memberships", own1JWT, map[string]string{
		"user": "u_own1", "env_name": "*", "role": domain.RoleAdmin,
	}); rec.Code != http.StatusConflict {
		t.Fatalf("downgrading last owner: expected 409, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h.srv, http.MethodDelete, "/v1/workspaces/ws_mem/memberships/u_own1/*", own1JWT, nil); rec.Code != http.StatusConflict {
		t.Fatalf("deleting last owner: expected 409, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Add second "*" owner, then first owner CAN be deleted cleanly.
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_mem/memberships", own1JWT, map[string]string{
		"user": "own2", "env_name": "*", "role": domain.RoleOwner,
	}); rec.Code != http.StatusOK {
		t.Fatalf("adding second owner: expected 200, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodDelete, "/v1/workspaces/ws_mem/memberships/u_own1/*", own1JWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("deleting first owner when second exists: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Unknown user -> 404
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_mem/memberships", admJWT, map[string]string{
		"user": "does-not-exist", "env_name": "dev", "role": domain.RoleViewer,
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown target user: expected 404, got %d", rec.Code)
	}
}

func TestServerManagementCollectionsConnectionsAndRunE2E(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_cc", Slug: "cc", Name: "CC"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_adm", Username: "adm", SystemRole: domain.RoleAdmin})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_star_ed", Username: "stared", SystemRole: domain.RoleViewer})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_dev_ed", Username: "deved", SystemRole: domain.RoleViewer})

	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_cc", UserID: "u_adm", EnvName: "*", Role: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_cc", UserID: "u_star_ed", EnvName: "*", Role: domain.RoleEditor})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_cc", UserID: "u_dev_ed", EnvName: "dev", Role: domain.RoleEditor})

	admJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "u_adm", Username: "adm"})
	starEdJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "u_star_ed", Username: "stared"})
	devEdJWT, _, _ := h.auth.IssueSessionToken(domain.User{ID: "u_dev_ed", Username: "deved"})

	// 1. dev-only editor CANNOT write or delete shared collections or connections (403)
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_cc/collections/openai/chat", devEdJWT, domain.RequestData{
		Method: "POST", URL: "https://api.openai.com/v1/chat/completions",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("dev-only editor PUT collection: expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_cc/connections/openai", devEdJWT, domain.ConnectionProfile{
		Name: "openai", BaseURL: "https://api.openai.com",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("dev-only editor PUT connection: expected 403, got %d", rec.Code)
	}

	// 2. Collection validation rejections (literal secrets, invalid duration/assert/method)
	for _, tc := range []struct {
		name string
		rd   domain.RequestData
	}{
		{"literal_bearer", domain.RequestData{Method: "GET", URL: "https://api.example.com", BearerToken: "sk-live-123"}},
		{"literal_header", domain.RequestData{Method: "GET", URL: "https://api.example.com", Headers: map[string]string{"Authorization": "Bearer sk-123"}}},
		{"literal_query_secret", domain.RequestData{Method: "GET", URL: "https://api.example.com?api_key=literal-secret"}},
		{"literal_json_password", domain.RequestData{Method: "POST", URL: "https://api.example.com", Body: `{"password":"raw"}`}},
		{"bad_timeout", domain.RequestData{Method: "GET", URL: "https://api.example.com", TimeoutStr: "not-a-dur"}},
		{"bad_assert", domain.RequestData{Method: "GET", URL: "https://api.example.com", Assert: []string{"bogus_lhs==200"}}},
		{"bad_method", domain.RequestData{Method: "GET!", URL: "https://api.example.com"}},
	} {
		rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_cc/collections/openai/chat", starEdJWT, tc.rd)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("collection rejection %s: expected 400, got %d (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 3. Valid collection PUT, version conflict, GET (dev-only editor allowed via HasWorkspacePermission!)
	putCol := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_cc/collections/openai/chat", starEdJWT, domain.RequestData{
		Method:      "POST",
		URL:         "https://api.openai.com/v1/chat/completions",
		BearerToken: "{{OPENAI_API_KEY}}",
		Headers:     map[string]string{"Content-Type": "application/json"},
		Body:        `{"model":"gpt-4o"}`,
		TimeoutStr:  "15s",
		Assert:      []string{"status==200"},
	})
	if putCol.Code != http.StatusOK {
		t.Fatalf("PUT collection: expected 200, got %d (%s)", putCol.Code, putCol.Body.String())
	}
	var savedCol domain.RequestData
	_ = json.Unmarshal(putCol.Body.Bytes(), &savedCol)
	if savedCol.Version != 1 || savedCol.UpdatedBy != "u_star_ed" {
		t.Fatalf("unexpected saved collection metadata: %+v", savedCol)
	}
	if confCol := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_cc/collections/openai/chat", starEdJWT, domain.RequestData{
		Method: "POST", URL: "https://api.openai.com/v1/chat/completions", Version: 99,
	}); confCol.Code != http.StatusConflict {
		t.Fatalf("stale collection version: expected 409, got %d", confCol.Code)
	}
	if getCol := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_cc/collections/openai/chat", devEdJWT, nil); getCol.Code != http.StatusOK || !strings.Contains(getCol.Body.String(), "{{OPENAI_API_KEY}}") {
		t.Fatalf("dev-only editor GET collection failed: %d %s", getCol.Code, getCol.Body.String())
	}
	if listCols := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_cc/collections", devEdJWT, nil); listCols.Code != http.StatusOK {
		t.Fatalf("dev-only editor GET collections list failed: %d", listCols.Code)
	}

	// 4. Connection validation rejections + AllowLocalDev admin-only + ProxyURL sanitization
	for _, tc := range []struct {
		name string
		prof domain.ConnectionProfile
	}{
		{"name_mismatch", domain.ConnectionProfile{Name: "other", BaseURL: "https://api.openai.com"}},
		{"wildcard_origin", domain.ConnectionProfile{Name: "openai", BaseURL: "https://*.openai.com"}},
		{"bad_default_env", domain.ConnectionProfile{Name: "openai", BaseURL: "https://api.openai.com", DefaultEnv: "*"}},
		{"literal_header_secret", domain.ConnectionProfile{Name: "openai", BaseURL: "https://api.openai.com", Headers: map[string]string{"X-Api-Key": "secret123"}}},
		{"proxy_userinfo", domain.ConnectionProfile{Name: "openai", BaseURL: "https://api.openai.com", ProxyURL: "http://user:pass@proxy.internal:8080"}},
		{"local_cacert_path", domain.ConnectionProfile{Name: "openai", BaseURL: "https://api.openai.com", TLS: &domain.TLSProfile{CACert: "/etc/ssl/ca.pem"}}},
		{"local_client_cert", domain.ConnectionProfile{Name: "openai", BaseURL: "https://api.openai.com", TLS: &domain.TLSProfile{ClientCert: "c.pem"}}},
		{"tls_insecure", domain.ConnectionProfile{Name: "openai", BaseURL: "https://api.openai.com", TLS: &domain.TLSProfile{Insecure: true}}},
	} {
		rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_cc/connections/openai", starEdJWT, tc.prof)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("connection rejection %s: expected 400, got %d (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}
	// AllowLocalDev restricted to "*" admin/owner
	if rec := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_cc/connections/openai", starEdJWT, domain.ConnectionProfile{
		Name: "openai", BaseURL: "https://api.openai.com", AllowLocalDev: true,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("editor setting AllowLocalDev: expected 403, got %d", rec.Code)
	}

	// Admin writes connection with AllowLocalDev & inline CACertPEM; GET works for dev-only editor.
	putConn := doReq(t, h.srv, http.MethodPut, "/v1/workspaces/ws_cc/connections/openai", admJWT, domain.ConnectionProfile{
		Name:          "openai",
		BaseURL:       "https://api.openai.com",
		DefaultEnv:    "dev",
		ProxyURL:      "http://proxy.internal:8080",
		AllowLocalDev: true,
		TLS:           &domain.TLSProfile{CACertPEM: []byte("-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----\n")},
	})
	if putConn.Code != http.StatusOK {
		t.Fatalf("admin PUT connection: expected 200, got %d (%s)", putConn.Code, putConn.Body.String())
	}
	if getConn := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_cc/connections/openai", devEdJWT, nil); getConn.Code != http.StatusOK {
		t.Fatalf("dev-only editor GET connection failed: %d", getConn.Code)
	}
	if listConns := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_cc/connections", devEdJWT, nil); listConns.Code != http.StatusOK {
		t.Fatalf("dev-only editor GET connections list failed: %d", listConns.Code)
	}

	// 5. Run via API, then DELETE collection & connection, then check synchronous audit trail!
	if runRec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_cc/run", devEdJWT, map[string]string{
		"collection_id": "openai", "request_id": "chat", "env_name": "dev",
	}); runRec.Code != http.StatusOK {
		t.Fatalf("POST /run after CRUD: expected 200, got %d (%s)", runRec.Code, runRec.Body.String())
	}
	if delCol := doReq(t, h.srv, http.MethodDelete, "/v1/workspaces/ws_cc/collections/openai/chat", starEdJWT, nil); delCol.Code != http.StatusOK {
		t.Fatalf("DELETE collection: expected 200, got %d", delCol.Code)
	}
	if delConn := doReq(t, h.srv, http.MethodDelete, "/v1/workspaces/ws_cc/connections/openai", starEdJWT, nil); delConn.Code != http.StatusOK {
		t.Fatalf("DELETE connection: expected 200, got %d", delConn.Code)
	}

	auditRec := doReq(t, h.srv, http.MethodGet, "/v1/workspaces/ws_cc/audit?limit=50", admJWT, nil)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("GET /audit: %d", auditRec.Code)
	}
	bodyStr := auditRec.Body.String()
	for _, wantAction := range []string{"collection.put", "collection.delete", "connection.put", "connection.delete", "run.execute"} {
		if !strings.Contains(bodyStr, wantAction) {
			t.Fatalf("expected audit action %q in audit log: %s", wantAction, bodyStr)
		}
	}
}

func TestServerRunAllAndAuthMe(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_ra", Slug: "acme", Name: "Acme"})
	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_other", Slug: "other", Name: "Other"})

	ciHash, _ := h.auth.HashPassword("ci-pass-123")
	vHash, _ := h.auth.HashPassword("viewer-pass-123")
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_ci", Username: "ci", PasswordHash: ciHash, SystemRole: domain.RoleViewer})
	_ = h.store.CreateUser(ctx, domain.User{ID: "u_view", Username: "bob", PasswordHash: vHash, SystemRole: domain.RoleViewer})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_ra", UserID: "u_ci", EnvName: "prod", Role: domain.RoleRunner})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_ra", UserID: "u_view", EnvName: "prod", Role: domain.RoleViewer})

	// Seed two unordered collections + one dependency where consumer sorts first alphabetically unless topological sort runs.
	_ = h.store.PutCollectionRequest(ctx, "ws_ra", "wf", "a_me", domain.RequestData{
		Method:      "GET",
		URL:         "https://api.example.com/me",
		BearerToken: "{{SESSION_TOK}}",
	})
	_ = h.store.PutCollectionRequest(ctx, "ws_ra", "wf", "z_login", domain.RequestData{
		Method:  "POST",
		URL:     "https://api.example.com/login",
		Capture: []string{"SESSION_TOK=.token"},
	})
	_ = h.store.PutCollectionRequest(ctx, "ws_ra", "other", "skip_me", domain.RequestData{
		Method: "GET",
		URL:    "https://api.example.com/skip",
	})

	ciLogin, err := h.auth.LoginPassword(ctx, "ci", "ci-pass-123")
	if err != nil {
		t.Fatalf("ci login: %v", err)
	}
	vLogin, err := h.auth.LoginPassword(ctx, "bob", "viewer-pass-123")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}

	// 1. GET /v1/auth/me exposes only caller's accessible workspaces/envs and never password_hash.
	meRec := doReq(t, h.srv, http.MethodGet, "/v1/auth/me", ciLogin.AccessToken, nil)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/auth/me: %d %s", meRec.Code, meRec.Body.String())
	}
	meBody := meRec.Body.String()
	if strings.Contains(meBody, "password_hash") || strings.Contains(meBody, "ws_other") {
		t.Fatalf("GET /v1/auth/me leaked secret or inaccessible workspace: %s", meBody)
	}
	if !strings.Contains(meBody, `"ws_ra"`) || !strings.Contains(meBody, `"prod"`) {
		t.Fatalf("GET /v1/auth/me missing workspace/env info: %s", meBody)
	}

	// 2. Viewer and runner+mutator denied on POST /run-all.
	if rec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/acme/run-all", vLogin.AccessToken, map[string]interface{}{
		"prefix": "wf/", "env_name": "prod",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /run-all expected 403, got %d", rec.Code)
	}
	if rec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/acme/run-all", ciLogin.AccessToken, map[string]interface{}{
		"prefix": "wf/", "env_name": "prod", "url": "https://evil.example",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("runner mutator POST /run-all expected 403, got %d", rec.Code)
	}

	// 3. Valid runner POST /run-all runs z_login before a_me (capture topological order), stops on fail_fast HTTP 404.
	var execOrder []string
	h.runner.runFn = func(_ context.Context, _ domain.SecurityPolicy, req domain.RunRequest) (*domain.RunResult, error) {
		execOrder = append(execOrder, req.CollectionID+"/"+req.RequestID)
		if req.RequestID == "a_me" {
			return &domain.RunResult{
				StatusCode: 502,
				Status:     "502 Bad Gateway",
				Metrics:    domain.ExecutionMetrics{DurationMs: 7, TTFBMs: 6},
			}, nil
		}
		return &domain.RunResult{
			StatusCode: 200,
			Status:     "200 OK",
			Metrics:    domain.ExecutionMetrics{DurationMs: 5, TTFBMs: 4},
		}, nil
	}

	batchRec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/acme/run-all", ciLogin.AccessToken, map[string]interface{}{
		"prefix": "wf/", "env_name": "prod", "fail_fast": true,
	})
	if batchRec.Code != http.StatusOK {
		t.Fatalf("POST /run-all: expected 200, got %d (%s)", batchRec.Code, batchRec.Body.String())
	}
	var batch domain.RunAllResult
	if err := json.Unmarshal(batchRec.Body.Bytes(), &batch); err != nil {
		t.Fatalf("decode RunAllResult: %v", err)
	}
	if len(execOrder) != 2 || execOrder[0] != "wf/z_login" || execOrder[1] != "wf/a_me" {
		t.Fatalf("expected topological order [wf/z_login, wf/a_me], got %v", execOrder)
	}
	if batch.Total != 2 || batch.Passed != 1 || batch.Failed != 1 || !batch.StoppedOnFailure {
		t.Fatalf("unexpected RunAllResult counts: %+v", batch)
	}
}

func TestServerEmbeddedWebUIAndSecurityHeaders(t *testing.T) {
	h := newTestHarness(t, nil)

	// 1. HTML, CSS, and JS assets serve with strict CSP + nosniff + frame-ancestors 'none'.
	for _, tc := range []struct {
		path string
		want string
		ct   string
	}{
		{"/", "<title>Httli Workbench", "text/html"},
		{"/ui/", "<script src=\"/ui/app.js\">", "text/html"},
		{"/ui/app.css", "--amber:", "text/css"},
		{"/ui/app.js", "env_names_by_workspace", "javascript"},
	} {
		rec := doReq(t, h.srv, http.MethodGet, tc.path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got %d (%s)", tc.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("GET %s missing expected content %q", tc.path, tc.want)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.ct) {
			t.Fatalf("GET %s Content-Type = %q", tc.path, rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("GET %s missing strict CSP: %q", tc.path, rec.Header().Get("Content-Security-Policy"))
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("GET %s missing frame/nosniff headers", tc.path)
		}
	}

	// 2. Client JS must not use unsafe innerHTML or request secret ?reveal=true.
	jsRec := doReq(t, h.srv, http.MethodGet, "/ui/app.js", "", nil)
	if strings.Contains(jsRec.Body.String(), "innerHTML") || strings.Contains(jsRec.Body.String(), "reveal=true") {
		t.Fatal("embedded UI script must never use innerHTML or reveal=true")
	}

	// 3. Non-GET/HEAD requests rejected cleanly.
	if rec := doReq(t, h.srv, http.MethodPost, "/", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /: expected 405, got %d", rec.Code)
	}

	// 4. Health reports ui_enabled=true by default.
	healthRec := doReq(t, h.srv, http.MethodGet, "/v1/health", "", nil)
	if !strings.Contains(healthRec.Body.String(), `"ui_enabled":true`) {
		t.Fatalf("expected ui_enabled:true on /v1/health, got %s", healthRec.Body.String())
	}

	// 5. DisableWebUI=true disables UI routes and reports ui_enabled=false.
	noUISrv, err := NewServer(Config{
		Store:        h.store,
		Auth:         h.auth,
		Runner:       h.runner,
		Scrubber:     h.scrubber,
		DisableWebUI: true,
	})
	if err != nil {
		t.Fatalf("NewServer DisableWebUI: %v", err)
	}
	if rec := doReq(t, noUISrv, http.MethodGet, "/", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when DisableWebUI=true, got %d", rec.Code)
	}
	if rec := doReq(t, noUISrv, http.MethodGet, "/v1/health", "", nil); !strings.Contains(rec.Body.String(), `"ui_enabled":false`) {
		t.Fatalf("expected ui_enabled:false when DisableWebUI=true, got %s", rec.Body.String())
	}
}
