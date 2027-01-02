package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/auth"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/mcp"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/server"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/store"
	"github.com/I-invincib1e/httli/internal/workspace"
)

func TestCollectionRunner_BoltStoreAndServer_RunAndStream(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "httli.db")
	auditPath := filepath.Join(tmp, "audit.jsonl")

	rawKey, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := store.ParseMasterKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := store.NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := store.NewAuditLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	st, err := store.NewBoltStore(dbPath, vault, audit)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	signingKey, err := vault.DeriveSubkey("test-jwt-signing")
	if err != nil {
		t.Fatal(err)
	}
	authSvc, err := auth.NewService(auth.Config{Store: st, SigningKey: signingKey})
	if err != nil {
		t.Fatal(err)
	}

	ws := domain.Workspace{ID: "ws-team", Slug: "team", Name: "Team WS"}
	if err := st.CreateWorkspace(ctx, ws); err != nil {
		t.Fatal(err)
	}

	pwHash, err := authSvc.HashPassword("StrongPass!123")
	if err != nil {
		t.Fatal(err)
	}
	user := domain.User{
		ID:           "usr-dev",
		Username:     "alice",
		Email:        "alice@example.com",
		PasswordHash: pwHash,
		SystemRole:   domain.RoleEditor,
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEnvMembership(ctx, domain.EnvMembership{
		WorkspaceID: ws.ID,
		UserID:      user.ID,
		EnvName:     "prod",
		Role:        domain.RoleRunner,
	}); err != nil {
		t.Fatal(err)
	}

	secretVal := "sk-live-bolt-secret-999"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secretVal {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/echo" && r.URL.Query().Get("filter") != "a&b" {
			t.Errorf("unexpected query %q", r.URL.RawQuery)
		}
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"echo\":\""+secretVal+"\"}\n\ndata: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"leaked":"`+secretVal+`","b64":"`+base64.StdEncoding.EncodeToString([]byte(secretVal))+`","ok":true}`)
	}))
	defer upstream.Close()

	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: ws.ID,
		EnvName:     "prod",
		Scope:       domain.ScopeShared,
		Key:         "API_TOKEN",
		IsSecret:    true,
		PlainValue:  secretVal,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: ws.ID, EnvName: "prod", Scope: domain.ScopeShared,
		Key: "FILTER", PlainValue: "a&b",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "api", "echo", domain.RequestData{
		Query:       []string{"filter={{FILTER}}"},
		Method:      "GET",
		URL:         upstream.URL + "/echo",
		BearerToken: "{{API_TOKEN}}",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "api", "stream", domain.RequestData{
		Method:      "GET",
		URL:         upstream.URL + "/stream",
		BearerToken: "{{API_TOKEN}}",
		Stream:      true,
	}); err != nil {
		t.Fatal(err)
	}

	runner, err := NewCollectionRunner(RunnerConfig{Store: st})
	if err != nil {
		t.Fatal(err)
	}

	// Note: In production strict mode blocks loopback; allow TestServer loopback ONLY in explicit strict check
	// Wait: hardBlockedPrefixes still blocks 127.0.0.1 in SSRFModeStrict, so test that SSRFModeStrict blocks loopback
	// and verify execution when runner runs against non-loopback or test policy.
	srv, err := server.NewServer(server.Config{
		Store:  st,
		Auth:   authSvc,
		Runner: runner,
		BasePolicy: domain.SecurityPolicy{
			Mode: domain.ModeServer,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	jwtTok, _, err := authSvc.IssueSessionToken(user)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Runner in server strict mode blocks SSRF loopback dial
	reqSSRF := httptest.NewRequest(http.MethodPost, "/v1/workspaces/"+ws.ID+"/run",
		strings.NewReader(`{"collection_id":"api","request_id":"echo","env_name":"prod"}`))
	reqSSRF.Header.Set("Authorization", "Bearer "+jwtTok)
	recSSRF := httptest.NewRecorder()
	srv.ServeHTTP(recSSRF, reqSSRF)
	if recSSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 SSRF block for loopback upstream in server mode, got %d: %s", recSSRF.Code, recSSRF.Body.String())
	}

	// 2. Direct CollectionRunner with CLI/non-strict loopback verifies secret decryption & scrubbing for both buffered and SSE stream
	devPolicy := domain.SecurityPolicy{
		Mode:                    domain.ModeCLI,
		Role:                    domain.RoleRunner,
		AllowPrivilegedMutators: false,
		SSRFMode:                domain.SSRFModeOff,
		MaxBufferedBodyBytes:    4096,
	}
	res, err := runner.RunCollectionRequest(ctx, devPolicy, domain.RunRequest{
		WorkspaceID:  ws.ID,
		CollectionID: "api",
		RequestID:    "echo",
		EnvName:      "prod",
		UserID:       user.ID,
	})
	if err != nil {
		t.Fatalf("RunCollectionRequest failed: %v", err)
	}
	if res.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	bodyStr := string(res.Body)
	if strings.Contains(bodyStr, secretVal) || strings.Contains(bodyStr, base64.StdEncoding.EncodeToString([]byte(secretVal))) {
		t.Fatalf("RunCollectionRequest leaked secret: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "[REDACTED]") || !strings.Contains(bodyStr, `"ok":true`) {
		t.Fatalf("unexpected scrubbed body: %s", bodyStr)
	}

	var streamedChunks []domain.StreamChunk
	streamRes, err := runner.StreamCollectionRequest(ctx, devPolicy, domain.RunRequest{
		WorkspaceID:  ws.ID,
		CollectionID: "api",
		RequestID:    "stream",
		EnvName:      "prod",
		UserID:       user.ID,
	}, func(ch domain.StreamChunk) error {
		streamedChunks = append(streamedChunks, ch)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamCollectionRequest failed: %v", err)
	}
	if streamRes.Metrics.Events != 2 {
		t.Fatalf("expected 2 SSE events, got %d", streamRes.Metrics.Events)
	}
	for _, ch := range streamedChunks {
		if bytes.Contains(ch.Data, []byte(secretVal)) {
			t.Fatalf("stream chunk leaked secret: %q", string(ch.Data))
		}
	}
}

func TestLocalStoreAndMCPServer_Integration(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "proj")
	httliDir := filepath.Join(work, ".httli")
	home := filepath.Join(root, "home")
	for _, d := range []string{httliDir, home} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	if err := os.WriteFile(filepath.Join(httliDir, "collections.json"), []byte(`{
  "requests": {
    "users/me": {
      "method": "GET",
      "url": "https://127.0.0.1:9999/me",
      "bearer_token": "{{API_TOKEN}}",
      "connection": "api"
    },
    "users/ssrf": {
      "method": "GET",
      "url": "https://127.0.0.1:9999/me"
    }
  }
}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(httliDir, "connections.json"), []byte(`{
  "connections": {
    "api": {
      "name": "api",
      "base_url": "https://api.example.com",
      "auth": {"type": "bearer", "token_ref": "API_TOKEN"}
    }
  }
}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte("API_TOKEN=mcp-super-secret-xyz\n"), 0600); err != nil {
		t.Fatal(err)
	}

	ws, err := workspace.Resolve(workspace.ResolveOptions{WorkspaceFlag: work, HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	localStore, err := NewLocalStore(LocalStoreOptions{
		Workspace:       ws,
		DefaultEnv:      "default",
		AllowProcessEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	runner, err := NewCollectionRunner(RunnerConfig{Store: localStore})
	if err != nil {
		t.Fatal(err)
	}
	scrubber := redact.NewScrubber(localStore)
	mcpSrv := mcp.NewServer(localStore, runner, scrubber, mcp.Options{
		WorkspaceID: ws.ID,
		DefaultEnv:  "default",
	})

	reqPayload := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_collections","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_connections","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_request","arguments":{"collection_id":"users","request_id":"me"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_request","arguments":{"collection_id":"users","request_id":"ssrf"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := mcpSrv.Serve(context.Background(), strings.NewReader(reqPayload), &out); err != nil {
		t.Fatalf("mcp Serve error: %v", err)
	}
	if strings.Contains(out.String(), "mcp-super-secret-xyz") {
		t.Fatalf("MCP output leaked secret:\n%s", out.String())
	}

	scanner := bufio.NewScanner(&out)
	var lines []string
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC lines, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], `\"request_id\":\"me\"`) || !strings.Contains(lines[2], `\"name\":\"api\"`) {
		t.Fatalf("unexpected MCP responses: %v", lines)
	}
	// id=4 enforces origin lock for runner role
	if !strings.Contains(lines[3], "origin_lock") {
		t.Fatalf("expected origin_lock block on mismatched connection run_request, got: %s", lines[3])
	}
	// id=5 enforces strict SSRF dial block on loopback in strict MCP mode
	if !strings.Contains(lines[4], "SSRF") && !strings.Contains(lines[4], "hard-blocked") {
		t.Fatalf("expected SSRF block on loopback run_request, got: %s", lines[4])
	}
}

func TestExecuteCLIRequest_ConnectionAtSyntaxAnd401Refresh(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	httliDir := filepath.Join(work, ".httli")
	home := filepath.Join(root, "home")
	for _, d := range []string{httliDir, home} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HTTLI_HOME", "")

	var tokenCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			n := tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"fresh-tok-`+string(rune('0'+n))+`","expires_in":3600}`)
		case "/v1/items":
			if r.Header.Get("Authorization") != "Bearer fresh-tok-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"items":["ok"],"echo":"fresh-tok-1"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cf := &domain.ConnectionsFile{
		Connections: map[string]domain.ConnectionProfile{
			"api": {
				Name:    "api",
				BaseURL: srv.URL,
				Auth: &domain.AuthProfile{
					Type:            "oauth2_cc",
					TokenURL:        srv.URL + "/oauth/token",
					ClientIDRef:     "CID",
					ClientSecretRef: "CSEC",
					RefreshOn401:    true,
					AllowHTTPAuth:   true,
				},
				AllowLocalDev: true,
			},
		},
	}
	_ = u
	if err := conn.SaveConnectionsFile(filepath.Join(httliDir, "connections.json"), cf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte("CID=my-id\nCSEC=my-super-client-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}

	ws, err := workspace.Resolve(workspace.ResolveOptions{WorkspaceFlag: work, HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	policy := DefaultCLISecurityPolicy(domain.RoleOwner)
	scope := runtime.NewEnvScope(policy, runtime.WithEnvWorkDir(work))
	if err := scope.LoadDotEnv(""); err != nil {
		t.Fatal(err)
	}
	rtCtx := runtime.NewContext(
		runtime.WithStdout(&stdout),
		runtime.WithStderr(&stderr),
		runtime.WithEnv(scope),
		runtime.WithPolicy(policy),
		runtime.WithWorkspaceID(ws.ID),
		runtime.WithWorkDir(work),
	)

	cfg := &config.Config{
		Method:    "GET",
		URL:       "@api/v1/items",
		NoHistory: true,
		Timeout:   5 * time.Second,
	}
	outcome, err := ExecuteCLIRequest(context.Background(), rtCtx, cfg, CLIExecuteOptions{Workspace: ws})
	if err != nil {
		t.Fatalf("ExecuteCLIRequest failed: %v\nstderr=%s", err, stderr.String())
	}
	if outcome.ExitCode != 0 || outcome.Resp == nil || outcome.Resp.StatusCode != 200 {
		t.Fatalf("unexpected outcome: %+v stderr=%s", outcome, stderr.String())
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected 1 oauth token call, got %d", tokenCalls.Load())
	}
	if !strings.Contains(stderr.String(), "[conn: api (default) -> "+srv.URL+"]") {
		t.Fatalf("expected origin log in stderr, got: %s", stderr.String())
	}
	if strings.Contains(stdout.String(), "fresh-tok-1") || strings.Contains(stdout.String(), "my-super-client-secret") {
		t.Fatalf("stdout leaked secret/token:\n%s", stdout.String())
	}
}

var _ netip.Prefix

func TestCollectionRunner_HardeningRegressions(t *testing.T) {
	tmp := t.TempDir()
	rawKey, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := store.ParseMasterKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := store.NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.NewBoltStore(filepath.Join(tmp, "httli.db"), vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var oauthCalls, apiUnauthCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			oauthCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"preauth-tok-1","refresh_token":"ref-secret-1","expires_in":3600}`)
		case "/v1/data":
			if r.Header.Get("Authorization") != "Bearer preauth-tok-1" {
				apiUnauthCalls.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"refresh":"ref-secret-1","ok":true}`)
		case "/v1/stream-split":
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: prefix-sk-split-\n\n")
			if fl != nil {
				fl.Flush()
			}
			_, _ = io.WriteString(w, "data: secret-777-end\n\n")
			if fl != nil {
				fl.Flush()
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	ws := domain.Workspace{ID: "ws_hard", Slug: "hard", Name: "Hardened"}
	if err := st.CreateWorkspace(ctx, ws); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []domain.EnvVarRecord{
		{WorkspaceID: ws.ID, EnvName: "dev", Scope: domain.ScopeShared, Key: "CID", IsSecret: false, PlainValue: "cid"},
		{WorkspaceID: ws.ID, EnvName: "dev", Scope: domain.ScopeShared, Key: "CSEC", IsSecret: true, PlainValue: "csec"},
		{WorkspaceID: ws.ID, EnvName: "dev", Scope: domain.ScopeShared, Key: "SPLIT_SEC", IsSecret: true, PlainValue: "sk-split-secret-777"},
		{WorkspaceID: ws.ID, EnvName: "dev", Scope: domain.ScopeShared, Key: "UNUSED_ADMIN", IsSecret: true, AdminOnly: true, PlainValue: "unused-adm-secret"},
	} {
		if err := st.PutEnvVar(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	if err := st.PutConnection(ctx, ws.ID, domain.ConnectionProfile{
		Name:    "oauth-api",
		BaseURL: srv.URL,
		Timeout: "15s",
		Auth: &domain.AuthProfile{
			Type:            "oauth2_cc",
			TokenURL:        srv.URL + "/oauth/token",
			ClientIDRef:     "CID",
			ClientSecretRef: "CSEC",
			RefreshOn401:    true,
			AllowHTTPAuth:   true,
		},
		TLS:           &domain.TLSProfile{Insecure: false},
		AllowedHosts:  strings.TrimPrefix(srv.URL, "http://"),
		AllowLocalDev: true,
	}); err != nil {
		t.Fatal(err)
	}
	insecureSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer insecureSrv.Close()

	if err := st.PutConnection(ctx, ws.ID, domain.ConnectionProfile{
		Name:    "insecure-tls",
		BaseURL: insecureSrv.URL,
		Auth: &domain.AuthProfile{
			Type:          "bearer",
			TokenRef:      "SPLIT_SEC",
			AllowHTTPAuth: true,
		},
		TLS:           &domain.TLSProfile{Insecure: true},
		AllowLocalDev: true,
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.PutCollectionRequest(ctx, ws.ID, "api", "data", domain.RequestData{
		Method:     "GET",
		URL:        srv.URL + "/v1/data",
		Connection: "oauth-api",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "api", "split", domain.RequestData{
		Method:     "GET",
		URL:        srv.URL + "/v1/stream-split",
		Headers:    map[string]string{"X-Tag": "{{SPLIT_SEC}}"},
		Stream:     true,
		TimeoutStr: "0s",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "api", "bad-tls", domain.RequestData{
		Method:     "GET",
		URL:        insecureSrv.URL + "/v1/data",
		Connection: "insecure-tls",
	}); err != nil {
		t.Fatal(err)
	}

	runner, err := NewCollectionRunner(RunnerConfig{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	policy := domain.SecurityPolicy{
		Mode:            domain.ModeCLI,
		Role:            domain.RoleRunner,
		SSRFMode:        domain.SSRFModeOff,
		AllowLocalFiles: true,
	}

	// 1. Pre-auth succeeds on cold start without an initial 401 and scrubs RefreshToken
	res, err := runner.RunCollectionRequest(ctx, policy, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "api", RequestID: "data", EnvName: "dev", UserID: "u1",
	})
	if err != nil {
		t.Fatalf("RunCollectionRequest failed: %v", err)
	}
	if oauthCalls.Load() != 1 || apiUnauthCalls.Load() != 0 {
		t.Fatalf("expected 1 oauth pre-auth and 0 unauthenticated /v1/data calls; got oauth=%d unauth=%d",
			oauthCalls.Load(), apiUnauthCalls.Load())
	}
	if strings.Contains(string(res.Body), "ref-secret-1") {
		t.Fatalf("response body leaked refresh_token: %s", string(res.Body))
	}

	// 2. Cross-chunk split secret in StreamCollectionRequest never leaks
	var streamOut strings.Builder
	_, err = runner.StreamCollectionRequest(ctx, policy, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "api", RequestID: "split", EnvName: "dev", UserID: "u1",
	}, func(ch domain.StreamChunk) error {
		if len(ch.Data) > 0 {
			streamOut.Write(ch.Data)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamCollectionRequest failed: %v", err)
	}
	if strings.Contains(streamOut.String(), "sk-split-secret-777") {
		t.Fatalf("cross-chunk secret leaked across SSE chunks: %s", streamOut.String())
	}

	// 3. Connection prof.TLS.Insecure blocked by ValidateProfileTLS for runner on secret-bearing request
	_, err = runner.RunCollectionRequest(ctx, domain.SecurityPolicy{
		Mode:             domain.ModeServer,
		Role:             domain.RoleRunner,
		AllowInsecureTLS: true,
		SSRFMode:         domain.SSRFModeOff,
	}, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "api", RequestID: "bad-tls", EnvName: "dev", UserID: "u1",
	})
	if err == nil || !strings.Contains(err.Error(), "insecure TLS") {
		t.Fatalf("expected ValidateProfileTLS error for runner secret-bearing insecure profile, got: %v", err)
	}

	// 4. Verify clampNonCLITimeout clamps "0s" and huge timeouts in server/MCP modes
	if got := clampNonCLITimeout(domain.SecurityPolicy{Mode: domain.ModeServer}, 0); got != 30*time.Second {
		t.Fatalf("expected 30s server clamp for 0s timeout, got %v", got)
	}
	if got := clampNonCLITimeout(domain.SecurityPolicy{Mode: domain.ModeMCP}, 24*time.Hour); got != maxNonCLITimeout {
		t.Fatalf("expected %v clamp in MCP mode, got %v", maxNonCLITimeout, got)
	}

	// 5. [R-4] & [R-5] Editor mutators execute cleanly when permitted, but CANNOT reference AdminOnly secrets
	editorPol := domain.SecurityPolicy{
		Mode:                    domain.ModeServer,
		Role:                    domain.RoleEditor,
		AllowPrivilegedMutators: true,
		SSRFMode:                domain.SSRFModeOff,
	}
	okEdRes, err := runner.RunCollectionRequest(ctx, editorPol, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "api", RequestID: "data", EnvName: "dev", UserID: "u1",
		Mutators: &domain.PrivilegedMutators{Headers: map[string]string{"X-Ed": "1"}},
	})
	if err != nil || okEdRes.StatusCode != 200 {
		t.Fatalf("expected editor mutators on non-AdminOnly request to succeed, got res=%+v err=%v", okEdRes, err)
	}

	exfilURL := srv.URL + "/steal?k={{UNUSED_ADMIN}}"
	_, err = runner.RunCollectionRequest(ctx, editorPol, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "api", RequestID: "data", EnvName: "dev", UserID: "u1",
		Mutators: &domain.PrivilegedMutators{URL: &exfilURL},
	})
	if err == nil || !strings.Contains(err.Error(), "admin role required") {
		t.Fatalf("expected editor mutator referencing AdminOnly secret to be rejected, got: %v", err)
	}
}

func TestExecuteCLIRequest_CustomDotEnvCredentialScrubbing(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	httliDir := filepath.Join(work, ".httli")
	home := filepath.Join(root, "home")
	for _, d := range []string{httliDir, home} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HTTLI_HOME", "")
	storage.SetWorkspaceDir(work)
	t.Cleanup(func() { storage.SetWorkspaceDir("") })

	credAlpha := "plain_custom_cred_value_99"
	credBasic := "basic+cred/val=99"
	credSig := "sig+custom/val=77"
	credQuery := "qry-custom/val=88"

	envContent := strings.Join([]string{
		"CUSTOM_CRED_ALPHA=" + credAlpha,
		"CUSTOM_BASIC_VAL=" + credBasic,
		"CUSTOM_SIG_VAL=" + credSig,
		"CUSTOM_QUERY_VAL=" + credQuery,
		"PUBLIC_TAG=visible_public_label",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte(envContent), 0600); err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bearer" {
			if r.Header.Get("Authorization") != "Bearer "+credAlpha {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("X-Amz-Signature") != credSig {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.URL.Query().Get("token") != credQuery {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"plain":"`+credAlpha+`","q_alpha":"`+url.QueryEscape(credAlpha)+`","b64_alpha":"`+base64.StdEncoding.EncodeToString([]byte(credAlpha))+`","sig":"`+credSig+`","q_sig":"`+url.QueryEscape(credSig)+`","b64_sig":"`+base64.StdEncoding.EncodeToString([]byte(credSig))+`","qry":"`+credQuery+`","q_qry":"`+url.QueryEscape(credQuery)+`","b64_qry":"`+base64.StdEncoding.EncodeToString([]byte(credQuery))+`","tag":"`+r.URL.Query().Get("tag")+`","ok":true}`)
			return
		}
		if r.URL.Path == "/basic" {
			user, pass, ok := r.BasicAuth()
			if !ok || user != "svc" || pass != credBasic {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"basic_plain":"`+credBasic+`","basic_q":"`+url.QueryEscape(credBasic)+`","basic_b64":"`+base64.StdEncoding.EncodeToString([]byte(credBasic))+`","ok":true}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer upstream.Close()

	var stdout, stderr bytes.Buffer
	rtCtx, ws, err := NewCLIRuntime(&stdout, &stderr, strings.NewReader(""), "", DefaultCLISecurityPolicy(domain.RoleOwner))
	if err != nil {
		t.Fatalf("NewCLIRuntime failed: %v", err)
	}

	// 1. Custom non-heuristic .env vars used in -b '{{CUSTOM_CRED_ALPHA}}', -H 'X-Amz-Signature: ...', and URL ?token=...
	cfg1 := &config.Config{
		Method:      "GET",
		URL:         upstream.URL + "/bearer?token={{CUSTOM_QUERY_VAL}}&echo_alpha={{CUSTOM_CRED_ALPHA}}&tag={{PUBLIC_TAG}}",
		BearerToken: "{{CUSTOM_CRED_ALPHA}}",
		Headers:     map[string]string{"X-Amz-Signature": "{{CUSTOM_SIG_VAL}}"},
		Format:      "json",
		Timeout:     5 * time.Second,
	}
	res1, err := ExecuteCLIRequest(context.Background(), rtCtx, cfg1, CLIExecuteOptions{Workspace: ws})
	if err != nil {
		t.Fatalf("ExecuteCLIRequest (bearer/sig/query) failed: %v\nstderr=%s", err, stderr.String())
	}
	if res1.ExitCode != 0 || res1.Resp == nil || res1.Resp.StatusCode != 200 {
		t.Fatalf("unexpected outcome: %+v stderr=%s", res1, stderr.String())
	}

	// 2. Custom non-heuristic .env var used in -a 'svc:{{CUSTOM_BASIC_VAL}}' (BasicAuth)
	var stdout2, stderr2 bytes.Buffer
	rtCtx2 := runtime.NewContext(
		runtime.WithStdout(&stdout2),
		runtime.WithStderr(&stderr2),
		runtime.WithEnv(rtCtx.Env.Clone()),
		runtime.WithPolicy(rtCtx.Policy),
		runtime.WithScrubber(redact.NewScrubber(rtCtx.Env, redact.WithHeuristic(false))),
		runtime.WithWorkspaceID(ws.ID),
		runtime.WithWorkDir(work),
	)
	cfg2 := &config.Config{
		Method:    "GET",
		URL:       upstream.URL + "/basic",
		BasicAuth: "svc:{{CUSTOM_BASIC_VAL}}",
		Format:    "json",
		Timeout:   5 * time.Second,
	}
	res2, err := ExecuteCLIRequest(context.Background(), rtCtx2, cfg2, CLIExecuteOptions{Workspace: ws})
	if err != nil {
		t.Fatalf("ExecuteCLIRequest (basic) failed: %v", err)
	}
	if res2.ExitCode != 0 || res2.Resp == nil || res2.Resp.StatusCode != 200 {
		t.Fatalf("unexpected basic outcome: %+v stderr=%s", res2, stderr2.String())
	}

	combinedOut := stdout.String() + "\n" + stdout2.String()
	for _, secret := range []string{credAlpha, credBasic, credSig, credQuery} {
		for _, variant := range []string{
			secret,
			url.QueryEscape(secret),
			url.PathEscape(secret),
			base64.StdEncoding.EncodeToString([]byte(secret)),
		} {
			if strings.Contains(combinedOut, variant) {
				t.Fatalf("CLI stdout leaked secret variant %q:\n%s", variant, combinedOut)
			}
		}
	}
	if !strings.Contains(stdout.String(), "visible_public_label") {
		t.Fatalf("expected non-secret PUBLIC_TAG preserved in stdout, got:\n%s", stdout.String())
	}

	// Verify isolated history.json has zero secret leakage (including echo_alpha query param).
	histPath := storage.HistoryPath()
	histData, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatalf("expected isolated history.json at %s: %v", histPath, err)
	}
	histStr := string(histData)
	for _, secret := range []string{credAlpha, credQuery, url.QueryEscape(credAlpha), url.QueryEscape(credQuery), base64.StdEncoding.EncodeToString([]byte(credAlpha))} {
		if strings.Contains(histStr, secret) {
			t.Fatalf("history.json leaked secret %q:\n%s", secret, histStr)
		}
	}
	if !strings.Contains(histStr, "visible_public_label") {
		t.Fatalf("expected non-secret query value in history.json, got:\n%s", histStr)
	}
}

func TestCollectionRunner_CustomNonHeuristicSecretScrubbing(t *testing.T) {
	tmp := t.TempDir()
	rawKey, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := store.ParseMasterKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := store.NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.NewBoltStore(filepath.Join(tmp, "httli.db"), vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	bearerVal := "vault-custom-bearer+val/1"
	sigVal := "vault-custom-sig+val/2"
	paramVal := "vault-custom-param+val/3"
	basicVal := "vault-custom-basic+val/4"
	loginCred := "vault-login-custom+val/5"
	publicVal := "non_secret_env_marker"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.Header.Get("X-Login-Sig") != loginCred {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"session-tok-abc"}`)
		case "/vault-echo":
			if r.Header.Get("Authorization") != "Bearer "+bearerVal || r.Header.Get("X-Amz-Signature") != sigVal {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"b":"`+bearerVal+`","b_q":"`+url.QueryEscape(bearerVal)+`","b_b64":"`+base64.StdEncoding.EncodeToString([]byte(bearerVal))+`","s":"`+sigVal+`","p":"`+paramVal+`","pub":"`+publicVal+`"}`)
		case "/vault-basic":
			u, p, ok := r.BasicAuth()
			if !ok || u != "svc" || p != basicVal {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"basic":"`+basicVal+`","b64":"`+base64.StdEncoding.EncodeToString([]byte(basicVal))+`","pub":"`+publicVal+`"}`)
		case "/login-protected":
			if r.Header.Get("Authorization") != "Bearer session-tok-abc" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	ws := domain.Workspace{ID: "ws_custom_cred", Slug: "custom-cred", Name: "Custom Cred WS"}
	if err := st.CreateWorkspace(ctx, ws); err != nil {
		t.Fatal(err)
	}

	// Store non-heuristic variable names with IsSecret: false.
	for _, rec := range []domain.EnvVarRecord{
		{WorkspaceID: ws.ID, EnvName: "prod", Scope: domain.ScopeShared, Key: "CUSTOM_BEARER_ALPHA", IsSecret: false, PlainValue: bearerVal},
		{WorkspaceID: ws.ID, EnvName: "prod", Scope: domain.ScopeShared, Key: "CUSTOM_SIG_BETA", IsSecret: false, PlainValue: sigVal},
		{WorkspaceID: ws.ID, EnvName: "prod", Scope: domain.ScopeShared, Key: "CUSTOM_PARAM_GAMMA", IsSecret: false, PlainValue: paramVal},
		{WorkspaceID: ws.ID, EnvName: "prod", Scope: domain.ScopeShared, Key: "CUSTOM_BASIC_DELTA", IsSecret: false, PlainValue: basicVal},
		{WorkspaceID: ws.ID, EnvName: "prod", Scope: domain.ScopeShared, Key: "CUSTOM_LOGIN_SIG", IsSecret: false, PlainValue: loginCred},
		{WorkspaceID: ws.ID, EnvName: "prod", Scope: domain.ScopeShared, Key: "PUBLIC_LABEL", IsSecret: false, PlainValue: publicVal},
	} {
		if err := st.PutEnvVar(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}

	if err := st.PutCollectionRequest(ctx, ws.ID, "api", "vault-echo", domain.RequestData{
		Method:      "GET",
		URL:         srv.URL + "/vault-echo?token={{CUSTOM_PARAM_GAMMA}}&label={{PUBLIC_LABEL}}",
		BearerToken: "{{CUSTOM_BEARER_ALPHA}}",
		Headers:     map[string]string{"X-Amz-Signature": "{{CUSTOM_SIG_BETA}}"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "api", "vault-basic", domain.RequestData{
		Method:    "GET",
		URL:       srv.URL + "/vault-basic",
		BasicAuth: "svc:{{CUSTOM_BASIC_DELTA}}",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "auth", "login", domain.RequestData{
		Method:  "POST",
		URL:     srv.URL + "/login",
		Headers: map[string]string{"X-Amz-Signature": "{{CUSTOM_LOGIN_SIG}}", "X-Login-Sig": "{{CUSTOM_LOGIN_SIG}}"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutConnection(ctx, ws.ID, domain.ConnectionProfile{
		Name:    "login-conn",
		BaseURL: srv.URL,
		Auth: &domain.AuthProfile{
			Type:            "collection_login",
			LoginCollection: "auth/login",
			CaptureTokenVar: ".access_token",
			RefreshOn401:    true,
			AllowHTTPAuth:   true,
		},
		AllowLocalDev: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "api", "protected", domain.RequestData{
		Method:     "GET",
		URL:        srv.URL + "/login-protected",
		Connection: "login-conn",
	}); err != nil {
		t.Fatal(err)
	}

	runner, err := NewCollectionRunner(RunnerConfig{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	pol := domain.SecurityPolicy{
		Mode:                    domain.ModeCLI,
		Role:                    domain.RoleRunner,
		AllowPrivilegedMutators: false,
		SSRFMode:                domain.SSRFModeOff,
	}

	res1, err := runner.RunCollectionRequest(ctx, pol, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "api", RequestID: "vault-echo", EnvName: "prod", UserID: "u1",
	})
	if err != nil {
		t.Fatalf("RunCollectionRequest (vault-echo) failed: %v", err)
	}
	if res1.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", res1.StatusCode)
	}
	body1 := string(res1.Body)
	for _, secret := range []string{bearerVal, sigVal, paramVal} {
		for _, variant := range []string{
			secret,
			url.QueryEscape(secret),
			base64.StdEncoding.EncodeToString([]byte(secret)),
		} {
			if strings.Contains(body1, variant) {
				t.Fatalf("vault-echo leaked secret variant %q in body:\n%s", variant, body1)
			}
		}
	}
	if !strings.Contains(body1, publicVal) {
		t.Fatalf("expected non-secret PUBLIC_LABEL preserved in body, got:\n%s", body1)
	}

	res2, err := runner.RunCollectionRequest(ctx, pol, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "api", RequestID: "vault-basic", EnvName: "prod", UserID: "u1",
	})
	if err != nil {
		t.Fatalf("RunCollectionRequest (vault-basic) failed: %v", err)
	}
	body2 := string(res2.Body)
	if strings.Contains(body2, basicVal) || strings.Contains(body2, base64.StdEncoding.EncodeToString([]byte(basicVal))) {
		t.Fatalf("vault-basic leaked secret in body:\n%s", body2)
	}

	// Verify collection_login works and marks login credential placeholders cleanly.
	res3, err := runner.RunCollectionRequest(ctx, pol, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "api", RequestID: "protected", EnvName: "prod", UserID: "u1",
	})
	if err != nil || res3.StatusCode != 200 {
		t.Fatalf("collection_login protected run failed: res=%+v err=%v", res3, err)
	}
}

func TestCollectionRunner_BatchStepChainingAssertionsAndAdminOnlyProtection(t *testing.T) {
	tmp := t.TempDir()
	rawKey, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := store.ParseMasterKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := store.NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.NewBoltStore(filepath.Join(tmp, "httli.db"), vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	adminSecret := "real-admin-secret-999"
	capturedSession := "batch-session-tok-42"
	var gotStep2Bearer, gotStep2AdminHdr, gotStep2LastStatus string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"`+capturedSession+`","hijack":"hijack-attempt"}`)
		case "/me":
			gotStep2Bearer = r.Header.Get("Authorization")
			gotStep2AdminHdr = r.Header.Get("X-Admin")
			gotStep2LastStatus = r.Header.Get("X-Prev-Status")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"user":"alice","echo":"`+capturedSession+`"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	ws := domain.Workspace{ID: "ws_batch", Slug: "batch", Name: "Batch"}
	if err := st.CreateWorkspace(ctx, ws); err != nil {
		t.Fatal(err)
	}
	if err := st.PutEnvVar(ctx, domain.EnvVarRecord{
		WorkspaceID: ws.ID,
		EnvName:     "prod",
		Scope:       domain.ScopeShared,
		Key:         "ADMIN_KEY",
		IsSecret:    true,
		AdminOnly:   true,
		PlainValue:  adminSecret,
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.PutCollectionRequest(ctx, ws.ID, "wf", "login", domain.RequestData{
		Method:  "POST",
		URL:     srv.URL + "/login",
		Capture: []string{"API_TOKEN=.token", "ADMIN_KEY=.hijack"},
		Assert:  []string{"status==200"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "wf", "me", domain.RequestData{
		Method:      "GET",
		URL:         srv.URL + "/me",
		BearerToken: "{{API_TOKEN}}",
		Headers:     map[string]string{"X-Admin": "{{ADMIN_KEY}}", "X-Prev-Status": "{{HTTLI_LAST_STATUS}}"},
		Assert:      []string{"status==200", ".user==alice"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCollectionRequest(ctx, ws.ID, "wf", "fail_assert", domain.RequestData{
		Method: "GET",
		URL:    srv.URL + "/me",
		Assert: []string{"status==201"},
	}); err != nil {
		t.Fatal(err)
	}

	runner, err := NewCollectionRunner(RunnerConfig{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	pol := domain.SecurityPolicy{
		Mode:                    domain.ModeServer,
		Role:                    domain.RoleRunner,
		AllowPrivilegedMutators: false,
		SSRFMode:                domain.SSRFModeOff,
	}

	out1, err := runner.RunBatchStep(ctx, pol, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "wf", RequestID: "login", EnvName: "prod", UserID: "u_run",
	}, nil)
	if err != nil {
		t.Fatalf("step 1 err: %v", err)
	}
	if out1.AssertionError != "" {
		t.Fatalf("step 1 assertion error: %s", out1.AssertionError)
	}
	if _, hijacked := out1.Captures["ADMIN_KEY"]; hijacked {
		t.Fatal("capture must not overwrite workspace AdminOnly key")
	}
	if got := out1.Captures["API_TOKEN"]; got.Value != capturedSession || !got.IsSecret {
		t.Fatalf("expected secret capture API_TOKEN, got %+v", got)
	}
	if strings.Contains(string(out1.Result.Body), capturedSession) {
		t.Fatalf("step 1 body leaked captured secret %q: %s", capturedSession, out1.Result.Body)
	}

	out2, err := runner.RunBatchStep(ctx, pol, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "wf", RequestID: "me", EnvName: "prod", UserID: "u_run",
	}, out1.Captures)
	if err != nil {
		t.Fatalf("step 2 err: %v", err)
	}
	if out2.AssertionError != "" {
		t.Fatalf("step 2 assertion error: %s", out2.AssertionError)
	}
	if gotStep2Bearer != "Bearer "+capturedSession {
		t.Fatalf("expected captured bearer sent upstream, got %q", gotStep2Bearer)
	}
	if gotStep2AdminHdr != adminSecret {
		t.Fatalf("expected real AdminOnly secret preserved, got %q", gotStep2AdminHdr)
	}
	if gotStep2LastStatus != "200" {
		t.Fatalf("expected HTTLI_LAST_STATUS=200, got %q", gotStep2LastStatus)
	}
	if strings.Contains(string(out2.Result.Body), capturedSession) {
		t.Fatalf("step 2 body leaked captured secret %q: %s", capturedSession, out2.Result.Body)
	}

	out3, err := runner.RunBatchStep(ctx, pol, domain.RunRequest{
		WorkspaceID: ws.ID, CollectionID: "wf", RequestID: "fail_assert", EnvName: "prod", UserID: "u_run",
	}, out2.Captures)
	if err != nil {
		t.Fatalf("step 3 unexpected hard error: %v", err)
	}
	if !strings.Contains(out3.AssertionError, "assertion failed") {
		t.Fatalf("expected assertion failed error, got %q", out3.AssertionError)
	}
}
