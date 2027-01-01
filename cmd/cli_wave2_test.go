package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/store"
	"github.com/I-invincib1e/httli/internal/workspace"
)

func TestCLI_Wave2_Connections_AtSyntax_And_ExactScrubbing(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	var gotAuth, gotCustomHeader, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCustomHeader = r.Header.Get("X-Client")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Amz-Signature", "aws-sig-secret-value")
		_, _ = io.WriteString(w, `{"echo_token":"`+strings.TrimPrefix(gotAuth, "Bearer ")+`","ok":true}`)
	}))
	defer srv.Close()

	// 1. Add connection profile via CLI
	addRes := runCLI(t, workDir, tmpRoot, nil,
		"conn", "add", "demo",
		"--base-url", srv.URL,
		"--auth-type", "bearer",
		"--token-ref", "DEMO_API_TOKEN",
		"--allow-local-dev",
		"-H", "X-Client: cli-v2",
	)
	if addRes.ExitCode != 0 {
		t.Fatalf("conn add failed (exit %d): %s\n%s", addRes.ExitCode, addRes.Stdout, addRes.Stderr)
	}

	// Write .env with secret value
	const secretVal = "super-exact-conn-secret-value-42"
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte("DEMO_API_TOKEN="+secretVal+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 2. Call using @conn/path shorthand
	atRes := runCLI(t, workDir, tmpRoot, nil, "@demo/v1/profile", "-v", "--no-history")
	if atRes.ExitCode != 0 {
		t.Fatalf("@demo/v1/profile failed (exit %d): %s\n%s", atRes.ExitCode, atRes.Stdout, atRes.Stderr)
	}
	if gotPath != "/v1/profile" || gotAuth != "Bearer "+secretVal || gotCustomHeader != "cli-v2" {
		t.Fatalf("unexpected upstream request: path=%q auth=%q x-client=%q", gotPath, gotAuth, gotCustomHeader)
	}
	if !strings.Contains(atRes.Stderr, "[conn: demo (default) -> "+srv.URL+"]") {
		t.Fatalf("expected connection origin audit line on stderr, got: %s", atRes.Stderr)
	}
	if strings.Contains(atRes.Stdout, secretVal) || strings.Contains(atRes.Stdout, "aws-sig-secret-value") ||
		strings.Contains(atRes.Stderr, secretVal) {
		t.Fatalf("exact/heuristic secret leaked!\nstdout:\n%s\nstderr:\n%s", atRes.Stdout, atRes.Stderr)
	}

	// 3. Bare /path argument must NOT auto-expand
	bareRes := runCLI(t, workDir, tmpRoot, nil, "/v1/profile", "--conn", "demo", "--no-history")
	if bareRes.ExitCode == 0 {
		t.Fatalf("expected bare /path not to auto-expand, got exit=0 stdout=%q", bareRes.Stdout)
	}

	// 4. Verify 0600 perms on connections.json on POSIX
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(workDir, ".httli", "connections.json"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("connections.json mode = %o, want 0600", info.Mode().Perm())
		}
	}
}

func TestCLI_Wave2_ImportPostmanAndOpenAPI_ThenRun(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/pets" && r.Header.Get("Authorization") == "Bearer imported-secret-tok" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":1,"name":"Mochi"}]`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	specPath := filepath.Join(workDir, "openapi.yaml")
	spec := fmt.Sprintf(`openapi: "3.0.3"
info:
  title: PetStore
  version: "1.0"
servers:
  - url: %s/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
security:
  - bearerAuth: []
paths:
  /pets:
    get:
      operationId: listPets
      responses:
        "200":
          description: ok
`, srv.URL)
	if err := os.WriteFile(specPath, []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}

	impRes := runCLI(t, workDir, tmpRoot, nil, "import", "openapi", specPath)
	if impRes.ExitCode != 0 {
		t.Fatalf("import openapi failed (exit %d): %s\n%s", impRes.ExitCode, impRes.Stdout, impRes.Stderr)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte("API_TOKEN=imported-secret-tok\n"), 0600); err != nil {
		t.Fatal(err)
	}

	runRes := runCLI(t, workDir, tmpRoot, nil, "col", "run", "pets/list-pets", "-q", "--no-history")
	if runRes.ExitCode != 0 || !strings.Contains(runRes.Stdout, "Mochi") {
		t.Fatalf("imported OpenAPI request run failed (exit %d): stdout=%s stderr=%s", runRes.ExitCode, runRes.Stdout, runRes.Stderr)
	}

	// Also import a Postman v2.1 collection with literal secret sanitization and run it
	postmanPath := filepath.Join(workDir, "postman.json")
	postmanSpec := fmt.Sprintf(`{
  "info": {
    "name": "PetsPostman",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
  },
  "item": [
    {
      "name": "FetchPets",
      "request": {
        "method": "GET",
        "url": "%s/v1/pets",
        "auth": {
          "type": "bearer",
          "bearer": [
            { "key": "token", "value": "hardcoded-pm-token-secret", "type": "string" }
          ]
        }
      }
    }
  ]
}`, srv.URL)
	if err := os.WriteFile(postmanPath, []byte(postmanSpec), 0600); err != nil {
		t.Fatal(err)
	}
	impPM := runCLI(t, workDir, tmpRoot, nil, "import", "postman", postmanPath)
	if impPM.ExitCode != 0 {
		t.Fatalf("import postman failed (exit %d): %s\n%s", impPM.ExitCode, impPM.Stdout, impPM.Stderr)
	}
	colsRaw, err := os.ReadFile(filepath.Join(workDir, ".httli", "collections.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(colsRaw), "hardcoded-pm-token-secret") {
		t.Fatalf("postman import stored literal secret in collections.json:\n%s", string(colsRaw))
	}
	pmRun := runCLI(t, workDir, tmpRoot, nil, "col", "run", "fetch-pets", "-q", "--no-history")
	if pmRun.ExitCode != 0 || !strings.Contains(pmRun.Stdout, "Mochi") {
		t.Fatalf("imported Postman request run failed (exit %d): stdout=%s stderr=%s", pmRun.ExitCode, pmRun.Stdout, pmRun.Stderr)
	}
}

func TestCLI_Wave2_MCPStdio_Integration(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)
	homeDir := filepath.Join(filepath.Dir(workDir), "home")

	if err := os.WriteFile(filepath.Join(workDir, ".httli", "collections.json"), []byte(`{
  "requests": {
    "demo/ping": {
      "method": "GET",
      "url": "https://127.0.0.1:9999/ping",
      "bearer_token": "{{MCP_SECRET}}"
    }
  }
}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte("MCP_SECRET=mcp-cli-secret-888\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(testBinPath, "mcp", "--workspace", workDir)
	cmd.Dir = workDir
	cmd.Env = []string{
		"HOME=" + homeDir,
		"USERPROFILE=" + homeDir,
		"APPDATA=" + homeDir,
		"TMPDIR=" + tmpRoot,
		"TEMP=" + tmpRoot,
		"TMP=" + tmpRoot,
		"PATH=" + os.Getenv("PATH"),
	}
	cmd.Stdin = strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_collections","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_request","arguments":{"collection_id":"demo","request_id":"ping","env_name":"default"}}}`,
	}, "\n") + "\n")

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("httli mcp failed: %v\nstderr=%s\nstdout=%s", err, stderr.String(), stdout.String())
	}
	if strings.Contains(stdout.String(), "mcp-cli-secret-888") {
		t.Fatalf("mcp leaked secret:\n%s", stdout.String())
	}

	var lines []string
	sc := bufio.NewScanner(&stdout)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses, got %d:\n%s", len(lines), stdout.String())
	}
	if !strings.Contains(lines[2], "ssrf_blocked") {
		t.Fatalf("expected strict SSRF block on loopback target in MCP mode, got: %s", lines[2])
	}
}

func TestCLI_Wave2_ServeFailFast_ServerAdmin_Login_And_RemoteRun(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)
	homeDir := filepath.Join(filepath.Dir(workDir), "home")

	// 1. httli serve must fail fast without HTTLI_MASTER_KEY
	failServe := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_MASTER_KEY": ""}, "serve", "--addr", "127.0.0.1:0")
	if failServe.ExitCode == 0 || !strings.Contains(failServe.Stderr, "HTTLI_MASTER_KEY") {
		t.Fatalf("expected httli serve to fail fast without HTTLI_MASTER_KEY: exit=%d stderr=%s", failServe.ExitCode, failServe.Stderr)
	}

	masterKey, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(workDir, "server.db")
	auditPath := filepath.Join(workDir, "audit.jsonl")

	if err := os.WriteFile(filepath.Join(workDir, ".httli", "collections.json"), []byte(`{
  "requests": {
    "api/check": {
      "method": "GET",
      "url": "https://127.0.0.1:9999/check",
      "bearer_token": "{{PROD_KEY}}"
    }
  }
}`), 0600); err != nil {
		t.Fatal(err)
	}

	srvEnv := map[string]string{"HTTLI_MASTER_KEY": masterKey}
	steps := [][]string{
		{"server", "workspace-create", "--db", dbPath, "--slug", "acme"},
		{"server", "user-create", "--db", dbPath, "--username", "bob", "--password", "BobStrongPass!1", "--role", "runner"},
		{"server", "member-set", "--db", dbPath, "--workspace", "acme", "--user", "bob", "--env", "prod", "--role", "runner"},
		{"server", "secret-put", "--db", dbPath, "--workspace", "acme", "--env", "prod", "--key", "PROD_KEY", "--value", "server-prod-secret-xyz"},
		// Deliberately omit --workspace-dir so --workspace acme verifies [H-2] no collision with local workspace
		{"server", "sync", "--db", dbPath, "--workspace", "acme"},
	}
	for _, s := range steps {
		res := runCLI(t, workDir, tmpRoot, srvEnv, s...)
		if res.ExitCode != 0 {
			t.Fatalf("server admin step %v failed (exit %d): stdout=%s stderr=%s", s, res.ExitCode, res.Stdout, res.Stderr)
		}
	}

	// Pick free loopback port for httli serve
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	srvCmd := exec.Command(testBinPath, "serve", "--addr", addr, "--db", dbPath, "--audit", auditPath)
	srvCmd.Dir = workDir
	srvCmd.Env = []string{
		"HOME=" + homeDir,
		"USERPROFILE=" + homeDir,
		"APPDATA=" + homeDir,
		"TMPDIR=" + tmpRoot,
		"TEMP=" + tmpRoot,
		"TMP=" + tmpRoot,
		"HTTLI_MASTER_KEY=" + masterKey,
		"PATH=" + os.Getenv("PATH"),
	}
	var srvStderr bytes.Buffer
	srvCmd.Stderr = &srvStderr
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start httli serve: %v", err)
	}
	defer func() {
		_ = srvCmd.Process.Kill()
		_, _ = srvCmd.Process.Wait()
	}()

	serverURL := "http://" + addr
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, gErr := http.Get(serverURL + "/v1/health")
		if gErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("httli serve did not become healthy in time; stderr=%s", srvStderr.String())
	}

	// Login via CLI as runner bob without --workspace-dir (proves [H-2] --workspace acme is not treated as a local path)
	loginRes := runCLI(t, workDir, tmpRoot, nil,
		"login", "--server", serverURL,
		"--username", "bob", "--password", "BobStrongPass!1", "--workspace", "acme",
	)
	if loginRes.ExitCode != 0 {
		t.Fatalf("httli login failed (exit %d): %s\n%s", loginRes.ExitCode, loginRes.Stdout, loginRes.Stderr)
	}

	// 1. Runner cannot pass privileged mutators via --remote
	mutRes := runCLI(t, workDir, tmpRoot, nil,
		"col", "run", "api/check", "-e", "prod", "--remote", "-u", "https://evil.example",
	)
	if mutRes.ExitCode == 0 || !strings.Contains(mutRes.Stderr, "mutator") {
		t.Fatalf("expected runner remote mutator denial, got exit=%d stderr=%s", mutRes.ExitCode, mutRes.Stderr)
	}

	// 2. Remote run of saved collection executes on server (strict SSRF blocks 127.0.0.1 cleanly) and never leaks secret
	remRes := runCLI(t, workDir, tmpRoot, nil,
		"col", "run", "api/check", "-e", "prod", "--remote",
	)
	if remRes.ExitCode == 0 || !strings.Contains(remRes.Stderr, "403") {
		t.Fatalf("expected 403 SSRF enforcement on remote run, got exit=%d stdout=%s stderr=%s", remRes.ExitCode, remRes.Stdout, remRes.Stderr)
	}
	if strings.Contains(remRes.Stderr, "server-prod-secret-xyz") || strings.Contains(remRes.Stdout, "server-prod-secret-xyz") {
		t.Fatalf("remote response leaked secret!\nstdout=%s\nstderr=%s", remRes.Stdout, remRes.Stderr)
	}

	var _ = json.Valid
}

func TestCLI_Wave2_MCP_BoltDB_WorkspaceLocked(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)
	homeDir := filepath.Join(filepath.Dir(workDir), "home")

	masterKey, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := store.ParseMasterKey(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := store.NewVault(rawKey)
	if err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(workDir, "mcp-workspaces.db")
	bs, err := store.NewBoltStore(dbPath, vault, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	now := time.Now().UTC()
	for _, spec := range []struct {
		id         string
		slug       string
		colID      string
		reqID      string
		url        string
		connName   string
		connOrigin string
		secretKey  string
		secretVal  string
	}{
		{
			id:         "ws_alpha",
			slug:       "alpha",
			colID:      "alpha-col",
			reqID:      "ping",
			url:        "https://127.0.0.1:9999/alpha",
			connName:   "alpha-conn",
			connOrigin: "https://127.0.0.1:9999",
			secretKey:  "ALPHA_SECRET",
			secretVal:  "alpha-secret-111",
		},
		{
			id:         "ws_beta",
			slug:       "beta",
			colID:      "beta-col",
			reqID:      "steal",
			url:        "https://127.0.0.1:9999/beta",
			connName:   "beta-conn",
			connOrigin: "https://beta.internal.example",
			secretKey:  "BETA_SECRET",
			secretVal:  "beta-secret-999",
		},
	} {
		if err := bs.CreateWorkspace(ctx, domain.Workspace{
			ID:        spec.id,
			Slug:      spec.slug,
			Name:      spec.slug,
			CreatedAt: now,
			UpdatedAt: now,
		}); err != nil {
			_ = bs.Close()
			t.Fatal(err)
		}
		if err := bs.PutConnection(ctx, spec.id, domain.ConnectionProfile{
			Name:    spec.connName,
			BaseURL: spec.connOrigin,
		}); err != nil {
			_ = bs.Close()
			t.Fatal(err)
		}
		if err := bs.PutCollectionRequest(ctx, spec.id, spec.colID, spec.reqID, domain.RequestData{
			Method:      "GET",
			URL:         spec.url,
			BearerToken: "{{" + spec.secretKey + "}}",
			Connection:  spec.connName,
			Description: "endpoint for " + spec.slug,
		}); err != nil {
			_ = bs.Close()
			t.Fatal(err)
		}
		if err := bs.PutEnvVar(ctx, domain.EnvVarRecord{
			WorkspaceID: spec.id,
			EnvName:     "prod",
			Scope:       domain.ScopeShared,
			Key:         spec.secretKey,
			IsSecret:    true,
			PlainValue:  spec.secretVal,
			UpdatedBy:   "test",
			UpdatedAt:   now,
		}); err != nil {
			_ = bs.Close()
			t.Fatal(err)
		}
	}
	if err := bs.Close(); err != nil {
		t.Fatal(err)
	}

	mcpEnv := map[string]string{"HTTLI_MASTER_KEY": masterKey}

	// 1. --db without --workspace-id must fail fast.
	missingWS := runCLI(t, workDir, tmpRoot, mcpEnv, "mcp", "--db", dbPath)
	if missingWS.ExitCode == 0 || !strings.Contains(missingWS.Stderr, "--workspace-id") {
		t.Fatalf("expected --db without --workspace-id to fail fast: exit=%d stderr=%s", missingWS.ExitCode, missingWS.Stderr)
	}

	// 2. --db with unknown --workspace-id must fail fast.
	unknownWS := runCLI(t, workDir, tmpRoot, mcpEnv, "mcp", "--db", dbPath, "--workspace-id", "does-not-exist")
	if unknownWS.ExitCode == 0 {
		t.Fatalf("expected --db with unknown workspace to fail fast, got exit=0 stdout=%s stderr=%s", unknownWS.Stdout, unknownWS.Stderr)
	}

	// 3. --db locked to alpha (slug resolves to ws_alpha): alpha works, ws_beta / beta fail closed with zero leaks.
	cmd := exec.Command(testBinPath, "mcp", "--db", dbPath, "--workspace-id", "alpha")
	cmd.Dir = workDir
	cmd.Env = []string{
		"HOME=" + homeDir,
		"USERPROFILE=" + homeDir,
		"APPDATA=" + homeDir,
		"TMPDIR=" + tmpRoot,
		"TEMP=" + tmpRoot,
		"TMP=" + tmpRoot,
		"HTTLI_MASTER_KEY=" + masterKey,
		"PATH=" + os.Getenv("PATH"),
	}
	cmd.Stdin = strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_collections","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"inspect_request","arguments":{"collection_id":"alpha-col","request_id":"ping"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_connections","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_request","arguments":{"collection_id":"alpha-col","request_id":"ping","env_name":"prod"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_collections","arguments":{"workspace_id":"ws_beta"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"inspect_request","arguments":{"collection_id":"beta-col","request_id":"steal","workspace_id":"ws_beta"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"run_request","arguments":{"collection_id":"beta-col","request_id":"steal","env_name":"prod","workspace_id":"ws_beta"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_connections","arguments":{"workspace_id":"ws_beta"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"list_collections","arguments":{"workspace_id":"beta"}}}`,
	}, "\n") + "\n")

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("httli mcp --db --workspace-id alpha failed: %v\nstderr=%s\nstdout=%s", err, stderr.String(), stdout.String())
	}

	outStr := stdout.String()
	combinedOut := outStr + "\n" + stderr.String()
	for _, forbidden := range []string{
		"beta-col",
		"beta-conn",
		"beta.internal.example",
		"beta-secret-999",
		"alpha-secret-111",
		"ws_beta",
		"steal",
	} {
		if strings.Contains(combinedOut, forbidden) {
			t.Fatalf("workspace-locked mcp output leaked %q:\nstdout:\n%s\nstderr:\n%s", forbidden, outStr, stderr.String())
		}
	}

	type rpcResp struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	var resps []rpcResp
	sc := bufio.NewScanner(&stdout)
	for sc.Scan() {
		var r rpcResp
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("invalid JSON-RPC response line %q: %v", sc.Text(), err)
		}
		resps = append(resps, r)
	}
	if len(resps) != 10 {
		t.Fatalf("expected 10 JSON-RPC responses, got %d:\n%s", len(resps), outStr)
	}

	// Responses 1..4 (init, alpha list_collections, alpha inspect_request, alpha list_connections) succeed cleanly.
	if resps[0].Error != nil {
		t.Fatalf("initialize error: %+v", resps[0].Error)
	}
	if resps[1].Error != nil || !strings.Contains(string(resps[1].Result), "alpha-col") {
		t.Fatalf("alpha list_collections failed: err=%+v result=%s", resps[1].Error, string(resps[1].Result))
	}
	if resps[2].Error != nil || !strings.Contains(string(resps[2].Result), "alpha-conn") {
		t.Fatalf("alpha inspect_request failed: err=%+v result=%s", resps[2].Error, string(resps[2].Result))
	}
	if resps[3].Error != nil || !strings.Contains(string(resps[3].Result), "https://127.0.0.1:9999") {
		t.Fatalf("alpha list_connections failed: err=%+v result=%s", resps[3].Error, string(resps[3].Result))
	}
	// Response 5 (alpha run_request) runs against ws_alpha and hits strict SSRF block on loopback.
	if resps[4].Error != nil || !strings.Contains(string(resps[4].Result), "ssrf_blocked") {
		t.Fatalf("expected alpha run_request to reach runner and hit ssrf_blocked, got err=%+v result=%s", resps[4].Error, string(resps[4].Result))
	}

	// Responses 6..10 (all cross-workspace ws_beta / beta attempts) MUST fail closed with JSON-RPC error -32602.
	for idx := 5; idx < 10; idx++ {
		if resps[idx].Error == nil {
			t.Fatalf("cross-workspace response[%d] expected JSON-RPC error, got result=%s", idx, string(resps[idx].Result))
		}
		if resps[idx].Error.Code != -32602 {
			t.Fatalf("cross-workspace response[%d] error code = %d, want -32602 (%s)", idx, resps[idx].Error.Code, resps[idx].Error.Message)
		}
	}
}

func TestCLI_Wave2_ReviewRegressions(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)
	homeDir := filepath.Join(filepath.Dir(workDir), "home")

	var postMethods []string
	diffSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/a":
			_, _ = io.WriteString(w, `{"token":"public-alpha-111"}`)
		case "/b":
			_, _ = io.WriteString(w, `{"token":"public-beta-222"}`)
		case "/create":
			postMethods = append(postMethods, r.Method)
			_, _ = io.WriteString(w, `{"method":"`+r.Method+`"}`)
		case "/botpath-sec-999/getMe":
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer diffSrv.Close()

	// 1. [H-4] diff must NOT heuristically redact non-secret JSON fields like "token" into false equality
	diffRes := runCLI(t, workDir, tmpRoot, nil, "diff", diffSrv.URL+"/a", diffSrv.URL+"/b", "--fail-on-diff", "--no-history")
	if diffRes.ExitCode == 0 {
		t.Fatalf("expected diff --fail-on-diff to exit nonzero when token JSON fields differ, got exit=0 stdout=%s", diffRes.Stdout)
	}
	if !strings.Contains(diffRes.Stdout, "public-alpha-111") || !strings.Contains(diffRes.Stdout, "public-beta-222") {
		t.Fatalf("diff output heuristically altered non-secret JSON fields:\n%s", diffRes.Stdout)
	}

	// 2. [H-3] HTTLI_ROLE=runner blocks ad-hoc URLs; HTTLI_ROLE=viewer blocks execution
	runnerAdHoc := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_ROLE": "runner"}, diffSrv.URL+"/a", "--no-history")
	if runnerAdHoc.ExitCode == 0 {
		t.Fatalf("expected HTTLI_ROLE=runner to reject ad-hoc URL request, got exit=0")
	}
	runnerDiff := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_ROLE": "runner"}, "diff", diffSrv.URL+"/a", diffSrv.URL+"/b", "--no-history")
	if runnerDiff.ExitCode == 0 {
		t.Fatalf("expected HTTLI_ROLE=runner to reject ad-hoc URL diff, got exit=0")
	}
	viewerSend := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_ROLE": "viewer"}, diffSrv.URL+"/a", "--no-history")
	if viewerSend.ExitCode == 0 {
		t.Fatalf("expected HTTLI_ROLE=viewer to reject request execution, got exit=0")
	}

	// 3. [H-7] Exact URL path secrets scrubbed before history.json write
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte("BOT_TOKEN=botpath-sec-999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	histReq := runCLI(t, workDir, tmpRoot, nil, diffSrv.URL+"/{{BOT_TOKEN}}/getMe", "-q")
	if histReq.ExitCode != 0 {
		t.Fatalf("history request failed: %s", histReq.Stderr)
	}
	ws, err := workspace.Resolve(workspace.ResolveOptions{CWD: workDir, HomeDir: homeDir})
	if err != nil {
		t.Fatal(err)
	}
	histRaw, err := os.ReadFile(ws.HistoryPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(histRaw), "botpath-sec-999") {
		t.Fatalf("history.json leaked URL path secret:\n%s", string(histRaw))
	}

	// 4. [M-2] serve rejects /0 in --allow-cidr; [M-4] login refuses plaintext non-loopback HTTP
	badCIDR := runCLI(t, workDir, tmpRoot, nil, "serve", "--allow-cidr", "0.0.0.0/0")
	if badCIDR.ExitCode == 0 || !strings.Contains(badCIDR.Stderr, "/0") {
		t.Fatalf("expected /0 --allow-cidr rejection, got exit=%d stderr=%s", badCIDR.ExitCode, badCIDR.Stderr)
	}
	badLogin := runCLI(t, workDir, tmpRoot, nil, "login", "--server", "http://api.example.com", "--token", "pat_123")
	if badLogin.ExitCode == 0 || !strings.Contains(badLogin.Stderr, "plaintext HTTP") {
		t.Fatalf("expected plaintext non-loopback login rejection, got exit=%d stderr=%s", badLogin.ExitCode, badLogin.Stderr)
	}

	// 5. [R-1] Zero-flag collection runs preserve non-GET methods and work under HTTLI_ROLE=runner
	savePost := runCLI(t, workDir, tmpRoot, nil, "col", "save", "api/create", "-m", "POST", "-u", diffSrv.URL+"/create", "-d", `{"ok":true}`)
	if savePost.ExitCode != 0 {
		t.Fatalf("col save POST failed: %s", savePost.Stderr)
	}
	zeroRun := runCLI(t, workDir, tmpRoot, nil, "col", "run", "api/create")
	if zeroRun.ExitCode != 0 {
		t.Fatalf("zero-flag col run failed (exit %d): %s", zeroRun.ExitCode, zeroRun.Stderr)
	}
	runnerZeroRun := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_ROLE": "runner"}, "col", "run", "api/create")
	if runnerZeroRun.ExitCode != 0 {
		t.Fatalf("HTTLI_ROLE=runner zero-flag col run failed (exit %d): %s", runnerZeroRun.ExitCode, runnerZeroRun.Stderr)
	}
	if len(postMethods) != 2 || postMethods[0] != "POST" || postMethods[1] != "POST" {
		t.Fatalf("expected POST preserved on zero-flag collection runs, got: %v", postMethods)
	}

	// 6. [R-6] runner & viewer roles cannot mutate workspace collections or connections
	for _, role := range []string{"runner", "viewer"} {
		saveDenied := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_ROLE": role}, "col", "save", "api/blocked", "-u", diffSrv.URL+"/a")
		if saveDenied.ExitCode == 0 {
			t.Fatalf("expected HTTLI_ROLE=%s to deny col save", role)
		}
		connDenied := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_ROLE": role}, "conn", "add", "blocked", "--base-url", "https://api.example.com")
		if connDenied.ExitCode == 0 {
			t.Fatalf("expected HTTLI_ROLE=%s to deny conn add", role)
		}
	}
}

func TestCLI_Wave3_RunnerLocalEnvSelectionAndValidation(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer dev_secret_1":
			_, _ = io.WriteString(w, `{"env":"dev"}`)
		case "Bearer prod_secret_2":
			_, _ = io.WriteString(w, `{"env":"prod"}`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	if err := os.WriteFile(filepath.Join(workDir, ".env.dev"), []byte("WHOAMI_KEY=dev_secret_1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".env.prod"), []byte("WHOAMI_KEY=prod_secret_2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if res := runCLI(t, workDir, tmpRoot, nil, "col", "save", "api/whoami", "-m", "GET", "-u", srv.URL+"/whoami", "-b", "{{WHOAMI_KEY}}"); res.ExitCode != 0 {
		t.Fatalf("col save failed: %s", res.Stderr)
	}

	runnerEnv := map[string]string{"HTTLI_ROLE": "runner"}

	// 1. Runner succeeds on col run -e prod
	rRun := runCLI(t, workDir, tmpRoot, runnerEnv, "col", "run", "api/whoami", "-e", "prod", "-q", "--no-history")
	if rRun.ExitCode != 0 || !strings.Contains(rRun.Stdout, `"env": "prod"`) {
		t.Fatalf("expected runner col run -e prod to succeed, exit=%d stdout=%s stderr=%s", rRun.ExitCode, rRun.Stdout, rRun.Stderr)
	}

	// 2. Runner succeeds on col run-all -e prod
	rAll := runCLI(t, workDir, tmpRoot, runnerEnv, "col", "run-all", "-e", "prod")
	if rAll.ExitCode != 0 || !strings.Contains(rAll.Stdout, "Success: 1") {
		t.Fatalf("expected runner col run-all -e prod to succeed, exit=%d stdout=%s stderr=%s", rAll.ExitCode, rAll.Stdout, rAll.Stderr)
	}

	// 3. Runner executes diff --envs dev,prod cleanly (differences found, no policy error)
	rDiff := runCLI(t, workDir, tmpRoot, runnerEnv, "diff", "api/whoami", "--envs", "dev,prod")
	if rDiff.ExitCode != 0 || !strings.Contains(rDiff.Stdout, `"dev"`) || !strings.Contains(rDiff.Stdout, `"prod"`) {
		t.Fatalf("expected runner diff --envs dev,prod to succeed, exit=%d stdout=%s stderr=%s", rDiff.ExitCode, rDiff.Stdout, rDiff.Stderr)
	}

	// 4. Runner still blocked when combining -e prod with privileged header mutator -H
	rMut := runCLI(t, workDir, tmpRoot, runnerEnv, "col", "run", "api/whoami", "-e", "prod", "-H", "X-Mut: 1")
	if rMut.ExitCode == 0 || !strings.Contains(rMut.Stderr, "policy violation") {
		t.Fatalf("expected policy violation for runner -e prod -H X-Mut:1, got exit=%d stderr=%s", rMut.ExitCode, rMut.Stderr)
	}

	// 5. Invalid/traversal env names rejected across col run, col run-all, diff --envs, env list, and conn.ValidateProfile
	for _, args := range [][]string{
		{"col", "run", "api/whoami", "-e", ".env.prod"},
		{"col", "run-all", "-e", "../prod"},
		{"diff", "api/whoami", "--envs", "dev,.env.prod"},
		{"env", "list", "-e", "../bad"},
	} {
		bad := runCLI(t, workDir, tmpRoot, runnerEnv, args...)
		if bad.ExitCode == 0 {
			t.Fatalf("expected invalid env in %v to fail, got exit=0 stdout=%s", args, bad.Stdout)
		}
	}

	if err := conn.ValidateProfile(domain.ConnectionProfile{
		Name:       "bad-env",
		BaseURL:    "https://api.example.com",
		DefaultEnv: ".env.prod",
	}); err == nil {
		t.Fatal("expected ValidateProfile to reject DefaultEnv '.env.prod'")
	}
	if err := conn.ValidateProfile(domain.ConnectionProfile{
		Name:       "good-env",
		BaseURL:    "https://api.example.com",
		DefaultEnv: "staging_us-1",
	}); err != nil {
		t.Fatalf("expected ValidateProfile to accept clean DefaultEnv, got %v", err)
	}
}

func TestCLI_Wave3_RemoteTerminalSanitization(t *testing.T) {
	dirty := "hello \x1b[31mred\x1b[0m \x1b]0;spoof-title\x07\x1b]8;;https://evil\x1b\\link\x1b]8;;\x1b\\ \x1b\x01\x07\x08\x7f\x9b32mend\r\nok\tcol\roverwrite✓"

	// 1. sanitizeTerminalOutput strips ANSI CSI/OSC/ESC and control chars when sanitize=true
	clean := sanitizeTerminalOutput(dirty, true)
	for _, forbidden := range []string{"\x1b", "\x07", "\x08", "\x7f", "\x01", "\x9b", "\r"} {
		if strings.Contains(clean, forbidden) {
			t.Fatalf("sanitized output still contained %q: %q", forbidden, clean)
		}
	}
	want := "hello red link end\nok\tcol\noverwrite✓"
	if clean != want {
		t.Fatalf("sanitizeTerminalOutput mismatch:\ngot:  %q\nwant: %q", clean, want)
	}

	// 2. sanitize=false preserves verbatim bytes
	if raw := sanitizeTerminalOutput(dirty, false); raw != dirty {
		t.Fatalf("expected verbatim output when sanitize=false, got %q", raw)
	}

	// 3. writeRemoteOutput sanitizes when isTTY && !raw && format != "json"
	runResBytes, err := json.Marshal(domain.RunResult{
		StatusCode: 200,
		Body:       []byte("hi \x1b[31mbad\x1b[0m \x1b]0;pwn\x07body\x00"),
	})
	if err != nil {
		t.Fatal(err)
	}

	var ttyOut bytes.Buffer
	if err := writeRemoteOutput(&ttyOut, runResBytes, &config.Config{}, true); err != nil {
		t.Fatalf("writeRemoteOutput tty: %v", err)
	}
	if strings.Contains(ttyOut.String(), "\x1b") || strings.Contains(ttyOut.String(), "\x07") || strings.Contains(ttyOut.String(), "\x00") {
		t.Fatalf("writeRemoteOutput leaked control/ANSI on TTY: %q", ttyOut.String())
	}
	if strings.TrimSpace(ttyOut.String()) != "hi bad body" {
		t.Fatalf("unexpected TTY remote output: %q", ttyOut.String())
	}

	// 4. --raw on TTY preserves verbatim bytes
	var rawOut bytes.Buffer
	if err := writeRemoteOutput(&rawOut, runResBytes, &config.Config{Raw: true}, true); err != nil {
		t.Fatalf("writeRemoteOutput raw: %v", err)
	}
	if rawOut.String() != "hi \x1b[31mbad\x1b[0m \x1b]0;pwn\x07body\x00" {
		t.Fatalf("expected verbatim raw output on TTY with --raw, got %q", rawOut.String())
	}

	// 5. Non-TTY pipe preserves verbatim bytes
	var pipeOut bytes.Buffer
	if err := writeRemoteOutput(&pipeOut, runResBytes, &config.Config{}, false); err != nil {
		t.Fatalf("writeRemoteOutput non-TTY: %v", err)
	}
	if !strings.Contains(pipeOut.String(), "\x1b[31m") {
		t.Fatalf("expected non-TTY pipe output preserved verbatim, got %q", pipeOut.String())
	}

	// 6. SSE helper sanitizes on TTY when !raw && format != "json"
	var sseOut bytes.Buffer
	if err := writeRemoteSSEChunk(&sseOut, "data-\x1b[33myellow\x1b[0m-\x1b", &config.Config{}, true); err != nil {
		t.Fatalf("writeRemoteSSEChunk: %v", err)
	}
	if strings.Contains(sseOut.String(), "\x1b") || strings.TrimSpace(sseOut.String()) != "data-yellow-" {
		t.Fatalf("unexpected sanitized SSE chunk: %q", sseOut.String())
	}
}

func TestCLI_CollectionRunAllRemote(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)
	_ = workDir

	var mu sync.Mutex
	var gotAuth, gotPath string
	var gotReq struct {
		Prefix   string `json:"prefix"`
		EnvName  string `json:"env_name"`
		FailFast bool   `json:"fail_fast"`
	}
	srvStatus := http.StatusOK

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Prefix   string `json:"prefix"`
			EnvName  string `json:"env_name"`
			FailFast bool   `json:"fail_fast"`
		}
		_ = json.Unmarshal(raw, &req)

		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotReq = req
		status := srvStatus
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if status == 500 {
			_ = json.NewEncoder(w).Encode(domain.RunAllResult{
				WorkspaceID:      "ws_acme",
				EnvName:          req.EnvName,
				StoppedOnFailure: req.FailFast,
				Total:            2,
				Passed:           1,
				Failed:           1,
				DurationMs:       25,
				Results: []domain.RunAllStepResult{
					{Name: "wf/login", Method: "POST", URL: "https://api.example.com/login", StatusCode: 200, DurationMs: 10},
					{Name: "wf/me", Method: "GET", URL: "https://api.example.com/me", StatusCode: 500, DurationMs: 15},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(domain.RunAllResult{
			WorkspaceID: "ws_acme",
			EnvName:     req.EnvName,
			Total:       2,
			Passed:      2,
			Failed:      0,
			DurationMs:  18,
			Results: []domain.RunAllStepResult{
				{Name: "wf/login", Method: "POST", URL: "https://api.example.com/login", StatusCode: 200, DurationMs: 8},
				{Name: "wf/me", Method: "GET", URL: "https://api.example.com/me", StatusCode: 200, DurationMs: 10},
			},
		})
	}))
	defer mockSrv.Close()

	// 1. Privileged mutator flags with col run-all --remote are denied.
	mutRes := runCLI(t, workDir, tmpRoot, nil,
		"col", "run-all", "wf/", "--remote", "--server", mockSrv.URL, "--token", "pat_secret_1",
		"--remote-workspace", "acme", "-e", "prod", "-H", "X-Evil:1",
	)
	if mutRes.ExitCode == 0 || !strings.Contains(mutRes.Stderr, "mutator") {
		t.Fatalf("expected col run-all --remote mutator denial, got exit=%d stderr=%s", mutRes.ExitCode, mutRes.Stderr)
	}

	// 2. Valid col run-all --remote hits POST /v1/workspaces/acme/run-all and prints JSON step array.
	okRes := runCLI(t, workDir, tmpRoot, nil,
		"col", "run-all", "wf/", "--remote", "--server", mockSrv.URL, "--token", "pat_secret_1",
		"--remote-workspace", "acme", "-e", "prod", "--fail-fast", "--format", "json",
	)
	if okRes.ExitCode != 0 {
		t.Fatalf("expected exit 0 from col run-all --remote, got %d stderr=%s stdout=%s", okRes.ExitCode, okRes.Stderr, okRes.Stdout)
	}
	mu.Lock()
	auth, path, req := gotAuth, gotPath, gotReq
	mu.Unlock()
	if auth != "Bearer pat_secret_1" || path != "/v1/workspaces/acme/run-all" || req.Prefix != "wf/" || req.EnvName != "prod" || !req.FailFast {
		t.Fatalf("unexpected remote run-all request: auth=%q path=%q req=%+v", auth, path, req)
	}
	var parsed []domain.RunAllStepResult
	if err := json.Unmarshal([]byte(okRes.Stdout), &parsed); err != nil || len(parsed) != 2 {
		t.Fatalf("expected 2 JSON step results, got %q err=%v", okRes.Stdout, err)
	}

	// 3. --fail returns exit 22 on remote HTTP >= 400.
	mu.Lock()
	srvStatus = 500
	mu.Unlock()
	failRes := runCLI(t, workDir, tmpRoot, nil,
		"col", "run-all", "wf/", "--remote", "--server", mockSrv.URL, "--token", "pat_secret_1",
		"--remote-workspace", "acme", "-e", "prod", "--fail-fast", "--fail",
	)
	if failRes.ExitCode != 22 {
		t.Fatalf("expected exit 22 with --fail/--fail-fast on HTTP 500, got %d stderr=%s stdout=%s", failRes.ExitCode, failRes.Stderr, failRes.Stdout)
	}
}

func TestCLI_ExportFormatsAndRoundTrip(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	saveRes := runCLI(t, workDir, tmpRoot, nil,
		"col", "save", "users/create", "-m", "POST", "-u", "https://api.example.com/v1/users",
		"-b", "{{API_TOKEN}}", "-H", "Content-Type: application/json", "-d", `{"name":"Alice"}`,
	)
	if saveRes.ExitCode != 0 {
		t.Fatalf("col save failed: %s\n%s", saveRes.Stdout, saveRes.Stderr)
	}

	// 1. Export Postman v2.1 via col export --format postman
	pmPath := filepath.Join(workDir, "collection.postman.json")
	pmRes := runCLI(t, workDir, tmpRoot, nil,
		"col", "export", pmPath, "--format", "postman", "--prefix", "users/", "--name", "Users API",
	)
	if pmRes.ExitCode != 0 {
		t.Fatalf("col export postman failed: %s\n%s", pmRes.Stdout, pmRes.Stderr)
	}
	pmBytes, err := os.ReadFile(pmPath)
	if err != nil {
		t.Fatalf("read exported postman: %v", err)
	}
	if !strings.Contains(string(pmBytes), "schema.getpostman.com/json/collection/v2.1.0") || !strings.Contains(string(pmBytes), "{{API_TOKEN}}") {
		t.Fatalf("unexpected exported postman content:\n%s", pmBytes)
	}

	// 2. Export OpenAPI YAML to stdout via httli export openapi --prefix users/
	oaRes := runCLI(t, workDir, tmpRoot, nil,
		"export", "openapi", "--prefix", "users/", "--name", "Users OpenAPI",
	)
	if oaRes.ExitCode != 0 {
		t.Fatalf("httli export openapi failed: %s\n%s", oaRes.Stdout, oaRes.Stderr)
	}
	if !strings.Contains(oaRes.Stdout, "openapi: 3.0.3") || !strings.Contains(oaRes.Stdout, "/v1/users") {
		t.Fatalf("unexpected openapi YAML stdout:\n%s", oaRes.Stdout)
	}

	// 3. Export cURL script to stdout
	curlRes := runCLI(t, workDir, tmpRoot, nil, "export", "curl")
	if curlRes.ExitCode != 0 {
		t.Fatalf("httli export curl failed: %s\n%s", curlRes.Stdout, curlRes.Stderr)
	}
	if !strings.Contains(curlRes.Stdout, "curl -X 'POST'") || !strings.Contains(curlRes.Stdout, "Bearer {{API_TOKEN}}") {
		t.Fatalf("unexpected curl output:\n%s", curlRes.Stdout)
	}

	// 4. Local file export write blocked when AllowLocalFiles=false
	err = runCollectionExportWithPolicy(
		filepath.Join(workDir, "blocked.json"),
		"postman",
		"",
		"",
		domain.SecurityPolicy{AllowLocalFiles: false},
	)
	if err == nil || !strings.Contains(err.Error(), "LOCAL_FILES_BLOCKED") {
		t.Fatalf("expected LOCAL_FILES_BLOCKED for export file write, got err=%v", err)
	}
}
