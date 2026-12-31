package cmd

import (
	"bufio"
	"bytes"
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
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/store"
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
		{"server", "sync", "--db", dbPath, "--workspace", "acme", "--workspace-dir", workDir},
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

	// Login via CLI as runner bob
	loginRes := runCLI(t, workDir, tmpRoot, nil,
		"login", "--workspace-dir", workDir, "--server", serverURL,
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
