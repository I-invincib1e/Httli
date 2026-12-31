package cmd

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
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

	"github.com/I-invincib1e/httli/internal/workspace"
)

var testBinPath string

func TestMain(m *testing.M) {
	// Let ports run the same black-box suite against a prebuilt executable.
	// Resolve it before tests switch to their isolated working directories.
	if binary := os.Getenv("HTTLI_TEST_BINARY"); binary != "" {
		path, err := filepath.Abs(binary)
		if err != nil {
			panic(err)
		}
		testBinPath = path
		os.Exit(m.Run())
	}
	tmpDir, err := os.MkdirTemp("", "httli-cli-test-*")
	if err != nil {
		panic(err)
	}
	binName := "httli"
	if runtime.GOOS == "windows" {
		binName = "httli.exe"
	}
	testBinPath = filepath.Join(tmpDir, binName)

	buildCmd := exec.Command("go", "build", "-o", testBinPath, "./httli")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		os.RemoveAll(tmpDir)
		panic("failed to build httli test binary: " + err.Error() + "\n" + string(out))
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

type cliResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

func setupCLIWorkspace(t *testing.T) (workDir string, tmpRoot string) {
	t.Helper()
	root := t.TempDir()
	workDir = filepath.Join(root, "work")
	httliDir := filepath.Join(workDir, ".httli")
	homeDir := filepath.Join(root, "home")
	tmpRoot = filepath.Join(root, "tmp")

	for _, d := range []string{httliDir, homeDir, tmpRoot} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return workDir, tmpRoot
}

func runCLI(t *testing.T, workDir, tmpRoot string, extraEnv map[string]string, args ...string) cliResult {
	t.Helper()
	homeDir := filepath.Join(filepath.Dir(workDir), "home")
	cmd := exec.Command(testBinPath, args...)
	cmd.Dir = workDir

	env := make([]string, 0, len(os.Environ())+10)
	for _, kv := range os.Environ() {
		k := strings.SplitN(kv, "=", 2)[0]
		upper := strings.ToUpper(k)
		switch upper {
		case "HOME", "USERPROFILE", "APPDATA", "TMPDIR", "TEMP", "TMP",
			"HTTLI_LAST_STATUS", "HTTLI_LAST_BODY_PATH", "HTTLI_LAST_JSON":
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+homeDir,
		"USERPROFILE="+homeDir,
		"APPDATA="+homeDir,
		"TMPDIR="+tmpRoot,
		"TEMP="+tmpRoot,
		"TMP="+tmpRoot,
	)
	for k, v := range extraEnv {
		env = append(env, k+"="+v)
	}
	cmd.Env = env

	var stdoutBuf, stderrBuf strings.Builder
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("failed executing %v: %v", args, err)
		}
	}

	return cliResult{
		ExitCode: exitCode,
		Stdout:   stdoutBuf.String(),
		Stderr:   stderrBuf.String(),
	}
}

func TestCLI_RunAll_FailFast_FailsCIWithoutFailFlag(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/step1":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"step":1}`))
		case "/step2":
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
		case "/step3":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"step":3}`))
		}
	}))
	defer srv.Close()

	for _, req := range []struct {
		name string
		path string
	}{
		{"ci/01-ok", "/step1"},
		{"ci/02-fail", "/step2"},
		{"ci/03-after", "/step3"},
	} {
		res := runCLI(t, workDir, tmpRoot, nil, "collection", "save", req.name, "-u", srv.URL+req.path)
		if res.ExitCode != 0 {
			t.Fatalf("collection save %s failed (exit %d): %s", req.name, res.ExitCode, res.Stderr)
		}
	}

	// Prove --fail-fast alone (without --fail) exits nonzero and stops before step 3.
	res := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "ci/", "--fail-fast")
	if res.ExitCode == 0 {
		t.Fatalf("expected nonzero exit code from run-all --fail-fast on HTTP 500, got 0\nstdout:\n%s\nstderr:\n%s", res.Stdout, res.Stderr)
	}
	if res.ExitCode != 22 {
		t.Errorf("expected exit code 22 on HTTP 500, got %d", res.ExitCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 2 || hits[0] != "/step1" || hits[1] != "/step2" {
		t.Fatalf("expected execution to stop after /step2, got hits=%v", hits)
	}
}

func TestCLI_RunAll_FailFast_NetworkError_ExitsNonzero(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	// Start and immediately close a server to get a connection-refused port
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	afterHit := false
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		afterHit = true
		w.WriteHeader(200)
	}))
	defer liveSrv.Close()

	if res := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "net/01-down", "-u", closedURL+"/down"); res.ExitCode != 0 {
		t.Fatalf("save 01-down failed: %s", res.Stderr)
	}
	if res := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "net/02-up", "-u", liveSrv.URL+"/up"); res.ExitCode != 0 {
		t.Fatalf("save 02-up failed: %s", res.Stderr)
	}

	res := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "net/", "--fail-fast")
	if res.ExitCode == 0 {
		t.Fatalf("expected nonzero exit code on network failure with --fail-fast, got 0\nstdout:\n%s", res.Stdout)
	}
	if afterHit {
		t.Fatal("expected /up not to be called after network failure with --fail-fast")
	}
}

func TestCLI_RunAll_FailFast_AllPass_ExitsZero(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	for _, name := range []string{"ok/01", "ok/02"} {
		if res := runCLI(t, workDir, tmpRoot, nil, "collection", "save", name, "-u", srv.URL); res.ExitCode != 0 {
			t.Fatalf("save %s failed: %s", name, res.Stderr)
		}
	}

	res := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "ok/", "--fail-fast")
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0 when all requests succeed, got %d\nstdout:\n%s\nstderr:\n%s", res.ExitCode, res.Stdout, res.Stderr)
	}
}

func TestCLI_RunAll_FailFlagWithoutFailFast_RunsAllAndExits22(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		if r.URL.Path == "/fail" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	_ = runCLI(t, workDir, tmpRoot, nil, "collection", "save", "all/01-fail", "-u", srv.URL+"/fail")
	_ = runCLI(t, workDir, tmpRoot, nil, "collection", "save", "all/02-pass", "-u", srv.URL+"/pass")

	res := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "all/", "--fail")
	if res.ExitCode != 22 {
		t.Fatalf("expected exit 22 with --fail, got %d", res.ExitCode)
	}
	if len(hits) != 2 {
		t.Fatalf("expected both requests to execute without --fail-fast, got %v", hits)
	}
}

func TestCLI_RunAll_PrivateTempFileAndCleanup(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	var step2Body string
	var step2PathHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"session":"chain_val"}`))
		case "/second":
			b, _ := io.ReadAll(r.Body)
			step2Body = string(b)
			step2PathHeader = r.Header.Get("X-Body-Path")
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()

	if res := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "chain/01", "-u", srv.URL+"/first"); res.ExitCode != 0 {
		t.Fatalf("save 01 failed: %s", res.Stderr)
	}
	if res := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "chain/02",
		"-m", "POST", "-u", srv.URL+"/second",
		"-H", "X-Body-Path:{{HTTLI_LAST_BODY_PATH}}",
		"-d", `{"prev":{{HTTLI_LAST_JSON}}}`,
	); res.ExitCode != 0 {
		t.Fatalf("save 02 failed: %s", res.Stderr)
	}

	res := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "chain/", "--fail-fast")
	if res.ExitCode != 0 {
		t.Fatalf("run-all chain failed (exit %d): %s\n%s", res.ExitCode, res.Stdout, res.Stderr)
	}
	if !strings.Contains(step2Body, `"session":"chain_val"`) {
		t.Errorf("expected chained JSON in step2 body, got %q", step2Body)
	}

	sharedPath := filepath.Join(tmpRoot, "httli_last_body.json")
	if step2PathHeader == "" || step2PathHeader == sharedPath {
		t.Errorf("expected private per-run temp path, got %q", step2PathHeader)
	}
	if !strings.HasPrefix(step2PathHeader, tmpRoot) {
		t.Errorf("expected temp path inside tmpRoot %q, got %q", tmpRoot, step2PathHeader)
	}
	if entries, err := os.ReadDir(tmpRoot); err != nil {
		t.Fatal(err)
	} else if len(entries) != 0 {
		t.Errorf("expected private per-run temp directory to be cleaned up, leftover: %v", entries)
	}
}

func TestCLI_History_MetadataOnlyAndNoHistory(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// 1. Default request: should record metadata only (no secrets/body/auth headers)
	res := runCLI(t, workDir, tmpRoot, nil,
		"-m", "POST",
		"-u", srv.URL+"/auth?api_key=super-secret-q&keep=yes",
		"-b", "super-secret-bearer",
		"-H", "X-API-Key:super-secret-header",
		"-d", `{"password":"super-secret-password"}`,
	)
	if res.ExitCode != 0 {
		t.Fatalf("request failed (exit %d): %s", res.ExitCode, res.Stderr)
	}

	ws, err := workspace.Resolve(workspace.ResolveOptions{
		CWD:     workDir,
		HomeDir: filepath.Join(filepath.Dir(workDir), "home"),
	})
	if err != nil {
		t.Fatalf("resolve workspace: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workDir, ".httli", "history.json")); !os.IsNotExist(err) {
		t.Fatalf("history.json should be stored in private user dir, not shared .httli")
	}
	histPath := ws.HistoryPath()
	histBytes, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatalf("expected history.json: %v", err)
	}
	histStr := string(histBytes)
	for _, secret := range []string{
		"super-secret-q",
		"super-secret-bearer",
		"super-secret-header",
		"super-secret-password",
		`"headers"`,
		`"body"`,
		`"bearer_token"`,
		`"basic_auth"`,
	} {
		if strings.Contains(histStr, secret) {
			t.Fatalf("history.json leaked %q:\n%s", secret, histStr)
		}
	}
	if !strings.Contains(histStr, "api_key=REDACTED") || !strings.Contains(histStr, "keep=yes") {
		t.Errorf("expected sanitized URL in history.json, got:\n%s", histStr)
	}

	// 2. --no-history: should not append anything to history.json
	res2 := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/never-logged", "--no-history")
	if res2.ExitCode != 0 {
		t.Fatalf("--no-history request failed: %s", res2.Stderr)
	}
	histBytes2, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(histBytes2), "/never-logged") {
		t.Fatalf("--no-history request was unexpectedly recorded in history.json:\n%s", string(histBytes2))
	}
}

func TestCLI_Collections_RejectLiteralsAndPreservePlaceholders(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// Write .env with real-looking values BEFORE saving collection
	envContent := "BASE_URL=" + srv.URL + "\nAPI_TOKEN=runtime-env-token\n"
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte(envContent), 0600); err != nil {
		t.Fatal(err)
	}

	// Saving literal credentials must fail
	bad := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "bad/lit", "-u", srv.URL, "-b", "raw-secret")
	if bad.ExitCode == 0 {
		t.Fatal("expected collection save with literal bearer token to fail")
	}

	// Saving with {{VAR}} placeholders must succeed and NOT write resolved .env values
	good := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "good/me", "-u", "{{BASE_URL}}/me", "-b", "{{API_TOKEN}}")
	if good.ExitCode != 0 {
		t.Fatalf("collection save with placeholders failed (exit %d): %s", good.ExitCode, good.Stderr)
	}

	colBytes, err := os.ReadFile(filepath.Join(workDir, ".httli", "collections.json"))
	if err != nil {
		t.Fatal(err)
	}
	colStr := string(colBytes)
	if strings.Contains(colStr, "runtime-env-token") || strings.Contains(colStr, srv.URL) {
		t.Fatalf("collections.json stored resolved .env values instead of placeholders:\n%s", colStr)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(colBytes, &parsed); err != nil {
		t.Fatalf("invalid collections.json: %v", err)
	}

	// Running the saved collection resolves placeholders at runtime
	runRes := runCLI(t, workDir, tmpRoot, nil, "collection", "run", "good/me", "--no-history")
	if runRes.ExitCode != 0 {
		t.Fatalf("collection run failed (exit %d): %s\n%s", runRes.ExitCode, runRes.Stdout, runRes.Stderr)
	}
	if gotAuth != "Bearer runtime-env-token" {
		t.Errorf("expected resolved Authorization header at runtime, got %q", gotAuth)
	}
}

func TestCLI_RepeatableHeaders_SecretMasking_And_EnvList(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	var gotAccept, gotAPIKey, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		gotAPIKey = r.Header.Get("X-API-Key")
		gotCookie = r.Header.Get("Cookie")
		w.Header().Set("Set-Cookie", "resp_sid=super-secret-resp-cookie; Path=/; HttpOnly")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	res := runCLI(t, workDir, tmpRoot,
		map[string]string{"API_KEY_Q": "super-secret-query"},
		"-u", srv.URL+"/items?api_key={{API_KEY_Q}}&page=1",
		"-H", "Accept: application/json,text/plain",
		"-H", "X-API-Key: super-secret-header",
		"-H", "Cookie: sid=super-secret-cookie; theme=dark",
		"-v",
		"--no-history",
	)
	if res.ExitCode != 0 {
		t.Fatalf("request failed (exit %d): %s\n%s", res.ExitCode, res.Stdout, res.Stderr)
	}

	// Verify wire headers arrived intact (including comma inside Accept)
	if gotAccept != "application/json,text/plain" {
		t.Errorf("wire Accept = %q, want %q", gotAccept, "application/json,text/plain")
	}
	if gotAPIKey != "super-secret-header" {
		t.Errorf("wire X-API-Key = %q", gotAPIKey)
	}
	if gotCookie != "sid=super-secret-cookie; theme=dark" {
		t.Errorf("wire Cookie = %q", gotCookie)
	}

	// Verify stdout masked every secret even with -v
	for _, secret := range []string{
		"super-secret-query",
		"super-secret-header",
		"super-secret-cookie",
		"super-secret-resp-cookie",
	} {
		if strings.Contains(res.Stdout, secret) {
			t.Fatalf("CLI stdout leaked %q:\n%s", secret, res.Stdout)
		}
	}
	for _, expected := range []string{
		"api_key=***&page=1",
		"X-API-Key: ***",
		"Cookie: sid=***; theme=***",
		"Set-Cookie: resp_sid=***; Path=/; HttpOnly",
		"TTFB:",
	} {
		if !strings.Contains(res.Stdout, expected) {
			t.Errorf("expected %q in CLI stdout:\n%s", expected, res.Stdout)
		}
	}

	// Verify httli env list masks sensitive env vars while keeping non-secret vars visible
	envFile := "BASE_URL=https://api.example.com\nAPI_TOKEN=super-secret-env-token\n"
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte(envFile), 0600); err != nil {
		t.Fatal(err)
	}
	envRes := runCLI(t, workDir, tmpRoot, nil, "env", "list")
	if envRes.ExitCode != 0 {
		t.Fatalf("env list failed: %s", envRes.Stderr)
	}
	if strings.Contains(envRes.Stdout, "super-secret-env-token") {
		t.Fatalf("env list leaked API_TOKEN value:\n%s", envRes.Stdout)
	}
	if !strings.Contains(envRes.Stdout, "API_TOKEN = ***") || !strings.Contains(envRes.Stdout, "BASE_URL = https://api.example.com") {
		t.Errorf("unexpected env list output:\n%s", envRes.Stdout)
	}
}

func TestCLI_RealUseErgonomics_UpdatePreserves_FlagOrdering_And_ErrorSanitization(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	var (
		srvMu    sync.Mutex
		lastMeth string
		lastAuth string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvMu.Lock()
		lastMeth = r.Method
		lastAuth = r.Header.Get("Authorization")
		srvMu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"method":"` + r.Method + `","auth":"` + r.Header.Get("Authorization") + `"}`))
	}))
	defer srv.Close()

	// --version works with consistent dev/buildinfo formatting
	ver := runCLI(t, workDir, tmpRoot, nil, "--version")
	verOut := strings.TrimSpace(ver.Stdout)
	if ver.ExitCode != 0 || (verOut != "httli dev" && !strings.HasPrefix(verOut, "httli v")) {
		t.Fatalf("--version failed: exit=%d out=%q err=%q", ver.ExitCode, ver.Stdout, ver.Stderr)
	}

	// Positional URL works
	pos := runCLI(t, workDir, tmpRoot, nil, srv.URL+"/pos", "--no-history")
	if pos.ExitCode != 0 || !strings.Contains(pos.Stdout, `"method": "GET"`) {
		t.Fatalf("positional URL failed: exit=%d out=%q err=%q", pos.ExitCode, pos.Stdout, pos.Stderr)
	}

	// collection save + partial update + collection run with flag BEFORE name
	_ = os.WriteFile(filepath.Join(workDir, ".env"), []byte("BASE_URL="+srv.URL+"\nTOK1=one\nTOK2=two\n"), 0600)
	if r := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "auth/login", "-m", "POST", "-u", "{{BASE_URL}}/login", "-b", "{{TOK1}}"); r.ExitCode != 0 {
		t.Fatalf("save failed: %s", r.Stderr)
	}
	if r := runCLI(t, workDir, tmpRoot, nil, "collection", "update", "-b", "{{TOK2}}", "auth/login"); r.ExitCode != 0 {
		t.Fatalf("update failed: %s", r.Stderr)
	}
	runRes := runCLI(t, workDir, tmpRoot, nil, "collection", "run", "-v", "--no-history", "auth/login")
	if runRes.ExitCode != 0 {
		t.Fatalf("collection run with flag before name failed: exit=%d out=%q err=%q", runRes.ExitCode, runRes.Stdout, runRes.Stderr)
	}
	srvMu.Lock()
	gotMeth, gotAuth := lastMeth, lastAuth
	srvMu.Unlock()
	if gotMeth != "POST" || gotAuth != "Bearer two" {
		t.Fatalf("expected upstream POST with updated Bearer two, got method=%q auth=%q", gotMeth, gotAuth)
	}
	if !strings.Contains(runRes.Stdout, `"method": "POST"`) || !strings.Contains(runRes.Stdout, `"auth": "Bearer [REDACTED]"`) || strings.Contains(runRes.Stdout, `"Bearer two"`) {
		t.Fatalf("expected preserved POST method and redacted TOK2 auth in CLI output, got:\n%s", runRes.Stdout)
	}

	// Network error must mask URL credentials on stderr
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedAddr := strings.TrimPrefix(closedSrv.URL, "http://")
	closedSrv.Close()

	errRes := runCLI(t, workDir, tmpRoot, nil, "-u", "http://myuser:mypass@"+closedAddr+"/fail?api_key=mysecret", "--no-history")
	if errRes.ExitCode == 0 {
		t.Fatal("expected nonzero exit on network error")
	}
	for _, secret := range []string{"myuser", "mypass", "mysecret"} {
		if strings.Contains(errRes.Stderr, secret) || strings.Contains(errRes.Stdout, secret) {
			t.Fatalf("error output leaked %q:\nstderr:\n%s\nstdout:\n%s", secret, errRes.Stderr, errRes.Stdout)
		}
	}
}

func TestCLI_Stream_SSE_AutoDetectedAndDistinctMetrics(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/raw" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("raw-part-1 "))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(25 * time.Millisecond)
			_, _ = w.Write([]byte("raw-part-2"))
			return
		}
		if r.URL.Path == "/ndjson" {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("{\"message\":{\"content\":\"Saved \"}}\n{\"message\":{\"content\":\"OK\"}}\n"))
			return
		}
		if r.URL.Path == "/json" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"nested":{"val":"buffered-ok"}}`))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)

		_, _ = w.Write([]byte(": heartbeat\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(30 * time.Millisecond)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(30 * time.Millisecond)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(20 * time.Millisecond)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"!\"}}]}\n\ndata: [DONE]\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer srv.Close()

	// 1. Auto-detected SSE with --extract: assembled tokens on stdout, TTFB/TTFE/TTFT on stderr
	sseExtract := runCLI(t, workDir, tmpRoot, nil,
		"-u", srv.URL+"/sse",
		"--extract", ".choices[0].delta.content",
		"--no-history",
	)
	if sseExtract.ExitCode != 0 {
		t.Fatalf("SSE extract failed (exit %d): %s", sseExtract.ExitCode, sseExtract.Stderr)
	}
	if strings.TrimSpace(sseExtract.Stdout) != "Hi!" {
		t.Errorf("expected assembled tokens 'Hi!', got %q", sseExtract.Stdout)
	}
	for _, metric := range []string{"TTFB:", "TTFE:", "TTFT:", "Events: 4"} {
		if !strings.Contains(sseExtract.Stderr, metric) {
			t.Errorf("expected %q in stderr metrics:\n%s", metric, sseExtract.Stderr)
		}
	}

	// 2. SSE with --format json (no --extract): summary must have ttfe_ms and NOT ttft_ms
	sseJSON := runCLI(t, workDir, tmpRoot, nil,
		"-u", srv.URL+"/sse",
		"--stream",
		"--format", "json",
		"--no-history",
	)
	if sseJSON.ExitCode != 0 {
		t.Fatalf("SSE json failed: %s", sseJSON.Stderr)
	}
	if !strings.Contains(sseJSON.Stdout, `"ttfb_ms"`) || !strings.Contains(sseJSON.Stdout, `"ttfe_ms"`) {
		t.Errorf("expected ttfb_ms and ttfe_ms in NDJSON summary:\n%s", sseJSON.Stdout)
	}
	if strings.Contains(sseJSON.Stdout, `"ttft_ms"`) {
		t.Errorf("unexpected ttft_ms when no token extraction was used:\n%s", sseJSON.Stdout)
	}

	// 3. Raw --stream: must show Time and TTFB, and NOT TTFE or TTFT
	rawRes := runCLI(t, workDir, tmpRoot, nil,
		"-u", srv.URL+"/raw",
		"--stream",
		"--no-history",
	)
	if rawRes.ExitCode != 0 {
		t.Fatalf("raw stream failed: %s", rawRes.Stderr)
	}
	if !strings.Contains(rawRes.Stdout, "raw-part-1 raw-part-2") || !strings.Contains(rawRes.Stdout, "TTFB:") {
		t.Errorf("unexpected raw stream stdout:\n%s", rawRes.Stdout)
	}
	if strings.Contains(rawRes.Stdout, "TTFE:") || strings.Contains(rawRes.Stdout, "TTFT:") {
		t.Errorf("raw stream must not report TTFE or TTFT:\n%s", rawRes.Stdout)
	}

	// 4. Collection saved with --stream persists stream mode for NDJSON runs
	if saveRes := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "ai/ndjson", "-u", srv.URL+"/ndjson", "--stream"); saveRes.ExitCode != 0 {
		t.Fatalf("collection save --stream failed: %s", saveRes.Stderr)
	}
	colRun := runCLI(t, workDir, tmpRoot, nil, "collection", "run", "ai/ndjson", "-x", ".message.content", "--no-history")
	if colRun.ExitCode != 0 || strings.TrimSpace(colRun.Stdout) != "Saved OK" {
		t.Fatalf("collection run --stream failed (exit %d): stdout=%q stderr=%q", colRun.ExitCode, colRun.Stdout, colRun.Stderr)
	}

	// 5. --stream against single application/json falls back to buffered --extract
	jsonFallback := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/json", "--stream", "-x", ".nested.val", "--no-history")
	if jsonFallback.ExitCode != 0 || strings.TrimSpace(jsonFallback.Stdout) != "buffered-ok" {
		t.Fatalf("--stream on single JSON failed (exit %d): stdout=%q stderr=%q", jsonFallback.ExitCode, jsonFallback.Stdout, jsonFallback.Stderr)
	}

	// 6. --stream -x against unframed text/plain fails explicitly rather than printing blank stdout
	rawExtractErr := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/raw", "--stream", "-x", ".missing", "--no-history")
	if rawExtractErr.ExitCode == 0 {
		t.Fatalf("expected nonzero exit when combining --extract with unframed raw stream, got exit 0")
	}
}

func TestCLI_Path3_AgentErgonomics_Chaining_Diff_And_CurlImport(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"token":"captured-jwt-999"}`))
		case "/me":
			if r.Header.Get("Authorization") != "Bearer captured-jwt-999" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"ok":false,"error":"unauthorized"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"user":{"id":7,"role":"admin"}}`))
		case "/semantic-fail":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":false,"error":"quota exceeded"}`))
		case "/staging/info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"env":"staging","version":1}`))
		case "/prod/info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"env":"prod","version":2}`))
		case "/bad-gateway":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(502)
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1><p>upstream down</p></body></html>`))
		}
	}))
	defer srv.Close()

	// 1. --shape + --read-only + --assert + HTML error digest
	shapeRes := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/me", "-H", "Authorization:Bearer captured-jwt-999", "--shape", "-q", "--no-history")
	if shapeRes.ExitCode != 0 || !strings.Contains(shapeRes.Stdout, "ok: bool") || !strings.Contains(shapeRes.Stdout, "role: string") {
		t.Fatalf("--shape failed (exit %d): stdout=%q stderr=%q", shapeRes.ExitCode, shapeRes.Stdout, shapeRes.Stderr)
	}

	roRes := runCLI(t, workDir, tmpRoot, nil, "-m", "POST", "-u", srv.URL+"/login", "--read-only", "--no-history")
	if roRes.ExitCode == 0 || !strings.Contains(roRes.Stderr, "--read-only") {
		t.Fatalf("expected --read-only to block POST: exit=%d stderr=%q", roRes.ExitCode, roRes.Stderr)
	}

	allowRes := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_ALLOWED_HOSTS": "only.allowed.example"}, "-u", srv.URL+"/login", "--no-history")
	if allowRes.ExitCode == 0 || !strings.Contains(allowRes.Stderr, "host allowlist") {
		t.Fatalf("expected HTTLI_ALLOWED_HOSTS to reject request: exit=%d stderr=%q", allowRes.ExitCode, allowRes.Stderr)
	}

	htmlRes := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/bad-gateway", "-q", "--no-history")
	if !strings.Contains(htmlRes.Stdout, "[HTML 502: 502 Bad Gateway]") {
		t.Fatalf("expected condensed HTML error digest, got: %q", htmlRes.Stdout)
	}

	assertFail := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/semantic-fail", "--assert", "status=200", "--assert", ".ok==true", "--no-history")
	if assertFail.ExitCode == 0 || !strings.Contains(assertFail.Stderr, "Assertion failed") {
		t.Fatalf("expected semantic assertion failure on HTTP 200, got exit=%d stderr=%q", assertFail.ExitCode, assertFail.Stderr)
	}

	// 2. --capture + --assert chaining across collection run-all without touching disk
	if r := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "flow/01-login", "-m", "POST", "-u", srv.URL+"/login", "--assert", "status=200", "--capture", "CHAIN_TOK=.token"); r.ExitCode != 0 {
		t.Fatalf("save flow/01 failed: %s", r.Stderr)
	}
	if r := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "flow/02-me", "-u", srv.URL+"/me", "-b", "{{CHAIN_TOK}}", "--assert", "status=200", "--assert", ".user.role==admin"); r.ExitCode != 0 {
		t.Fatalf("save flow/02 failed: %s", r.Stderr)
	}
	runAllRes := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "flow/", "--fail-fast", "--no-history")
	if runAllRes.ExitCode != 0 || !strings.Contains(runAllRes.Stdout, "Failed:  0") {
		t.Fatalf("captured chain run-all failed (exit %d):\nstdout:\n%s\nstderr:\n%s", runAllRes.ExitCode, runAllRes.Stdout, runAllRes.Stderr)
	}

	// 3. httli diff across isolated .env.staging and .env.prod
	if err := os.WriteFile(filepath.Join(workDir, ".env.staging"), []byte("BASE_URL="+srv.URL+"\nENV_PATH=staging\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".env.prod"), []byte("BASE_URL="+srv.URL+"\nENV_PATH=prod\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, workDir, tmpRoot, nil, "collection", "save", "ops/info", "-u", "{{BASE_URL}}/{{ENV_PATH}}/info"); r.ExitCode != 0 {
		t.Fatalf("save ops/info failed: %s", r.Stderr)
	}
	diffRes := runCLI(t, workDir, tmpRoot, nil, "diff", "ops/info", "--envs", "staging,prod", "--format", "json", "--fail-on-diff", "--no-history")
	if diffRes.ExitCode != 1 {
		t.Fatalf("expected --fail-on-diff exit 1 when staging != prod, got %d\nstdout:\n%s\nstderr:\n%s", diffRes.ExitCode, diffRes.Stdout, diffRes.Stderr)
	}
	if !strings.Contains(diffRes.Stdout, `".version"`) || !strings.Contains(diffRes.Stdout, `"equal": false`) {
		t.Fatalf("unexpected diff JSON output:\n%s", diffRes.Stdout)
	}

	// 4. import-curl + collection skill
	importRes := runCLI(t, workDir, tmpRoot, nil, "import-curl", "imported/ping", `curl -X POST https://api.example.com/v1/test -H "Authorization: Bearer literal-bad-tok" -d "{\"api_key\":\"literal-body-key\"}"`)
	if importRes.ExitCode != 0 || !strings.Contains(importRes.Stdout, "{{API_TOKEN}}") {
		t.Fatalf("import-curl failed (exit %d): stdout=%q stderr=%q", importRes.ExitCode, importRes.Stdout, importRes.Stderr)
	}
	skillRes := runCLI(t, workDir, tmpRoot, nil, "collection", "skill")
	if skillRes.ExitCode != 0 || !strings.Contains(skillRes.Stdout, "imported/ping") || !strings.Contains(skillRes.Stdout, "--shape") {
		t.Fatalf("collection skill failed (exit %d): stdout=%q stderr=%q", skillRes.ExitCode, skillRes.Stdout, skillRes.Stderr)
	}
}

func TestCLI_StreamDiagnostics_RouterFailureModes(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(30 * time.Millisecond)
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\ndata: [DONE]\n\n"))
		case "/ok-b":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"World\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":25}}\n\ndata: [DONE]\n\n"))
		case "/empty-completion":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\ndata: [DONE]\n\n"))
		case "/html-sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<!doctype html><html><title>503 Router Unavailable</title><body>restarting</body></html>"))
		case "/stall":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(500 * time.Millisecond)
		}
	}))
	defer srv.Close()

	// 1. Healthy stream with --diag --usage openai --extract --assert
	okRes := runCLI(t, workDir, tmpRoot, nil,
		"-u", srv.URL+"/ok",
		"--stream", "--diag", "--usage", "openai",
		"-x", ".choices[0].delta.content",
		"--assert", "status=200", "--assert", "tokens>0", "--assert", "output_tokens==20", "--assert", "termination==[DONE]",
		"--no-history",
	)
	if okRes.ExitCode != 0 || strings.TrimSpace(okRes.Stdout) != "Hello" {
		t.Fatalf("healthy --diag stream failed (exit %d): stdout=%q stderr=%q", okRes.ExitCode, okRes.Stdout, okRes.Stderr)
	}
	for _, want := range []string{"HTTLI · Stream Diagnostics", "Input tokens", "10", "Output tokens", "20", "Termination", "[DONE]", "Stream completed successfully"} {
		if !strings.Contains(okRes.Stderr, want) {
			t.Errorf("expected %q in diag stderr:\n%s", want, okRes.Stderr)
		}
	}

	// 2. HTTP 200 with 0 generated tokens caught by --assert tokens>0 + warning in --diag
	emptyRes := runCLI(t, workDir, tmpRoot, nil,
		"-u", srv.URL+"/empty-completion",
		"--diag", "-x", ".choices[0].delta.content", "--assert", "tokens>0", "--no-history",
	)
	if emptyRes.ExitCode == 0 || !strings.Contains(emptyRes.Stderr, "0 extracted tokens") {
		t.Fatalf("expected 0 extracted tokens failure, got exit=%d stderr=%q", emptyRes.ExitCode, emptyRes.Stderr)
	}

	// 3. Disguised HTML on HTTP 200 SSE surfaces HTML digest and fails nonzero
	htmlRes := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/html-sse", "--diag", "--no-history")
	if htmlRes.ExitCode == 0 || !strings.Contains(htmlRes.Stdout, "503 Router Unavailable") || !strings.Contains(htmlRes.Stdout, "HTML response (not SSE)") {
		t.Fatalf("expected disguised HTML detection, got exit=%d stdout=%q stderr=%q", htmlRes.ExitCode, htmlRes.Stdout, htmlRes.Stderr)
	}

	// 4. Mid-stream stall caught by --idle-timeout
	stallRes := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/stall", "--stream", "--diag", "--idle-timeout", "100ms", "--no-history")
	if stallRes.ExitCode == 0 || !strings.Contains(stallRes.Stdout, "idle stall timeout") {
		t.Fatalf("expected idle stall timeout diagnostic, got exit=%d stdout=%q stderr=%q", stallRes.ExitCode, stallRes.Stdout, stallRes.Stderr)
	}

	// 5. Positional localhost:<port>/path routes as request target without -u or http://
	localTarget := strings.Replace(strings.TrimPrefix(srv.URL, "http://"), "127.0.0.1:", "localhost:", 1) + "/ok"
	posRes := runCLI(t, workDir, tmpRoot, nil, localTarget, "--status-only", "--no-history")
	if posRes.ExitCode != 0 || strings.TrimSpace(posRes.Stdout) != "200" {
		t.Fatalf("expected positional localhost URL to succeed, got exit=%d stdout=%q stderr=%q", posRes.ExitCode, posRes.Stdout, posRes.Stderr)
	}

	// 6. collection run-all honors --stream, --usage, and stream assertions
	if r := runCLI(t, workDir, tmpRoot, nil,
		"collection", "save", "stream-suite/01-ok",
		"-u", srv.URL+"/ok",
		"--stream", "--usage", "openai", "-x", ".choices[0].delta.content",
		"--assert", "status=200", "--assert", "tokens>0", "--assert", "output_tokens==20", "--assert", "termination==[DONE]",
	); r.ExitCode != 0 {
		t.Fatalf("save stream-suite/01-ok failed: %s", r.Stderr)
	}
	runAllStream := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "stream-suite/", "--fail-fast", "--format", "json")
	if runAllStream.ExitCode != 0 || !strings.Contains(runAllStream.Stdout, `"stream_mode": "sse"`) || !strings.Contains(runAllStream.Stdout, `"output_tokens": 20`) {
		t.Fatalf("expected run-all stream JSON telemetry, got exit=%d stdout=%q stderr=%q", runAllStream.ExitCode, runAllStream.Stdout, runAllStream.Stderr)
	}

	// 7. httli diff compares two SSE streams cleanly (usage, timing, extracted tokens)
	diffStream := runCLI(t, workDir, tmpRoot, nil,
		"diff", srv.URL+"/ok", srv.URL+"/ok-b",
		"--stream", "--usage", "openai", "--format", "json", "--fail-on-diff", "--no-history",
	)
	if diffStream.ExitCode != 1 || !strings.Contains(diffStream.Stdout, `"stream_mode": "sse"`) || !strings.Contains(diffStream.Stdout, `"output_tokens": 25`) {
		t.Fatalf("expected streaming diff exit 1 with SSE telemetry, got exit=%d stdout=%q stderr=%q", diffStream.ExitCode, diffStream.Stdout, diffStream.Stderr)
	}
}

func TestCLI_HardeningSprintRegressions(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	var mu sync.Mutex
	var redirCalls int
	var destHeaders http.Header
	var textBodyReceived string
	var textCTReceived string

	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		destHeaders = r.Header.Clone()
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"dest":true}`))
	}))
	defer destSrv.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/file":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"saved":"silent-ok"}`))
		case "/stream-file":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("line1\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			_, _ = w.Write([]byte("line2\n"))
		case "/active-stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			flusher, _ := w.(http.Flusher)
			for i := 0; i < 12; i++ {
				select {
				case <-r.Context().Done():
					return
				default:
				}
				_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
				time.Sleep(30 * time.Millisecond)
			}
		case "/redir":
			mu.Lock()
			redirCalls++
			mu.Unlock()
			http.Redirect(w, r, destSrv.URL+"/land", http.StatusFound)
		case "/text":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			textBodyReceived = string(b)
			textCTReceived = r.Header.Get("Content-Type")
			mu.Unlock()
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		case "/auth/login":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"ordered-jwt"}`))
		case "/api/me":
			if r.Header.Get("Authorization") != "Bearer ordered-jwt" {
				w.WriteHeader(401)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"user":"alice"}`))
		case "/z/first":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"step":"first"}`))
		case "/a/second":
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), `"step":"first"`) {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chained":true}`))
		}
	}))
	defer srv.Close()

	// P0-1: -o file -S saves buffered & streamed responses without terminal output, and errors on write failure.
	bufOut := filepath.Join(workDir, "silent.json")
	r1 := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/file", "-o", bufOut, "-S", "--no-history")
	if r1.ExitCode != 0 || r1.Stdout != "" || r1.Stderr != "" {
		t.Fatalf("-o -S buffered unexpected output: exit=%d out=%q err=%q", r1.ExitCode, r1.Stdout, r1.Stderr)
	}
	if b, err := os.ReadFile(bufOut); err != nil || string(b) != `{"saved":"silent-ok"}` {
		t.Fatalf("unexpected buffered -o -S file: err=%v body=%q", err, string(b))
	}

	streamOut := filepath.Join(workDir, "silent_stream.txt")
	r1s := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/stream-file", "--stream", "-o", streamOut, "-S", "--no-history")
	if r1s.ExitCode != 0 || r1s.Stdout != "" || r1s.Stderr != "" {
		t.Fatalf("-o -S streamed unexpected output: exit=%d out=%q err=%q", r1s.ExitCode, r1s.Stdout, r1s.Stderr)
	}
	if b, err := os.ReadFile(streamOut); err != nil || string(b) != "line1\nline2\n" {
		t.Fatalf("unexpected streamed -o -S file: err=%v body=%q", err, string(b))
	}

	badOut := filepath.Join(workDir, "missing-dir", "out.json")
	r1err := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/file", "-o", badOut, "-S", "--no-history")
	if r1err.ExitCode == 0 || !strings.Contains(r1err.Stderr, "error saving file") {
		t.Fatalf("expected error on failed file write in silent mode, got exit=%d stderr=%q", r1err.ExitCode, r1err.Stderr)
	}

	// P0-2: Total request timeout aborts continuously active streams and surfaces partial diagnostics.
	r2 := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/active-stream", "--stream", "--diag", "-t", "120ms", "--idle-timeout", "500ms", "--no-history")
	if r2.ExitCode == 0 || !strings.Contains(r2.Stdout, "request timeout") || !strings.Contains(r2.Stderr, "request timeout") {
		t.Fatalf("expected active stream timeout with diagnostics, got exit=%d stdout=%q stderr=%q", r2.ExitCode, r2.Stdout, r2.Stderr)
	}

	// P0-3: Cross-origin redirect strips standard and custom credential headers.
	r3 := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/redir", "-L", "-b", "secret-tok", "-H", "X-API-Key: secret-key", "-H", "X-Keep: ok", "--no-history")
	if r3.ExitCode != 0 {
		t.Fatalf("redirect request failed: exit=%d stderr=%q", r3.ExitCode, r3.Stderr)
	}
	mu.Lock()
	gotDestHeaders := destHeaders.Clone()
	mu.Unlock()
	if gotDestHeaders.Get("Authorization") != "" || gotDestHeaders.Get("X-API-Key") != "" {
		t.Fatalf("redirect leaked credentials: Auth=%q X-API-Key=%q", gotDestHeaders.Get("Authorization"), gotDestHeaders.Get("X-API-Key"))
	}
	if gotDestHeaders.Get("X-Keep") != "ok" {
		t.Errorf("expected non-sensitive header preserved across redirect, got %q", gotDestHeaders.Get("X-Keep"))
	}

	// P1-4: Legitimate plain-text bodies starting with '{' or '[' succeed with non-JSON Content-Type.
	r4 := runCLI(t, workDir, tmpRoot, nil, "-m", "POST", "-u", srv.URL+"/text", "-H", "Content-Type: text/plain", "-d", "[INFO] starting {ok}", "--no-history")
	mu.Lock()
	gotTextBody := textBodyReceived
	gotTextCT := textCTReceived
	mu.Unlock()
	if r4.ExitCode != 0 || gotTextBody != "[INFO] starting {ok}" || gotTextCT != "text/plain" {
		t.Fatalf("plain-text body starting with [ failed: exit=%d ct=%q body=%q stderr=%q", r4.ExitCode, gotTextCT, gotTextBody, r4.Stderr)
	}

	// P1-5: Collection execution order handles capture dependencies and explicit --order.
	_ = runCLI(t, workDir, tmpRoot, nil, "collection", "save", "auth/login", "-m", "POST", "-u", srv.URL+"/auth/login", "--capture", "ORD_TOK=.token")
	_ = runCLI(t, workDir, tmpRoot, nil, "collection", "save", "api/me", "-u", srv.URL+"/api/me", "-b", "{{ORD_TOK}}")
	r5cap := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "--fail-fast", "--no-history")
	if r5cap.ExitCode != 0 || !strings.Contains(r5cap.Stdout, "Failed:  0") {
		t.Fatalf("capture-ordered run-all failed: exit=%d stdout=%q stderr=%q", r5cap.ExitCode, r5cap.Stdout, r5cap.Stderr)
	}

	_ = runCLI(t, workDir, tmpRoot, nil, "collection", "save", "seq/z-first", "-u", srv.URL+"/z/first", "--order", "1")
	_ = runCLI(t, workDir, tmpRoot, nil, "collection", "save", "seq/a-second", "-m", "POST", "-u", srv.URL+"/a/second", "-d", "{{HTTLI_LAST_JSON}}", "--order", "2")
	r5ord := runCLI(t, workDir, tmpRoot, nil, "collection", "run-all", "seq/", "--fail-fast", "--no-history")
	if r5ord.ExitCode != 0 || !strings.Contains(r5ord.Stdout, "Failed:  0") {
		t.Fatalf("explicit --order run-all failed: exit=%d stdout=%q stderr=%q", r5ord.ExitCode, r5ord.Stdout, r5ord.Stderr)
	}

	// P2-6: --dry-run includes request body while redacting sensitive values.
	r6 := runCLI(t, workDir, tmpRoot, nil, "-m", "POST", "-u", srv.URL+"/text", "-d", `{"user":"demo","password":"super-secret-dryrun"}`, "--dry-run")
	if r6.ExitCode != 0 || !strings.Contains(r6.Stdout, "Body:") || !strings.Contains(r6.Stdout, `"password": "***"`) || strings.Contains(r6.Stdout, "super-secret-dryrun") {
		t.Fatalf("unexpected dry-run output: exit=%d stdout=%q stderr=%q", r6.ExitCode, r6.Stdout, r6.Stderr)
	}

	// P3-9 & P3-10: Policy failure must not retry or print misleading retry/internal-env messages.
	mu.Lock()
	redirCalls = 0
	mu.Unlock()
	srvHost := strings.TrimPrefix(srv.URL, "http://")
	r9 := runCLI(t, workDir, tmpRoot, nil, "-u", srv.URL+"/redir", "-L", "--allow-hosts", srvHost, "-r", "2", "-v", "--no-history")
	mu.Lock()
	gotRedirCalls := redirCalls
	mu.Unlock()
	if r9.ExitCode == 0 || gotRedirCalls != 1 {
		t.Fatalf("expected policy block without retries (calls=%d), got exit=%d stderr=%q", gotRedirCalls, r9.ExitCode, r9.Stderr)
	}
	for _, unwanted := range []string{"↻ Retry", "network error", "retries", "Loaded env file(s) internally"} {
		if strings.Contains(r9.Stderr, unwanted) {
			t.Errorf("policy stderr contained misleading message %q:\n%s", unwanted, r9.Stderr)
		}
	}
	if !strings.Contains(r9.Stderr, "blocked by host allowlist") {
		t.Errorf("expected host allowlist error, got stderr=%q", r9.Stderr)
	}
}

func TestCLI_HelpCommandsSortedDeterministically(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)
	res := runCLI(t, workDir, tmpRoot, nil, "collection", "--help")
	if res.ExitCode != 0 {
		t.Fatalf("collection --help failed: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	idxDescribe := strings.Index(res.Stderr, "  describe ")
	idxList := strings.Index(res.Stderr, "  list ")
	idxRunAll := strings.Index(res.Stderr, "  run-all ")
	idxSave := strings.Index(res.Stderr, "  save ")
	if !(idxDescribe > 0 && idxDescribe < idxList && idxList < idxRunAll && idxRunAll < idxSave) {
		t.Errorf("expected commands sorted alphabetically, got:\n%s", res.Stderr)
	}
}

func TestCLI_TLSInsecureAndCACert(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"router":"ok"}`))
	}))
	defer tlsSrv.Close()

	caPath := filepath.Join(workDir, "router-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte("ROUTER_CA="+caPath+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Untrusted self-signed cert fails without -k or --cacert
	failRes := runCLI(t, workDir, tmpRoot, nil, "-u", tlsSrv.URL+"/v1/models", "--no-history")
	if failRes.ExitCode == 0 {
		t.Fatalf("expected TLS verification failure without -k/--cacert, got exit=0 out=%q", failRes.Stdout)
	}

	// -k / --insecure succeeds
	insecRes := runCLI(t, workDir, tmpRoot, nil, "-k", "-u", tlsSrv.URL+"/v1/models", "--raw", "--no-history")
	if insecRes.ExitCode != 0 || strings.TrimSpace(insecRes.Stdout) != `{"router":"ok"}` {
		t.Fatalf("expected -k request to succeed, got exit=%d out=%q stderr=%q", insecRes.ExitCode, insecRes.Stdout, insecRes.Stderr)
	}

	// --cacert with {{VAR}} interpolation succeeds
	caRes := runCLI(t, workDir, tmpRoot, nil, tlsSrv.URL+"/v1/models", "--cacert", "{{ROUTER_CA}}", "--raw", "--no-history")
	if caRes.ExitCode != 0 || strings.TrimSpace(caRes.Stdout) != `{"router":"ok"}` {
		t.Fatalf("expected --cacert request to succeed, got exit=%d out=%q stderr=%q", caRes.ExitCode, caRes.Stdout, caRes.Stderr)
	}

	// Missing --cacert fails with clear error
	badCaRes := runCLI(t, workDir, tmpRoot, nil, "-u", tlsSrv.URL+"/v1/models", "--cacert", filepath.Join(workDir, "missing.pem"), "--no-history")
	if badCaRes.ExitCode == 0 || !strings.Contains(badCaRes.Stderr, "failed to read --cacert") {
		t.Fatalf("expected --cacert read error, got exit=%d stderr=%q", badCaRes.ExitCode, badCaRes.Stderr)
	}
}
