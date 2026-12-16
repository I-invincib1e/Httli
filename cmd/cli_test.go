package cmd

import (
	"encoding/json"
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
)

var testBinPath string

func TestMain(m *testing.M) {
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

	histPath := filepath.Join(workDir, ".httli", "history.json")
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
