package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCLI_BufferedOutput(t *testing.T) {
	const payload = `{"items":[{"name":"oak","age":7},{"name":"elm"}]}`
	const binary = "\x00\xff\r\n\x80\x00"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/binary":
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, binary)
		case "/text":
			io.WriteString(w, "é雪xy")
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("X-Color", "red, green")
			w.Header().Add("X-Color", "blue")
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, payload)
		}
	}))
	defer srv.Close()

	workDir, tmpRoot := setupCLIWorkspace(t)
	run := func(t *testing.T, path string, flags ...string) string {
		t.Helper()
		args := append([]string{srv.URL + path, "--no-history"}, flags...)
		res := runCLI(t, workDir, tmpRoot, nil, args...)
		if res.ExitCode != 0 || res.Stderr != "" {
			t.Fatalf("exit %d, stderr %q", res.ExitCode, res.Stderr)
		}
		return res.Stdout
	}

	t.Run("json", func(t *testing.T) {
		out := run(t, "/", "--format", "json")
		var got struct {
			OK         bool
			Status     int
			StatusText string `json:"status_text"`
			Headers    http.Header
			Body       struct{ Items []struct{ Name string } }
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if !got.OK || got.Status != 201 || got.StatusText != "201 Created" {
			t.Errorf("unexpected status in %s", out)
		}
		if !slices.Equal(got.Headers.Values("X-Color"), []string{"red, green", "blue"}) {
			t.Errorf("unexpected repeated headers: %v", got.Headers)
		}
		if len(got.Body.Items) != 2 || got.Body.Items[1].Name != "elm" {
			t.Errorf("unexpected JSON body: %+v", got.Body)
		}
	})

	for _, tc := range []struct {
		name, path string
		flags      []string
		want       string
	}{
		{"shape", "/", []string{"--shape", "--quiet"}, "{items: [{age?: number, name: string}] (len=2)}\n"},
		{"extract", "/", []string{"--extract", ".items[1].name", "--format", "json"}, "elm\n"},
		{"raw", "/binary", []string{"--raw"}, binary},
		{"utf8", "/text", []string{"--raw", "--max-bytes", "4"}, "é\n... [truncated: showing 2 of 7 bytes — use -o <file> to save full response]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(t, tc.path, tc.flags...); got != tc.want {
				t.Errorf("stdout = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("extractOutOfRange", func(t *testing.T) {
		res := runCLI(t, workDir, tmpRoot, nil, srv.URL, "--no-history", "--extract", ".items[2]")
		if res.ExitCode != 1 || res.Stdout != "" || !strings.Contains(res.Stderr, "index 2 out of range") {
			t.Fatalf("unexpected extraction result: %+v", res)
		}
	})

	t.Run("silentFile", func(t *testing.T) {
		path := filepath.Join(workDir, "body.bin")
		if got := run(t, "/binary", "--raw", "--max-bytes", "2", "-o", path, "--silent"); got != "" {
			t.Errorf("unexpected stdout: %q", got)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != binary {
			t.Errorf("saved bytes = %x, want %x", data, binary)
		}
	})
}

func TestCLI_JSONAndQueryFlags(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/items" {
			if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
				t.Errorf("unexpected method/headers: %s %v", r.Method, r.Header)
			}
			if body, err := io.ReadAll(r.Body); err != nil || string(body) != `{"hello":"world"}` {
				t.Errorf("unexpected body: %q (%v)", body, err)
			}
		}
		_, _ = io.WriteString(w, r.URL.RawQuery)
	}))
	defer srv.Close()

	res := runCLI(t, workDir, tmpRoot, nil,
		"-m", "POST", srv.URL+"/items",
		"--query", "q=hello world", "--query", "tag=a&b",
		"--json", `{"hello":"world"}`, "--raw", "--no-history",
	)
	if res.ExitCode != 0 {
		t.Fatalf("unexpected exit %d: %s", res.ExitCode, res.Stderr)
	}
	if strings.TrimSpace(res.Stdout) != "q=hello+world&tag=a%26b" {
		t.Fatalf("unexpected URL-encoded query: %q", res.Stdout)
	}

	// Collection save + runner lock blocks --query and --json overrides
	if r := runCLI(t, workDir, tmpRoot, nil, "col", "save", "items/search", "-u", srv.URL+"/search", "--query", "source={{SRC}}"); r.ExitCode != 0 {
		t.Fatalf("col save failed: %s", r.Stderr)
	}
	if r := runCLI(t, workDir, tmpRoot, map[string]string{"SRC": "cli test"}, "col", "run", "items/search", "--raw", "--no-history"); r.ExitCode != 0 || strings.TrimSpace(r.Stdout) != "source=cli+test" {
		t.Fatalf("col run interpolated query failed: exit=%d query=%q stderr=%s", r.ExitCode, r.Stdout, r.Stderr)
	}
	for _, flag := range [][]string{{"--query", "evil=1"}, {"--json", `{"x":1}`}, {"--retry-unsafe"}} {
		args := append([]string{"col", "run", "items/search"}, flag...)
		r := runCLI(t, workDir, tmpRoot, map[string]string{"HTTLI_ROLE": "runner"}, args...)
		if r.ExitCode == 0 {
			t.Fatalf("expected runner lock to block %v", flag)
		}
	}
}

func TestCLI_SavedQueryTargets(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.RawQuery)
	}))
	defer srv.Close()
	if res := runCLI(t, work, tmp, nil, "conn", "add", "demo", "--base-url", srv.URL, "--allow-local-dev"); res.ExitCode != 0 {
		t.Fatal(res.Stderr)
	}
	for _, tc := range []struct{ name, flag, target, want string }{
		{"connection", "--conn", "demo", "limit=10"},
		{"template", "-u", "{{ITEM_URL}}", "page=1&limit=10"},
	} {
		if res := runCLI(t, work, tmp, nil, "col", "save", tc.name, tc.flag, tc.target, "--query", "limit=10"); res.ExitCode != 0 {
			t.Fatal(res.Stderr)
		}
		res := runCLI(t, work, tmp, map[string]string{"ITEM_URL": srv.URL + "/items?page=1#top"}, "col", "run", tc.name, "--raw", "--no-history")
		if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != tc.want {
			t.Errorf("%s: wanted %q, got %+v", tc.name, tc.want, res)
		}
	}
}

func TestCLI_ReplaceURLDropsSavedQuery(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.RawQuery)
	}))
	defer srv.Close()
	if res := runCLI(t, work, tmp, nil, "col", "save", "items", "-u", "{{OLD_URL}}", "--query", "limit=10"); res.ExitCode != 0 {
		t.Fatal(res.Stderr)
	}
	env := map[string]string{"NEW_URL": srv.URL}
	for _, command := range []string{"run", "update"} {
		res := runCLI(t, work, tmp, env, "col", command, "items", "-u", "{{NEW_URL}}", "--query", "page=2", "--raw")
		if command == "update" && res.ExitCode == 0 {
			res = runCLI(t, work, tmp, env, "col", "run", "items", "--raw")
		}
		if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "page=2" {
			t.Errorf("%s: unexpected replacement query %+v", command, res)
		}
	}
}
