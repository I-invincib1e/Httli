package cmd

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_RunAll_ResponseChaining(t *testing.T) {
	for _, tc := range []struct {
		name, wantStatus, wantError string
		stepFlags, runFlags         []string
		wantExit                    int
	}{
		{
			name: "failed capture still publishes the response", wantStatus: "201",
			stepFlags: []string{"--capture", "ROW_ID=.missing"},
			runFlags:  []string{"--fail"}, wantError: "capture failed:", wantExit: 1,
		},
		{
			name: "failed assertion preserves the last good response", wantStatus: "202",
			stepFlags: []string{"--assert", "status=200"},
			wantError: "assertion failed:", wantExit: 1,
		},
		{
			name: "streamed JSON is available for assertions and captures", wantStatus: "201",
			stepFlags: []string{"--stream", "--assert", ".id=11", "--capture", "ROW_ID=.id"},
			runFlags:  []string{"--fail-fast"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, tmp := setupCLIWorkspace(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/first":
					w.WriteHeader(202)
					_, _ = io.WriteString(w, `{"id":7}`)
				case "/step":
					w.Header().Set("Content-Type", "application/x-ndjson")
					w.WriteHeader(201)
					_, _ = io.WriteString(w, "{\"id\":11}\n")
				case "/check":
					wantID := 11
					if tc.wantStatus == "202" {
						wantID = 7
					}
					var data struct{ ID int }
					if json.NewDecoder(r.Body).Decode(&data) != nil || data.ID != wantID ||
						r.Header.Get("X-Last") != tc.wantStatus ||
						(tc.wantError == "" && r.Header.Get("X-Row") != "11") {
						w.WriteHeader(400)
						return
					}
					w.WriteHeader(204)
				}
			}))
			defer srv.Close()
			save := func(name, path string, flags ...string) {
				t.Helper()
				args := append([]string{"col", "save", name, "-u", srv.URL + path}, flags...)
				if res := runCLI(t, work, tmp, nil, args...); res.ExitCode != 0 {
					t.Fatalf("save %s failed: %s", name, res.Stderr)
				}
			}
			save("01", "/first")
			save("02", "/step", tc.stepFlags...)
			checkFlags := []string{"-m", "POST", "-d", "{{HTTLI_LAST_JSON}}", "-H", "X-Last:{{HTTLI_LAST_STATUS}}"}
			if tc.wantError == "" {
				checkFlags = append(checkFlags, "-H", "X-Row:{{ROW_ID}}")
			}
			save("03", "/check", checkFlags...)
			args := append([]string{"col", "run-all", "--format", "json", "-o", "body.bin"}, tc.runFlags...)
			res := runCLI(t, work, tmp, nil, args...)
			var rows []struct {
				Status int    `json:"status_code"`
				Mode   string `json:"stream_mode"`
				Error  string
			}
			if err := json.Unmarshal([]byte(res.Stdout), &rows); err != nil || len(rows) != 3 || res.ExitCode != tc.wantExit {
				t.Fatalf("run-all exit %d, expected %d and three results: %v, %s", res.ExitCode, tc.wantExit, err, res.Stderr)
			}
			if !strings.HasPrefix(rows[1].Error, tc.wantError) || rows[2].Status != 204 || rows[2].Error != "" {
				t.Fatalf("unexpected batch rows: %+v", rows)
			}
			if tc.wantError == "" && (rows[1].Mode != "ndjson" || rows[1].Error != "") {
				t.Fatalf("unexpected stream result: %+v", rows[1])
			}
			if _, err := os.Stat(filepath.Join(work, "body.bin")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("run-all wrote a single-request output file: %v", err)
			}
		})
	}
}

func TestCLI_RunAll_FailFastHTTPBeforeCapture(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	if r := runCLI(t, work, tmp, nil, "col", "save", "busy", "-u", srv.URL, "--capture", "ROW_ID=.id"); r.ExitCode != 0 {
		t.Fatal(r.Stderr)
	}
	res := runCLI(t, work, tmp, nil, "col", "run-all", "--fail-fast")
	if res.ExitCode != 22 || !strings.Contains(res.Stdout, "HTTP 503") {
		t.Fatalf("expected fail-fast on HTTP 503, got exit %d: %s", res.ExitCode, res.Stdout)
	}
}

func TestCLI_RunAll_JUnitEmpty(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	path := filepath.Join(work, "report.xml")
	for _, prefix := range []string{"", "missing/"} {
		args := []string{"col", "run-all"}
		if prefix != "" {
			if res := runCLI(t, work, tmp, nil, "col", "save", "other", "-u", "https://example.com"); res.ExitCode != 0 {
				t.Fatal(res.Stderr)
			}
			args = append(args, prefix)
		}
		if err := os.WriteFile(path, []byte("stale"), 0644); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, work, tmp, nil, append(args, "--report-junit", "report.xml")...)
		if res.ExitCode != 0 {
			t.Fatal(res.Stderr)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("expected private report, got %v (%v)", info, err)
		}
		report, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(report), `<testsuites tests="0"`) || strings.Contains(string(report), "<testcase") {
			t.Fatalf("expected empty report for prefix %q, got %s (%v)", prefix, report, err)
		}
		res = runCLI(t, work, tmp, nil, append(args, "--report-junit", ".")...)
		if res.ExitCode == 0 || !strings.Contains(res.Stderr, "Error writing JUnit report") {
			t.Fatalf("expected report write error, got %+v", res)
		}
	}
}

func TestCLI_RunAll_JUnitBlocked(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	path := filepath.Join(work, "report.xml")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		role, want string
	}{
		{"runner", "blocked"},
		{"viewer", "viewer cannot execute"},
		{"owner", "not supported with --remote"},
	} {
		args := []string{"col", "run-all", "--report-junit=report.xml"}
		if tc.role == "owner" {
			args = append(args, "--remote")
		}
		res := runCLI(t, work, tmp, map[string]string{"HTTLI_ROLE": tc.role}, args...)
		if res.ExitCode == 0 || !strings.Contains(res.Stderr, tc.want) {
			t.Fatalf("expected %q for %s, got %+v", tc.want, tc.role, res)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
			t.Fatalf("unexpected file change for %s: %v", tc.role, err)
		}
	}
}

func TestCLI_RunAll_JUnitScrubsConnection(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	const value = "junit-test-credential"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+value {
			t.Error("missing connection authorization")
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"echo": strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")})
	}))
	defer srv.Close()
	if res := runCLI(t, work, tmp, nil, "conn", "add", "demo", "--base-url", srv.URL,
		"--auth-type", "bearer", "--token-ref", "DEMO_VALUE", "--allow-local-dev"); res.ExitCode != 0 {
		t.Fatal(res.Stderr)
	}
	if res := runCLI(t, work, tmp, nil, "col", "save", "echo", "-u", "@demo/echo", "--assert", ".echo=expected"); res.ExitCode != 0 {
		t.Fatal(res.Stderr)
	}
	res := runCLI(t, work, tmp, map[string]string{"DEMO_VALUE": value}, "col", "run-all", "--report-junit=report.xml")
	report, err := os.ReadFile(filepath.Join(work, "report.xml"))
	if err != nil || res.ExitCode != 1 || !strings.Contains(string(report), "assertion failed") || !strings.Contains(string(report), "[REDACTED]") {
		t.Fatalf("expected masked assertion failure, exit %d, read error %v", res.ExitCode, err)
	}
	if strings.Contains(string(report)+res.Stdout+res.Stderr, value) {
		t.Fatal("connection credential in batch output")
	}
}

func TestCLI_RunAll_RunsEveryAssertionAndReportsAllFailures(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `{"a":1,"b":2}`)
	}))
	defer srv.Close()

	if res := runCLI(t, work, tmp, nil, "col", "save", "multi", "-u", srv.URL,
		"--assert", "status=200", "--assert", ".a=99", "--assert", ".b=88"); res.ExitCode != 0 {
		t.Fatal(res.Stderr)
	}
	res := runCLI(t, work, tmp, nil, "col", "run-all", "--report-junit", "all-asserts.xml")
	if res.ExitCode != 1 {
		t.Fatalf("expected exit 1, got %d (stdout=%s stderr=%s)", res.ExitCode, res.Stdout, res.Stderr)
	}
	report, err := os.ReadFile(filepath.Join(work, "all-asserts.xml"))
	if err != nil {
		t.Fatal(err)
	}
	combined := res.Stdout + string(report)
	if !strings.Contains(combined, ".a=99") || !strings.Contains(combined, ".b=88") {
		t.Fatalf("expected both assertion failures in output & JUnit report:\n%s", combined)
	}
}

func TestCLI_RemoteRequestOverrides(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	for _, command := range []string{"run", "run-all"} {
		for _, flags := range [][]string{
			{"--query", "limit=10"}, {"--json=@missing"}, {"-d", "@missing"}, {"--file", "missing"},
		} {
			args := []string{"col", command, "items", "--remote", "--server", "https://example.com", "--token", "test", "-e", "prod"}
			res := runCLI(t, work, tmp, nil, append(args, flags...)...)
			if res.ExitCode == 0 || !strings.Contains(res.Stderr, "mutator") {
				t.Errorf("%s %v: wanted policy rejection, got %+v", command, flags, res)
			}
		}
	}
}

func TestWriteJUnitReportPreservesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.xml")
	link := filepath.Join(dir, "latest.xml")
	if err := os.WriteFile(target, []byte("stale"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(target), link); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"existing", "missing"} {
		if state == "missing" {
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeJUnitReportFile(link, nil); err != nil {
			t.Fatal(err)
		}
		if dest, err := os.Readlink(link); err != nil || dest != filepath.Base(target) {
			t.Fatalf("report link changed: %q (%v)", dest, err)
		}
		if data, err := os.ReadFile(target); err != nil || !strings.Contains(string(data), "<testsuites") {
			t.Fatalf("expected updated report: %q (%v)", data, err)
		}
		if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("expected private report: %v (%v)", info, err)
		}
	}
}

func TestWriteJUnitReportRejectsLinkCycle(t *testing.T) {
	link := filepath.Join(t.TempDir(), "loop.xml")
	if err := os.Symlink(link, link); err != nil {
		t.Fatal(err)
	}
	if err := writeJUnitReportFile(link, nil); err == nil {
		t.Fatal("expected symlink loop error")
	}
}
