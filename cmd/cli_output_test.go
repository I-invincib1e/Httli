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
