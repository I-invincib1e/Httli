package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCLI_StreamParity(t *testing.T) {
	workDir, tmpRoot := setupCLIWorkspace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			io.WriteString(w, ": heartbeat\r\n\r\nid: 7\r\nevent: answer\r\ndata: {\"value\":\r\ndata: \"雪\"}\r\n\r\nid: bad\x00id\ndata: [DONE]")
		case "/usage":
			w.Header().Set("Content-Type", "application/x-ndjson")
			io.WriteString(w, "{\"usage\":{\"input_tokens\":15}}\n\n{\"usage\":{\"output_tokens\":6}}")
		case "/binary":
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte{0xff, 'a'})
		case "/sse-error":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\nevent: error\ndata: {\"error\":{\"message\":\"upstream fail\"}}\n\ndata: [DONE]\n\n")
		case "/sse-trunc":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\n")
		}
	}))
	defer srv.Close()

	run := func(t *testing.T, path string, flags ...string) cliResult {
		t.Helper()
		args := append([]string{srv.URL + path, "--stream", "--no-history"}, flags...)
		res := runCLI(t, workDir, tmpRoot, nil, args...)
		if res.ExitCode != 0 {
			t.Fatalf("exit %d, stderr %q", res.ExitCode, res.Stderr)
		}
		return res
	}

	t.Run("multilineSSE", func(t *testing.T) {
		res := run(t, "/events", "--format", "json")
		var records []struct {
			Type, Event, ID, Termination string
			Events                       int
			Data                         any
		}
		lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
		if err := json.Unmarshal([]byte("["+strings.Join(lines, ",")+"]"), &records); err != nil {
			t.Fatal(err)
		}
		if len(records) != 3 || records[0].Type != "event" || records[0].ID != "7" || records[0].Event != "answer" ||
			records[1].ID != "7" || records[1].Event != "message" || records[1].Data != "[DONE]" ||
			records[2].Type != "summary" || records[2].Events != 2 || records[2].Termination != "[DONE]" {
			t.Fatalf("unexpected SSE records: %s", res.Stdout)
		}
		if obj, ok := records[0].Data.(map[string]any); !ok || obj["value"] != "雪" {
			t.Fatalf("unexpected multi-line data: %v", records[0].Data)
		}
	})

	t.Run("usagePaths", func(t *testing.T) {
		for _, spec := range []string{"openai", ".usage.prompt_tokens,.usage.completion_tokens"} {
			out := run(t, "/usage", "--format", "json", "--usage", spec).Stdout
			lines := strings.Split(strings.TrimSpace(out), "\n")
			var last struct {
				Events int
				Usage  map[string]any
			}
			if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
				t.Fatal(err)
			}
			if last.Events != 2 {
				t.Fatalf("unexpected NDJSON event count: %s", out)
			}
			if spec == "openai" {
				if last.Usage["input_tokens"] != float64(15) || last.Usage["output_tokens"] != float64(6) {
					t.Fatalf("missing preset usage: %s", out)
				}
			} else if last.Usage != nil {
				t.Fatalf("explicit paths unexpectedly collected other counters: %s", out)
			}
		}
	})

	t.Run("binaryWithTextMime", func(t *testing.T) {
		res := run(t, "/binary", "--quiet")
		if res.Stdout != "" || !strings.Contains(res.Stderr, "binary stream omitted") {
			t.Fatalf("unexpected binary output: %+v", res)
		}
		if got := run(t, "/binary", "--raw"); got.Stdout != "\xffa" || got.Stderr != "" {
			t.Fatalf("raw output changed bytes: %+v", got)
		}
	})

	t.Run("sseErrorExitsNonzero", func(t *testing.T) {
		res := runCLI(t, workDir, tmpRoot, nil, srv.URL+"/sse-error", "--stream", "--diag", "--no-history")
		if res.ExitCode == 0 {
			t.Fatalf("expected nonzero exit on SSE error event, got 0 (stdout=%q)", res.Stdout)
		}
		if strings.Contains(res.Stdout, "Stream completed successfully") || !strings.Contains(res.Stdout, "Stream failed with 1 error event(s)") {
			t.Fatalf("unexpected diagnostics output: %q", res.Stdout)
		}
	})

	t.Run("sseTruncationDiagAndAssert", func(t *testing.T) {
		res := run(t, "/sse-trunc", "--diag")
		if strings.Contains(res.Stdout, "Stream completed successfully") ||
			!strings.Contains(res.Stdout, "max_tokens") ||
			!strings.Contains(res.Stdout, "Stream truncated (max_tokens)") {
			t.Fatalf("expected truncated stop_reason diagnostics, got: %q", res.Stdout)
		}
		failRes := runCLI(t, workDir, tmpRoot, nil, srv.URL+"/sse-trunc", "--stream", "--diag", "--assert", "!truncated", "--no-history")
		if failRes.ExitCode == 0 || !strings.Contains(failRes.Stderr, "Assertion failed") {
			t.Fatalf("expected assertion failure on truncated stream, got exit=%d stderr=%q", failRes.ExitCode, failRes.Stderr)
		}
	})
}

func TestCLI_NDJSONErrorValues(t *testing.T) {
	work, tmp := setupCLIWorkspace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, `{"error":false,"result":"ready"}
{"error":0}
{"error":" "}
{"error":[]}
{"error":{}}
`)
		case "/explicit":
			_, _ = io.WriteString(w, `{"type":"error","error":false}`)
		case "/failure":
			_, _ = io.WriteString(w, `{"error":{"message":"failed\n\u001b[31mred"}}`)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct {
		path    string
		exit    int
		message string
	}{
		{"/ok", 0, ""},
		{"/explicit", 1, "error event"},
		{"/failure", 1, `failed\n\x1b[31mred`},
	} {
		res := runCLI(t, work, tmp, nil, srv.URL+tc.path, "--stream", "--no-history")
		if res.ExitCode != tc.exit || !strings.Contains(res.Stderr, tc.message) || strings.Contains(res.Stderr, "failed\n") {
			t.Errorf("%s: unexpected result %+v", tc.path, res)
		}
	}
}
