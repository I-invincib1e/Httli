package output

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/styles"
)

// --- walkPath ---

func TestWalkPath_SimpleKey(t *testing.T) {
	obj := map[string]interface{}{"name": "Alice"}
	v, err := walkPath(obj, "name")
	if err != nil {
		t.Fatal(err)
	}
	if v != "Alice" {
		t.Errorf("expected 'Alice', got %v", v)
	}
}

func TestWalkPath_NestedKey(t *testing.T) {
	obj := map[string]interface{}{
		"user": map[string]interface{}{
			"id": float64(42),
		},
	}
	v, err := walkPath(obj, "user.id")
	if err != nil {
		t.Fatal(err)
	}
	if v != float64(42) {
		t.Errorf("expected 42, got %v", v)
	}
}

func TestWalkPath_ArrayIndex(t *testing.T) {
	obj := map[string]interface{}{
		"items": []interface{}{"a", "b", "c"},
	}
	v, err := walkPath(obj, "items[1]")
	if err != nil {
		t.Fatal(err)
	}
	if v != "b" {
		t.Errorf("expected 'b', got %v", v)
	}
}

func TestWalkPath_NestedWithArray(t *testing.T) {
	obj := map[string]interface{}{
		"data": map[string]interface{}{
			"users": []interface{}{
				map[string]interface{}{"name": "Bob"},
			},
		},
	}
	v, err := walkPath(obj, "data.users[0].name")
	if err != nil {
		t.Fatal(err)
	}
	if v != "Bob" {
		t.Errorf("expected 'Bob', got %v", v)
	}
}

func TestWalkPath_MissingKey(t *testing.T) {
	obj := map[string]interface{}{"name": "Alice"}
	_, err := walkPath(obj, "nothere")
	if err == nil {
		t.Error("expected error for missing key")
	}
}

func TestWalkPath_IndexOutOfRange(t *testing.T) {
	obj := map[string]interface{}{
		"items": []interface{}{"a"},
	}
	_, err := walkPath(obj, "items[5]")
	if err == nil {
		t.Error("expected error for out-of-range index")
	}
}

func TestWalkPath_EmptyPath(t *testing.T) {
	obj := map[string]interface{}{"x": 1}
	v, err := walkPath(obj, "")
	if err != nil {
		t.Fatal(err)
	}
	if v == nil {
		t.Error("expected non-nil for empty path (returns root)")
	}
}

// --- splitPath ---

func TestSplitPath_Simple(t *testing.T) {
	segs := splitPath("a.b.c")
	if len(segs) != 3 || segs[0] != "a" || segs[1] != "b" || segs[2] != "c" {
		t.Errorf("unexpected segments: %v", segs)
	}
}

func TestSplitPath_WithArrayIndex(t *testing.T) {
	segs := splitPath("data.items[0].id")
	if len(segs) != 3 || segs[1] != "items[0]" {
		t.Errorf("unexpected segments: %v", segs)
	}
}

func TestSplitPath_SingleSegment(t *testing.T) {
	segs := splitPath("name")
	if len(segs) != 1 || segs[0] != "name" {
		t.Errorf("unexpected segments: %v", segs)
	}
}

// --- parseSegment ---

func TestParseSegment_Plain(t *testing.T) {
	name, idx, has := parseSegment("data")
	if name != "data" || idx != 0 || has {
		t.Errorf("unexpected: name=%q idx=%d has=%v", name, idx, has)
	}
}

func TestParseSegment_WithIndex(t *testing.T) {
	name, idx, has := parseSegment("items[2]")
	if name != "items" || idx != 2 || !has {
		t.Errorf("unexpected: name=%q idx=%d has=%v", name, idx, has)
	}
}

func TestParseSegment_MissingClosingBracket(t *testing.T) {
	name, _, has := parseSegment("items[2")
	if has {
		t.Error("expected hasIdx=false for missing closing bracket")
	}
	if name != "items[2" {
		t.Errorf("expected raw segment returned, got %q", name)
	}
}

// --- FormatJSON ---

func TestFormatJSON_ValidJSON(t *testing.T) {
	raw := `{"a":1,"b":"two"}`
	out := FormatJSON(raw)
	if out == raw {
		t.Error("expected pretty-printed output, not same string")
	}
	if len(out) < len(raw) {
		t.Error("pretty-printed output should be longer than compact")
	}
}

func TestFormatJSON_InvalidJSON(t *testing.T) {
	raw := "not json at all"
	out := FormatJSON(raw)
	if out != raw {
		t.Errorf("expected raw string returned, got %q", out)
	}
}

func TestFormatJSON_EmptyString(t *testing.T) {
	out := FormatJSON("")
	if out != "" {
		t.Errorf("expected empty string, got %q", out)
	}
}

// --- formatSize ---

func TestFormatSize_Bytes(t *testing.T) {
	if s := formatSize(512); s != "512 B" {
		t.Errorf("expected '512 B', got %q", s)
	}
}

func TestFormatSize_Kilobytes(t *testing.T) {
	if s := formatSize(2048); s != "2.0 KB" {
		t.Errorf("expected '2.0 KB', got %q", s)
	}
}

func TestFormatSize_Megabytes(t *testing.T) {
	if s := formatSize(2 * 1024 * 1024); s != "2.0 MB" {
		t.Errorf("expected '2.0 MB', got %q", s)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() {
		os.Stdout = orig
	}()

	fn()
	_ = w.Close()

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String()
}

func TestDisplayRequest_MasksAllSecretsEvenVerbose(t *testing.T) {
	cfg := &config.Config{
		Method:      "POST",
		URL:         "https://user:urlpass@api.example.com/v1?api_key=query_secret&page=2",
		BearerToken: "bearer_secret",
		Headers: map[string]string{
			"X-API-Key": "header_api_secret",
			"Cookie":    "sid=cookie_secret; prefs=dark",
			"Accept":    "application/json",
		},
		Body:    `{"user":"demo","password":"body_password_secret"}`,
		Verbose: true,
	}

	out := captureStdout(t, func() {
		DisplayRequest(cfg, styles.New())
	})

	for _, leaked := range []string{
		"urlpass", "query_secret", "bearer_secret",
		"header_api_secret", "cookie_secret", "body_password_secret",
	} {
		if strings.Contains(out, leaked) {
			t.Errorf("DisplayRequest leaked %q in output:\n%s", leaked, out)
		}
	}
	for _, expected := range []string{
		"https://***:***@api.example.com/v1?api_key=***&page=2",
		"Authorization: Bearer ***",
		"X-API-Key: ***",
		"Cookie: sid=***; prefs=***",
		"Accept: application/json",
		`"password": "***"`,
	} {
		if !strings.Contains(out, expected) {
			t.Errorf("expected %q in output:\n%s", expected, out)
		}
	}
}

func TestDisplayResponse_VerboseMasksSetCookieAndShowsTTFB(t *testing.T) {
	cfg := &config.Config{Verbose: true}
	resp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Duration:   120 * time.Millisecond,
		TTFB:       25 * time.Millisecond,
		Headers: http.Header{
			"Set-Cookie":   {"session=resp_cookie_secret; Path=/; HttpOnly"},
			"Content-Type": {"application/json"},
		},
		Body: []byte(`{"ok":true}`),
	}

	out := captureStdout(t, func() {
		if err := DisplayResponse(cfg, resp, styles.New()); err != nil {
			t.Fatal(err)
		}
	})

	if strings.Contains(out, "resp_cookie_secret") {
		t.Fatalf("DisplayResponse leaked Set-Cookie secret:\n%s", out)
	}
	if !strings.Contains(out, "Set-Cookie: session=***; Path=/; HttpOnly") {
		t.Errorf("expected masked Set-Cookie in output:\n%s", out)
	}
	if !strings.Contains(out, "Time: 120ms") || !strings.Contains(out, "TTFB: 25ms") {
		t.Errorf("expected both Time and TTFB in verbose output:\n%s", out)
	}
}

func TestDisplayResponse_JSONIncludesTTFBMs(t *testing.T) {
	cfg := &config.Config{Format: "json"}
	resp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Duration:   95 * time.Millisecond,
		TTFB:       18 * time.Millisecond,
		Headers:    http.Header{"Set-Cookie": {"__cf_bm=secret_cookie_val; HttpOnly"}},
		Body:       []byte(`{"ok":true}`),
	}

	out := captureStdout(t, func() {
		if err := DisplayResponse(cfg, resp, styles.New()); err != nil {
			t.Fatal(err)
		}
	})

	if strings.Contains(out, "secret_cookie_val") {
		t.Fatalf("--format json leaked Set-Cookie value:\n%s", out)
	}
	if !strings.Contains(out, `"__cf_bm=***; HttpOnly"`) {
		t.Errorf("expected masked Set-Cookie in JSON headers:\n%s", out)
	}

	var parsed JSONResponse
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out)
	}
	if parsed.DurationMs != 95 || parsed.TTFBMs != 18 {
		t.Errorf("got DurationMs=%d TTFBMs=%d, want 95 and 18", parsed.DurationMs, parsed.TTFBMs)
	}
}

func TestDisplayResponse_BinaryOmittedInPrettyMode(t *testing.T) {
	cfg := &config.Config{}
	resp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Duration:   5 * time.Millisecond,
		Headers:    http.Header{"Content-Type": {"application/octet-stream"}},
		Body:       []byte{0x00, 0x01, 0x89, 0x50, 0x4e, 0x47},
	}

	out := captureStdout(t, func() {
		if err := DisplayResponse(cfg, resp, styles.New()); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "[binary response omitted") {
		t.Errorf("expected binary omitted notice, got:\n%s", out)
	}
	if strings.ContainsRune(out, '\x00') {
		t.Error("expected no raw NUL bytes in pretty output")
	}
}

func TestDisplayResponse_SilentSavesOutputFileWithoutTerminalOutput(t *testing.T) {
	outPath := t.TempDir() + "/resp.json"
	cfg := &config.Config{
		Silent:     true,
		OutputFile: outPath,
	}
	resp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Duration:   10 * time.Millisecond,
		Headers:    http.Header{"Content-Type": {"application/json"}},
		Body:       []byte(`{"saved":true}`),
	}

	out := captureStdout(t, func() {
		if err := DisplayResponse(cfg, resp, styles.New()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	if out != "" {
		t.Fatalf("expected no stdout in silent mode, got %q", out)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("expected output file to be written: %v", err)
	}
	if string(got) != `{"saved":true}` {
		t.Errorf("file body = %q, want %q", string(got), `{"saved":true}`)
	}
}

func TestDisplayResponse_SilentReturnsErrorOnWriteFailure(t *testing.T) {
	badPath := t.TempDir() + "/nonexistent_dir/resp.json"
	cfg := &config.Config{
		Silent:     true,
		OutputFile: badPath,
	}
	resp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Body:       []byte("data"),
	}

	err := DisplayResponse(cfg, resp, styles.New())
	if err == nil {
		t.Fatal("expected error when writing output file in silent mode fails")
	}
	if !strings.Contains(err.Error(), "error saving file") {
		t.Errorf("expected file save error, got: %v", err)
	}
}

func TestDisplayRequest_DryRunIncludesMaskedBody(t *testing.T) {
	cfg := &config.Config{
		Method: "POST",
		URL:    "https://api.example.com/login",
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
		Body:   `{"user":"demo","password":"dryrun-secret-pw","nested":{"accessToken":"dryrun-tok"}}`,
		DryRun: true,
	}

	out := captureStdout(t, func() {
		DisplayRequest(cfg, styles.New())
	})

	for _, secret := range []string{"dryrun-secret-pw", "dryrun-tok"} {
		if strings.Contains(out, secret) {
			t.Fatalf("DisplayRequest dry-run leaked %q:\n%s", secret, out)
		}
	}
	for _, want := range []string{"Body:", `"user": "demo"`, `"password": "***"`, `"accessToken": "***"`} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in dry-run output:\n%s", want, out)
		}
	}

	// Malformed JSON containing literal secret must still redact without leaking raw payload
	malformedCfg := &config.Config{
		Method: "POST",
		URL:    "https://api.example.com/login",
		Body:   `{"password": "malformed-secret"`,
		DryRun: true,
	}
	malOut := captureStdout(t, func() {
		DisplayRequest(malformedCfg, styles.New())
	})
	if strings.Contains(malOut, "malformed-secret") {
		t.Fatalf("dry-run leaked secret from malformed JSON:\n%s", malOut)
	}

	// Binary body is summarized rather than dumped raw
	binCfg := &config.Config{
		Method: "POST",
		URL:    "https://api.example.com/upload",
		Body:   string([]byte{0x00, 0x01, 0x02, 0x03}),
		DryRun: true,
	}
	binOut := captureStdout(t, func() {
		DisplayRequest(binCfg, styles.New())
	})
	if !strings.Contains(binOut, "[binary body omitted (4 B)]") {
		t.Errorf("expected binary body summary in dry-run, got:\n%s", binOut)
	}
}
