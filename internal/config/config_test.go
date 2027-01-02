package config

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

// --- ParseHeaderList ---

func TestParseHeaderList_Basic(t *testing.T) {
	h, err := ParseHeaderList([]string{"Content-Type:application/json", "Authorization:Bearer tok"})
	if err != nil {
		t.Fatal(err)
	}
	if h["Content-Type"] != "application/json" {
		t.Errorf("expected 'application/json', got %q", h["Content-Type"])
	}
	if h["Authorization"] != "Bearer tok" {
		t.Errorf("expected 'Bearer tok', got %q", h["Authorization"])
	}
}

func TestParseHeaderList_Empty(t *testing.T) {
	h, err := ParseHeaderList([]string{""})
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 0 {
		t.Errorf("expected empty headers, got %v", h)
	}
}

func TestParseHeaderList_MissingValue(t *testing.T) {
	h, err := ParseHeaderList([]string{"Key:"})
	if err != nil {
		t.Fatal(err)
	}
	if h["Key"] != "" {
		t.Errorf("expected empty value, got %q", h["Key"])
	}
}

func TestParseHeaderList_PreservesCommasInValues(t *testing.T) {
	cases := []struct {
		input string
		key   string
		want  string
	}{
		{
			input: "Accept: text/html,application/xhtml+xml,application/xml;q=0.9",
			key:   "Accept",
			want:  "text/html,application/xhtml+xml,application/xml;q=0.9",
		},
		{
			input: "If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT",
			key:   "If-Modified-Since",
			want:  "Wed, 21 Oct 2015 07:28:00 GMT",
		},
		{
			input: "X-Callback: https://a.example.com,https://b.example.com",
			key:   "X-Callback",
			want:  "https://a.example.com,https://b.example.com",
		},
		{
			input: `X-Meta: {"a":1,"b":2}`,
			key:   "X-Meta",
			want:  `{"a":1,"b":2}`,
		},
	}

	for _, tc := range cases {
		h, err := ParseHeaderList([]string{tc.input})
		if err != nil {
			t.Fatalf("ParseHeaderList(%q) error: %v", tc.input, err)
		}
		if h[tc.key] != tc.want {
			t.Errorf("ParseHeaderList(%q)[%q] = %q, want %q", tc.input, tc.key, h[tc.key], tc.want)
		}
	}
}

func TestParseFlags_RepeatableHeaders(t *testing.T) {
	cfg, err := ParseFlags([]string{
		"-H", "Accept: text/html,application/json",
		"--header", "X-One: 1",
		"-H", "X-Two: 2",
		"-u", "https://example.com",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Headers["Accept"] != "text/html,application/json" {
		t.Errorf("Accept = %q", cfg.Headers["Accept"])
	}
	if cfg.Headers["X-One"] != "1" || cfg.Headers["X-Two"] != "2" {
		t.Errorf("unexpected repeatable headers: %v", cfg.Headers)
	}
}

func TestParseFlags_InvalidHeaderReturnsError(t *testing.T) {
	if _, err := ParseFlags([]string{"-H", "MalformedNoColon", "-u", "https://example.com"}); err == nil {
		t.Error("expected error for malformed header without colon")
	}
}

func TestApplyOverrides_CaseInsensitiveHeaderOverride(t *testing.T) {
	base := &Config{
		Headers: map[string]string{"Content-Type": "application/json"},
	}
	run := &Config{
		Headers: map[string]string{"content-type": "text/plain"},
	}
	base.ApplyOverrides(run)
	if len(base.Headers) != 1 || base.Headers["content-type"] != "text/plain" {
		t.Errorf("expected case-insensitive header replacement, got %v", base.Headers)
	}
}

// --- InterpolateAll ---

func TestInterpolateAll_HappyPath(t *testing.T) {
	os.Setenv("TEST_URL", "https://example.com")
	defer os.Unsetenv("TEST_URL")

	cfg := &Config{
		URL:              "{{TEST_URL}}/api",
		IgnoreMissingEnv: false,
	}
	if err := cfg.InterpolateAll(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.URL != "https://example.com/api" {
		t.Errorf("expected interpolated URL, got %q", cfg.URL)
	}
}

func TestInterpolateAll_MissingVar_Strict(t *testing.T) {
	os.Unsetenv("MISSING_VAR_XYZ")
	cfg := &Config{
		URL:              "{{MISSING_VAR_XYZ}}",
		IgnoreMissingEnv: false,
	}
	err := cfg.InterpolateAll()
	if err == nil {
		t.Error("expected error for missing var in strict mode")
	}
}

func TestInterpolateAll_MissingVar_IgnoreMissing(t *testing.T) {
	os.Unsetenv("MISSING_VAR_XYZ")
	cfg := &Config{
		URL:              "{{MISSING_VAR_XYZ}}",
		IgnoreMissingEnv: true,
	}
	if err := cfg.InterpolateAll(); err != nil {
		t.Fatalf("unexpected error in ignore-missing mode: %v", err)
	}
	// Should leave placeholder unchanged
	if cfg.URL != "{{MISSING_VAR_XYZ}}" {
		t.Errorf("expected placeholder to remain, got %q", cfg.URL)
	}
}

func TestInterpolateAll_Headers(t *testing.T) {
	os.Setenv("MY_TOKEN", "secret")
	defer os.Unsetenv("MY_TOKEN")

	cfg := &Config{
		URL: "https://example.com",
		Headers: map[string]string{
			"Authorization": "Bearer {{MY_TOKEN}}",
		},
	}
	if err := cfg.InterpolateAll(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Headers["Authorization"] != "Bearer secret" {
		t.Errorf("expected 'Bearer secret', got %q", cfg.Headers["Authorization"])
	}
}

// --- ApplyOverrides ---

func TestApplyOverrides_TimeoutDefault_NotOverridden(t *testing.T) {
	base := &Config{Timeout: 10 * time.Second}
	run := &Config{Timeout: 30 * time.Second} // default — should not override
	base.ApplyOverrides(run)
	if base.Timeout != 10*time.Second {
		t.Errorf("expected base timeout 10s preserved, got %v", base.Timeout)
	}
}

func TestApplyOverrides_TimeoutCustom_Overrides(t *testing.T) {
	base := &Config{Timeout: 10 * time.Second}
	run := &Config{Timeout: 5 * time.Second}
	base.ApplyOverrides(run)
	if base.Timeout != 5*time.Second {
		t.Errorf("expected timeout overridden to 5s, got %v", base.Timeout)
	}
}

func TestApplyOverrides_Flags(t *testing.T) {
	base := &Config{
		Headers: map[string]string{"Accept": "application/json"},
	}
	run := &Config{
		Verbose:         true,
		Quiet:           true,
		StatusOnly:      true,
		Fail:            true,
		FailFast:        true,
		NoHistory:       true,
		RetryBackoff:    true,
		FollowRedirects: true,
		Retry:           3,
		RetryDelay:      5,
		BearerToken:     "{{TOKEN}}",
		OutputFile:      "out.json",
		Headers:         map[string]string{"X-Test": "1"},
	}
	base.ApplyOverrides(run)
	if !base.Verbose || !base.Quiet || !base.StatusOnly || !base.NoHistory || !base.FollowRedirects {
		t.Error("bool flags not applied by ApplyOverrides")
	}
	if !base.Fail || !base.FailFast || !base.RetryBackoff {
		t.Error("fail/failfast/backoff flags not applied by ApplyOverrides")
	}
	if base.Retry != 3 || base.RetryDelay != 5 {
		t.Error("int fields not applied by ApplyOverrides")
	}
	if base.BearerToken != "{{TOKEN}}" || base.OutputFile != "out.json" {
		t.Error("string override fields not applied by ApplyOverrides")
	}
	if base.Headers["Accept"] != "application/json" || base.Headers["X-Test"] != "1" {
		t.Errorf("expected merged headers, got %v", base.Headers)
	}
}

func TestParseFlags_NoHistory(t *testing.T) {
	cfg, err := ParseFlags([]string{"--no-history", "-u", "https://example.com"})
	if err != nil {
		t.Fatalf("--no-history caused error: %v", err)
	}
	if !cfg.NoHistory {
		t.Error("expected NoHistory=true")
	}
}

// --- ParseFlags ---

func TestParseFlags_Defaults(t *testing.T) {
	cfg, err := ParseFlags([]string{"-u", "https://example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Method != "GET" {
		t.Errorf("expected default method GET, got %q", cfg.Method)
	}
	if cfg.Timeout != 30*time.Second {
		t.Errorf("expected default timeout 30s, got %v", cfg.Timeout)
	}
	if cfg.URL != "https://example.com" {
		t.Errorf("expected URL, got %q", cfg.URL)
	}
}

func TestParseFlags_FailFastRegistered(t *testing.T) {
	// This would have caused os.Exit with the old ExitOnError
	cfg, err := ParseFlags([]string{"--fail-fast"})
	if err != nil {
		t.Fatalf("--fail-fast caused error: %v", err)
	}
	if !cfg.FailFast {
		t.Error("expected FailFast=true")
	}
}

func TestParseFlags_RetryBackoffRegistered(t *testing.T) {
	cfg, err := ParseFlags([]string{"--retry-backoff", "--retry", "3"})
	if err != nil {
		t.Fatalf("--retry-backoff caused error: %v", err)
	}
	if !cfg.RetryBackoff {
		t.Error("expected RetryBackoff=true")
	}
	if cfg.Retry != 3 {
		t.Errorf("expected Retry=3, got %d", cfg.Retry)
	}
}

func TestParseFlags_MethodUppercased(t *testing.T) {
	cfg, err := ParseFlags([]string{"-m", "post", "-u", "https://example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Method != "POST" {
		t.Errorf("expected method uppercased to POST, got %q", cfg.Method)
	}
}

func TestParseFlags_TLSFlagsAndOverrides(t *testing.T) {
	pos, flags := SplitPositionalAndFlags([]string{"https://router.local/v1/models", "--cacert", "./ca.pem", "-k"})
	if pos != "https://router.local/v1/models" {
		t.Fatalf("expected positional URL, got %q", pos)
	}

	cfg, err := ParseFlagsNoEnv(append(flags, "-u", pos))
	if err != nil {
		t.Fatalf("ParseFlagsNoEnv failed: %v", err)
	}
	if !cfg.Insecure || cfg.CACert != "./ca.pem" {
		t.Fatalf("expected Insecure=true & CACert=./ca.pem, got Insecure=%v CACert=%q", cfg.Insecure, cfg.CACert)
	}
	if !cfg.HasFlag("insecure") || !cfg.HasFlag("cacert") {
		t.Fatalf("expected SetFlags to track insecure and cacert, got %v", cfg.SetFlags)
	}

	base := &Config{CACert: "{{CA_PATH}}"}
	err = base.InterpolateAllWithLookup(func(k string) (string, bool) {
		if k == "CA_PATH" {
			return "/etc/ssl/router.pem", true
		}
		return "", false
	})
	if err != nil || base.CACert != "/etc/ssl/router.pem" {
		t.Fatalf("expected interpolated CACert, got %q (err=%v)", base.CACert, err)
	}

	base.ApplyOverrides(cfg)
	if !base.Insecure || base.CACert != "./ca.pem" {
		t.Fatalf("ApplyOverrides failed to apply TLS flags: %+v", base)
	}
}

func TestParseFlags_JSONAndQuery(t *testing.T) {
	// --json sets body + Content-Type/Accept headers when unset
	cfg, err := ParseFlagsNoEnv([]string{"-m", "POST", "-u", "https://api.example.com/items", "--json", `{"name":"ada"}`})
	if err != nil {
		t.Fatalf("ParseFlagsNoEnv --json failed: %v", err)
	}
	if cfg.Body != `{"name":"ada"}` {
		t.Errorf("Body = %q", cfg.Body)
	}
	if cfg.Headers["Content-Type"] != "application/json" || cfg.Headers["Accept"] != "application/json" {
		t.Errorf("expected JSON headers, got %+v", cfg.Headers)
	}

	// Explicit -H Content-Type / Accept takes precedence over --json defaults
	customCfg, err := ParseFlagsNoEnv([]string{
		"-u", "https://api.example.com/items",
		"--json", `{"name":"ada"}`,
		"-H", "Content-Type: application/merge-patch+json",
		"-H", "Accept: */*",
	})
	if err != nil {
		t.Fatalf("ParseFlagsNoEnv custom headers + --json failed: %v", err)
	}
	if customCfg.Headers["Content-Type"] != "application/merge-patch+json" || customCfg.Headers["Accept"] != "*/*" {
		t.Errorf("explicit headers overridden: %+v", customCfg.Headers)
	}

	// Invalid/empty/conflicting --json flags fail clearly
	for _, bad := range [][]string{
		{"-u", "https://example.com", "--json", "{bad json}"},
		{"-u", "https://example.com", "--json", ""},
		{"-u", "https://example.com", "--json", `{"a":1}`, "-d", `{"a":2}`},
	} {
		if _, err := ParseFlagsNoEnv(bad); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}

	// --query is repeatable, URL-encoded, preserves existing query/fragment, and works with SplitPositionalAndFlags
	pos, flags := SplitPositionalAndFlags([]string{
		"--query", "q=hello world",
		"--query", "tag=a&b=c",
		"--json", `{"ok":true}`,
		"https://api.example.com/search?page=1#top",
	})
	if pos != "https://api.example.com/search?page=1#top" {
		t.Fatalf("SplitPositionalAndFlags pos = %q", pos)
	}
	qCfg, err := ParseFlagsNoEnv(append(flags, "-u", pos))
	if err != nil {
		t.Fatalf("ParseFlagsNoEnv --query failed: %v", err)
	}
	wantURL := "https://api.example.com/search?page=1&q=hello+world&tag=a%26b%3Dc#top"
	if qCfg.URL != wantURL {
		t.Errorf("URL = %q, want %q", qCfg.URL, wantURL)
	}

	// Invalid --query flags rejected
	for _, bad := range [][]string{
		{"-u", "https://example.com", "--query", "missingequals"},
		{"-u", "https://example.com", "--query", "=value"},
	} {
		if _, err := ParseFlagsNoEnv(bad); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}

	// Help output lists --json and --query
	var help bytes.Buffer
	PrintUsageTo(&help)
	for _, flag := range []string{"--json", "--query", "--retry-unsafe"} {
		if !strings.Contains(help.String(), flag) {
			t.Errorf("httli --help missing %s", flag)
		}
	}
}

func TestIsIdempotentMethod(t *testing.T) {
	for _, m := range []string{"", "GET", "get", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"} {
		if !IsIdempotentMethod(m) {
			t.Errorf("IsIdempotentMethod(%q) = false, want true", m)
		}
	}
	for _, m := range []string{"POST", "post", "PATCH", "CONNECT"} {
		if IsIdempotentMethod(m) {
			t.Errorf("IsIdempotentMethod(%q) = true, want false", m)
		}
	}
}
