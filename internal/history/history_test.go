package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/redact"
)

func setupLocalHistoryDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	tmpDir := filepath.Join(root, "work")
	homeDir := filepath.Join(root, "home")
	httliDir := filepath.Join(tmpDir, ".httli")
	for _, d := range []string{httliDir, homeDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("HTTLI_HOME", "")
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})
	return historyPath()
}

func TestRecord_MetadataOnlyAndSanitized(t *testing.T) {
	histFile := setupLocalHistoryDir(t)

	cfg := &config.Config{
		Method:      "POST",
		URL:         "https://user:superpass@api.example.com/login?page=2&api_key=secret_key_val",
		Headers:     map[string]string{"Authorization": "Bearer super_secret_token", "X-API-Key": "another_secret"},
		Body:        `{"password":"my_plaintext_password"}`,
		BearerToken: "super_secret_token",
		BasicAuth:   "user:superpass",
	}

	Record(cfg, 200, 42)

	rawBytes, err := os.ReadFile(histFile)
	if err != nil {
		t.Fatalf("expected history.json to be written: %v", err)
	}
	raw := string(rawBytes)

	for _, forbidden := range []string{
		"super_secret_token",
		"another_secret",
		"my_plaintext_password",
		"superpass",
		"secret_key_val",
		`"headers"`,
		`"body"`,
		`"bearer_token"`,
		`"basic_auth"`,
	} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("history.json unexpectedly contains %q:\n%s", forbidden, raw)
		}
	}

	var entries []Entry
	if err := json.Unmarshal(rawBytes, &entries); err != nil {
		t.Fatalf("invalid JSON in history.json: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	wantURL := "https://api.example.com/login?page=2&api_key=REDACTED"
	if entries[0].URL != wantURL {
		t.Errorf("URL = %q, want %q", entries[0].URL, wantURL)
	}
	if entries[0].Method != "POST" || entries[0].Status != 200 || entries[0].DurationMs != 42 {
		t.Errorf("unexpected metadata entry: %+v", entries[0])
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(histFile)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Errorf("expected 0600 permissions on history.json, got %o", perm)
		}
	}
}

func TestRecord_NoHistorySkipsWriting(t *testing.T) {
	histFile := setupLocalHistoryDir(t)

	cfg := &config.Config{
		Method:    "GET",
		URL:       "https://api.example.com/secret-endpoint",
		NoHistory: true,
	}
	Record(cfg, 200, 10)

	if _, err := os.Stat(histFile); !os.IsNotExist(err) {
		t.Fatalf("expected history.json not to exist when NoHistory=true, stat err=%v", err)
	}
}

func TestGetAndClear(t *testing.T) {
	setupLocalHistoryDir(t)

	Record(&config.Config{Method: "GET", URL: "https://api.example.com/one"}, 200, 15)
	entry, err := Get(1)
	if err != nil {
		t.Fatalf("Get(1) failed: %v", err)
	}
	if entry.URL != "https://api.example.com/one" {
		t.Errorf("unexpected entry URL: %q", entry.URL)
	}

	if err := Clear(); err != nil {
		t.Fatalf("Clear() failed: %v", err)
	}
	// Clear should be idempotent
	if err := Clear(); err != nil {
		t.Fatalf("second Clear() failed: %v", err)
	}
}

func TestRecordWithScrubber_PathAndUnlistedQuerySecrets(t *testing.T) {
	histFile := setupLocalHistoryDir(t)

	pathSecret := "botsecret_token_987654"
	querySecret := "unlisted_k_secret_12345"
	scrubber := redact.NewScrubber(redact.SecretProviderFunc(func() []string {
		return []string{pathSecret, querySecret}
	}))

	cfg := &config.Config{
		Method: "GET",
		URL:    "https://api.telegram.org/" + pathSecret + "/getMe?k=" + querySecret + "&page=1&api_key=known_param_secret",
	}

	RecordWithScrubber(cfg, 200, 33, scrubber)

	rawBytes, err := os.ReadFile(histFile)
	if err != nil {
		t.Fatalf("read history.json: %v", err)
	}
	raw := string(rawBytes)

	for _, leaked := range []string{pathSecret, querySecret, "known_param_secret"} {
		if strings.Contains(raw, leaked) {
			t.Fatalf("history.json leaked secret %q:\n%s", leaked, raw)
		}
	}

	var entries []Entry
	if err := json.Unmarshal(rawBytes, &entries); err != nil {
		t.Fatalf("unmarshal history.json: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 history entry, got %d", len(entries))
	}
	gotURL := entries[0].URL
	wantURL := "https://api.telegram.org/[REDACTED]/getMe?k=[REDACTED]&page=1&api_key=REDACTED"
	if gotURL != wantURL {
		t.Fatalf("scrubbed history URL = %q, want %q", gotURL, wantURL)
	}
}
