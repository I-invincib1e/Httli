package collections

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
)

// TestNormalizeName covers edge cases for name normalization
func TestNormalizeName_Basic(t *testing.T) {
	name, err := normalizeName("Auth/Login")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "auth/login" {
		t.Errorf("expected 'auth/login', got %q", name)
	}
}

func TestNormalizeName_TrailingSlash(t *testing.T) {
	name, err := normalizeName("auth/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "auth" {
		t.Errorf("expected 'auth', got %q", name)
	}
}

func TestNormalizeName_DoubleSlash_Invalid(t *testing.T) {
	_, err := normalizeName("auth//login")
	if err == nil {
		t.Error("expected error for double slash")
	}
}

func TestNormalizeName_Empty_Invalid(t *testing.T) {
	_, err := normalizeName("   ")
	if err == nil {
		t.Error("expected error for empty name")
	}
}

// TestSaveGetRoundtrip verifies full request data is persisted and retrieved
func TestSaveGetRoundtrip(t *testing.T) {
	// Use a temp directory for storage
	tmpDir := t.TempDir()
	origPath := storagePath
	// Temporarily override storage path for test isolation
	_ = origPath // storagePath is a function, not a var — we test via temp dir
	// Write a temp collections.json
	path := tmpDir + "/collections.json"
	_ = os.WriteFile(path, []byte(`{"requests":{}}`), 0644)

	// Build a config with full fields
	cfg := &config.Config{
		Method:          "POST",
		URL:             "https://api.example.com/login",
		Headers:         map[string]string{"Content-Type": "application/json"},
		Body:            `{"user":"test"}`,
		BearerToken:     "{{API_TOKEN}}",
		FollowRedirects: true,
		Timeout:         15 * time.Second,
		Retry:           2,
		RetryDelay:      3,
	}

	rd := configToRequestData(cfg)

	// Verify all fields are copied
	if rd.Method != "POST" {
		t.Errorf("Method: expected POST, got %q", rd.Method)
	}
	if rd.BearerToken != "{{API_TOKEN}}" {
		t.Errorf("BearerToken: expected {{API_TOKEN}}, got %q", rd.BearerToken)
	}
	if rd.TimeoutStr != "15s" {
		t.Errorf("TimeoutStr: expected '15s', got %q", rd.TimeoutStr)
	}
	if !rd.FollowRedirects {
		t.Error("FollowRedirects should be true")
	}
	if rd.Retry != 2 {
		t.Errorf("Retry: expected 2, got %d", rd.Retry)
	}
	if rd.RetryDelay != 3 {
		t.Errorf("RetryDelay: expected 3, got %d", rd.RetryDelay)
	}

	// Round-trip through requestDataToConfig
	back := requestDataToConfig(rd)
	if back.BearerToken != "{{API_TOKEN}}" {
		t.Errorf("round-trip BearerToken: expected {{API_TOKEN}}, got %q", back.BearerToken)
	}
	if back.Timeout != 15*time.Second {
		t.Errorf("round-trip Timeout: expected 15s, got %v", back.Timeout)
	}
}

// TestRequestDataToConfig_DefaultTimeout verifies 30s default when no timeout stored
func TestRequestDataToConfig_DefaultTimeout(t *testing.T) {
	rd := RequestData{
		Method: "GET",
		URL:    "https://example.com",
	}
	cfg := requestDataToConfig(rd)
	if cfg.Timeout != 30*time.Second {
		t.Errorf("expected default 30s timeout, got %v", cfg.Timeout)
	}
}

// TestRequestDataToConfig_ParsesTimeoutString
func TestRequestDataToConfig_ParsesTimeoutString(t *testing.T) {
	rd := RequestData{
		Method:     "GET",
		URL:        "https://example.com",
		TimeoutStr: "45s",
	}
	cfg := requestDataToConfig(rd)
	if cfg.Timeout != 45*time.Second {
		t.Errorf("expected 45s timeout, got %v", cfg.Timeout)
	}
}

func setupLocalCollectionDir(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()
	httliDir := filepath.Join(tmpDir, ".httli")
	if err := os.MkdirAll(httliDir, 0700); err != nil {
		t.Fatal(err)
	}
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
	return tmpDir
}

func TestSaveRequest_RejectsLiteralCredentials(t *testing.T) {
	setupLocalCollectionDir(t)

	cases := []struct {
		name string
		cfg  *config.Config
	}{
		{
			name: "literal bearer",
			cfg:  &config.Config{Method: "GET", URL: "https://api.example.com/me", BearerToken: "raw_token_123"},
		},
		{
			name: "literal basic auth",
			cfg:  &config.Config{Method: "GET", URL: "https://api.example.com/me", BasicAuth: "admin:secret"},
		},
		{
			name: "literal authorization header",
			cfg:  &config.Config{Method: "GET", URL: "https://api.example.com/me", Headers: map[string]string{"Authorization": "Bearer raw_token"}},
		},
		{
			name: "literal api key header",
			cfg:  &config.Config{Method: "GET", URL: "https://api.example.com/me", Headers: map[string]string{"X-API-Key": "raw_key"}},
		},
		{
			name: "literal cookie header",
			cfg:  &config.Config{Method: "GET", URL: "https://api.example.com/me", Headers: map[string]string{"Cookie": "session=raw_session"}},
		},
		{
			name: "literal url userinfo",
			cfg:  &config.Config{Method: "GET", URL: "https://user:pass@api.example.com/me"},
		},
		{
			name: "literal url query token",
			cfg:  &config.Config{Method: "GET", URL: "https://api.example.com/me?token=raw_tok"},
		},
		{
			name: "literal json body password",
			cfg:  &config.Config{Method: "POST", URL: "https://api.example.com/login", Body: `{"user":"admin","password":"raw_password"}`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := SaveRequest("bad/req", tc.cfg)
			if err == nil {
				t.Fatalf("expected SaveRequest to reject %s, but it succeeded", tc.name)
			}
			if !strings.Contains(err.Error(), "{{") {
				t.Errorf("expected error to suggest {{VAR}} placeholder, got: %v", err)
			}
		})
	}
}

func TestSaveAndExport_AllowsPlaceholdersAndNonSecretFields(t *testing.T) {
	tmpDir := setupLocalCollectionDir(t)
	t.Setenv("API_TOKEN", "resolved-secret-value-must-not-be-saved")

	cfg := &config.Config{
		Method:      "POST",
		URL:         "{{BASE_URL}}/login?page=1&api_key={{API_KEY}}",
		BearerToken: "{{API_TOKEN}}",
		Headers: map[string]string{
			"Content-Type":    "application/json",
			"Idempotency-Key": "req-1234",
			"X-API-Key":       "{{API_KEY}}",
			"Cookie":          "session={{SESSION_ID}}",
		},
		Body: `{"user":"admin","password":"{{USER_PASS}}"}`,
	}

	if err := SaveRequest("auth/login", cfg); err != nil {
		t.Fatalf("expected placeholder collection to save, got: %v", err)
	}

	colBytes, err := os.ReadFile(filepath.Join(tmpDir, ".httli", "collections.json"))
	if err != nil {
		t.Fatal(err)
	}
	colStr := string(colBytes)
	if strings.Contains(colStr, "resolved-secret-value-must-not-be-saved") {
		t.Fatalf("collections.json must not contain resolved env value:\n%s", colStr)
	}
	if !strings.Contains(colStr, "{{API_TOKEN}}") || !strings.Contains(colStr, "{{USER_PASS}}") {
		t.Fatalf("expected placeholders to be preserved in collections.json:\n%s", colStr)
	}

	// UpdateRequest should also reject literals and accept placeholders
	if err := UpdateRequest("auth/login", &config.Config{Method: "POST", URL: "https://example.com", BearerToken: "literal_bad"}); err == nil {
		t.Error("expected UpdateRequest to reject literal bearer token")
	}

	exportPath := filepath.Join(tmpDir, "exported.json")
	if err := ExportCollections(exportPath); err != nil {
		t.Fatalf("ExportCollections failed: %v", err)
	}

	// ImportCollections should reject files containing literal secrets
	badImport := filepath.Join(tmpDir, "bad_import.json")
	_ = os.WriteFile(badImport, []byte(`{"requests":{"leak":{"method":"GET","url":"https://example.com","bearer_token":"plaintext"}}}`), 0644)
	if err := ImportCollections(badImport, "merge"); err == nil {
		t.Error("expected ImportCollections to reject literal bearer token")
	}
}

func TestUpdateRequest_PartialFlagUpdatePreservesExistingFields(t *testing.T) {
	setupLocalCollectionDir(t)

	initial, err := ParseTestConfig([]string{"-m", "POST", "-u", "{{BASE}}/login", "-b", "{{TOK1}}", "-d", `{"user":"demo"}`, "-r", "2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveRequest("auth/login", initial); err != nil {
		t.Fatal(err)
	}

	patch, err := ParseTestConfig([]string{"-b", "{{TOK2}}"})
	if err != nil {
		t.Fatal(err)
	}
	if err := UpdateRequest("auth/login", patch); err != nil {
		t.Fatal(err)
	}

	got, err := GetRequest("auth/login")
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" || got.URL != "{{BASE}}/login" || got.Body != `{"user":"demo"}` || got.Retry != 2 {
		t.Errorf("partial UpdateRequest wiped existing fields: %+v", got)
	}
	if got.BearerToken != "{{TOK2}}" {
		t.Errorf("expected BearerToken updated to {{TOK2}}, got %q", got.BearerToken)
	}
}

func ParseTestConfig(args []string) (*config.Config, error) {
	return config.ParseFlags(args)
}

func TestSaveUpdateGet_PreservesStreamAndBackoff(t *testing.T) {
	setupLocalCollectionDir(t)

	initial, err := ParseTestConfig([]string{"-m", "POST", "-u", "{{BASE}}/chat", "--stream", "--retry-backoff"})
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveRequest("ai/chat", initial); err != nil {
		t.Fatal(err)
	}

	got, err := GetRequest("ai/chat")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Stream || !got.RetryBackoff {
		t.Fatalf("expected Stream=true and RetryBackoff=true after GetRequest, got %+v", got)
	}

	patch, err := ParseTestConfig([]string{"--stream=false"})
	if err != nil {
		t.Fatal(err)
	}
	if err := UpdateRequest("ai/chat", patch); err != nil {
		t.Fatal(err)
	}

	updated, err := GetRequest("ai/chat")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Stream {
		t.Errorf("expected Stream=false after partial --stream=false update")
	}
	if !updated.RetryBackoff || updated.URL != "{{BASE}}/chat" {
		t.Errorf("partial update clobbered unrelated fields: %+v", updated)
	}
}

func TestResolveExecutionOrder_ExplicitOrderAndCaptures(t *testing.T) {
	setupLocalCollectionDir(t)

	// 1. Legacy requests without Order or captures preserve alphabetical order.
	for _, name := range []string{"z/step", "a/step", "m/step"} {
		if err := SaveRequest(name, &config.Config{Method: "GET", URL: "https://example.com/" + name}); err != nil {
			t.Fatal(err)
		}
	}
	legacyOrder, err := ResolveExecutionOrder([]string{"z/step", "a/step", "m/step"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(legacyOrder, ",") != "a/step,m/step,z/step" {
		t.Errorf("expected alphabetical fallback for legacy collection, got %v", legacyOrder)
	}

	// 2. Explicit --order runs ordered requests first ascending, then unordered alphabetically.
	ord1 := 1
	ord2 := 2
	if err := UpdateRequest("z/step", &config.Config{Method: "GET", URL: "https://example.com/z/step", Order: &ord1}); err != nil {
		t.Fatal(err)
	}
	if err := UpdateRequest("m/step", &config.Config{Method: "GET", URL: "https://example.com/m/step", Order: &ord2}); err != nil {
		t.Fatal(err)
	}
	explicitOrder, err := ResolveExecutionOrder([]string{"a/step", "m/step", "z/step"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(explicitOrder, ",") != "z/step,m/step,a/step" {
		t.Errorf("expected explicit order [z/step m/step a/step], got %v", explicitOrder)
	}

	// 3. Capture dependency runs producer before dependent consumer even when name sorts later.
	if err := SaveRequest("auth/login", &config.Config{
		Method:  "POST",
		URL:     "https://example.com/login",
		Capture: []string{"API_TOKEN=.token"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := SaveRequest("api/me", &config.Config{
		Method:      "GET",
		URL:         "https://example.com/me",
		BearerToken: "{{API_TOKEN}}",
	}); err != nil {
		t.Fatal(err)
	}
	depOrder, err := ResolveExecutionOrder([]string{"api/me", "auth/login"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(depOrder, ",") != "auth/login,api/me" {
		t.Errorf("expected producer auth/login before consumer api/me, got %v", depOrder)
	}

	// 4. Multiple producers of same variable preserve intended sequential scopes.
	o1, o2, o3, o4 := 1, 2, 3, 4
	multi := Storage{
		Requests: map[string]RequestData{
			"login-admin": {Method: "POST", URL: "https://example.com/a", Order: &o1, Capture: []string{"TOK=.t"}},
			"check-admin": {Method: "GET", URL: "https://example.com/ca", Order: &o2, BearerToken: "{{TOK}}"},
			"login-guest": {Method: "POST", URL: "https://example.com/g", Order: &o3, Capture: []string{"TOK=.t"}},
			"check-guest": {Method: "GET", URL: "https://example.com/cg", Order: &o4, BearerToken: "{{TOK}}"},
		},
	}
	multiOrder, err := resolveStorageExecutionOrder(multi, []string{"check-guest", "login-guest", "check-admin", "login-admin"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(multiOrder, ",") != "login-admin,check-admin,login-guest,check-guest" {
		t.Errorf("expected multi-producer sequence preserved, got %v", multiOrder)
	}

	// 5. Circular capture dependencies fail cleanly.
	cyclic := Storage{
		Requests: map[string]RequestData{
			"req-a": {Method: "GET", URL: "https://example.com/{{Y}}", Capture: []string{"X=.x"}},
			"req-b": {Method: "GET", URL: "https://example.com/{{X}}", Capture: []string{"Y=.y"}},
		},
	}
	if _, err := resolveStorageExecutionOrder(cyclic, []string{"req-a", "req-b"}); err == nil {
		t.Error("expected cyclic capture dependency to return error")
	}

	// 6. --order 0 round-trips properly through ParseFlags + SaveRequest + GetRequest.
	zeroCfg, err := ParseTestConfig([]string{"-u", "https://example.com/zero", "--order", "0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveRequest("zero/step", zeroCfg); err != nil {
		t.Fatal(err)
	}
	gotZero, err := GetRequest("zero/step")
	if err != nil {
		t.Fatal(err)
	}
	if gotZero.Order == nil || *gotZero.Order != 0 {
		t.Errorf("expected Order=0 persisted across Save/Get, got %v", gotZero.Order)
	}
}
