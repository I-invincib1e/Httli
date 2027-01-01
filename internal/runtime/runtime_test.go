package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
)

type fakeTTYWriter struct {
	bytes.Buffer
	tty bool
}

func (f *fakeTTYWriter) IsTTY() bool { return f.tty }

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

func TestContext_IOAndWriterSafeTTYDetection(t *testing.T) {
	homeDir := t.TempDir()
	httliDir := filepath.Join(homeDir, ".httli")
	if err := os.MkdirAll(httliDir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cfgBytes, _ := json.Marshal(config.GlobalConfig{DefaultEnv: "staging"})
	if err := os.WriteFile(filepath.Join(httliDir, "config.json"), cfgBytes, 0600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	var outBuf, errBuf bytes.Buffer
	env := NewEnvScope(domain.SecurityPolicy{AllowLocalFiles: true})
	env.SetEnvVar("API_KEY", "secret_abc_123", true)

	ctx := NewContext(
		WithStdout(&outBuf),
		WithStderr(&errBuf),
		WithStdin(strings.NewReader("payload-body")),
		WithEnv(env),
		WithPolicy(domain.SecurityPolicy{AllowLocalFiles: true}),
		WithHomeDir(homeDir),
		WithWorkspaceID("ws-1"),
	)

	// Out() and Err() automatically scrub injected writers without touching os.Stdout/os.Stderr.
	_, _ = io.WriteString(ctx.Out(), "token=secret_abc_123")
	_, _ = io.WriteString(ctx.Err(), "Authorization: Bearer raw_bearer_tok")

	if strings.Contains(outBuf.String(), "secret_abc_123") {
		t.Fatalf("ctx.Out() leaked secret: %q", outBuf.String())
	}
	if strings.Contains(errBuf.String(), "raw_bearer_tok") {
		t.Fatalf("ctx.Err() leaked token: %q", errBuf.String())
	}

	stdinBytes, _ := io.ReadAll(ctx.In())
	if string(stdinBytes) != "payload-body" {
		t.Fatalf("unexpected stdin: %q", string(stdinBytes))
	}

	if got := ctx.DefaultEnv(); got != "staging" {
		t.Fatalf("DefaultEnv() = %q, want staging", got)
	}

	// Ensure DefaultEnv respects AllowLocalFiles=false and does not fall back to config.Global.
	config.Global.DefaultEnv = "should_not_use_global"  //nolint:staticcheck // intentionally setting the deprecated global to prove it is ignored
	t.Cleanup(func() { config.Global.DefaultEnv = "" }) //nolint:staticcheck // cleanup for the deprecated global set above

	noLocalCtx := NewContext(
		WithPolicy(domain.SecurityPolicy{AllowLocalFiles: false}),
		WithHomeDir(homeDir),
	)
	if got := noLocalCtx.DefaultEnv(); got != "" {
		t.Fatalf("expected empty DefaultEnv when AllowLocalFiles=false, got %q", got)
	}

	// Writer-safe TTY checks
	if IsWriterTTY(nil) {
		t.Fatal("nil writer must not be a TTY")
	}
	if IsWriterTTY(io.Discard) {
		t.Fatal("io.Discard must not be a TTY")
	}
	if ctx.IsStdoutTTY() || ctx.IsStderrTTY() {
		t.Fatal("bytes.Buffer must not be a TTY")
	}

	tmpFile, err := os.CreateTemp(t.TempDir(), "not-tty-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer tmpFile.Close()
	if IsWriterTTY(tmpFile) {
		t.Fatal("regular file must not be a TTY")
	}

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer rPipe.Close()
	defer wPipe.Close()
	if IsWriterTTY(wPipe) {
		t.Fatal("pipe writer must not be a TTY")
	}

	tty := &fakeTTYWriter{tty: true}
	if !IsWriterTTY(tty) {
		t.Fatal("fakeTTYWriter should report TTY=true")
	}
	wrappedTTY := redact.NewScrubber(env).WrapWriter(tty)
	if !IsWriterTTY(wrappedTTY) {
		t.Fatal("Scrubber.WrapWriter wrapping a TTY should preserve TTY detection via Unwrap()")
	}
}

func TestExitError_CodesAndUnwrap(t *testing.T) {
	if code := ExitCode(nil); code != 0 {
		t.Fatalf("ExitCode(nil) = %d, want 0", code)
	}
	if code := ExitCode(errors.New("boom")); code != 1 {
		t.Fatalf("ExitCode(generic) = %d, want 1", code)
	}
	if code := ExitCode(NewExitError(0, nil)); code != 0 {
		t.Fatalf("ExitCode(0, nil) = %d, want 0", code)
	}
	if code := ExitCode(NewExitError(0, errors.New("failed"))); code != 1 {
		t.Fatalf("ExitCode(0, err) = %d, want 1", code)
	}

	sentinel := errors.New("http 503")
	err := fmt.Errorf("request failed: %w", NewExitError(22, sentinel))
	if code := ExitCode(err); code != 22 {
		t.Fatalf("ExitCode(wrapped) = %d, want 22", code)
	}
	if !errors.Is(err, sentinel) {
		t.Fatal("expected errors.Is to unwrap through ExitError")
	}

	var typedNil *ExitError
	if code := ExitCode(typedNil); code != 0 {
		t.Fatalf("ExitCode(typed nil) = %d, want 0", code)
	}
}

func TestEnvScope_LayeringNonMutationAndSecrets(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte("BASE_URL=https://dotenv.test\nDOTENV_TOKEN=dotenv_secret_val\nHTTLI_ALLOWED_HOSTS=dotenv.allowed\n"), 0600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".env.prod"), []byte("BASE_URL=https://dotenv-prod.test\n"), 0600); err != nil {
		t.Fatalf("write .env.prod: %v", err)
	}

	t.Setenv("PROC_VAR", "from_process")
	t.Setenv("BASE_URL", "https://process.test")

	// 1. AllowProcessEnv=false hides process env; AllowLocalFiles=true allows .env*
	envNoProc := NewEnvScope(domain.SecurityPolicy{
		AllowLocalFiles: true,
		AllowProcessEnv: false,
	}, WithEnvWorkDir(workDir))
	if err := envNoProc.LoadDotEnv("prod"); err != nil {
		t.Fatalf("LoadDotEnv failed: %v", err)
	}

	// Ensure process env was NOT mutated by LoadDotEnv.
	if got := os.Getenv("DOTENV_TOKEN"); got != "" {
		t.Fatalf("LoadDotEnv mutated host process env DOTENV_TOKEN=%q", got)
	}
	if _, ok := envNoProc.Lookup("PROC_VAR"); ok {
		t.Fatal("PROC_VAR should not be visible when AllowProcessEnv=false")
	}
	if got := envNoProc.Get("BASE_URL"); got != "https://dotenv-prod.test" {
		t.Fatalf("BASE_URL from .env.prod = %q, want https://dotenv-prod.test", got)
	}

	// 2. Full precedence: workspace defaults < .env* < process env < env vars < user overrides < session captures
	env := NewEnvScope(domain.SecurityPolicy{
		AllowLocalFiles: true,
		AllowProcessEnv: true,
	}, WithEnvWorkDir(workDir))
	if err := env.LoadDotEnv("prod"); err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := env.Get("BASE_URL"); got != "https://process.test" {
		t.Fatalf("expected process env to override .env.prod, got %q", got)
	}

	env.SetWorkspaceDefault("LAYER_KEY", "ws_default", true)
	if got := env.Get("LAYER_KEY"); got != "ws_default" {
		t.Fatalf("workspace default = %q", got)
	}

	env.SetEnvVar("LAYER_KEY", "env_val", false)
	if got := env.Get("LAYER_KEY"); got != "env_val" {
		t.Fatalf("env var should override workspace default, got %q", got)
	}
	// Secret flag inherited from workspace default must stay secret.
	if !env.IsSecret("LAYER_KEY") {
		t.Fatal("LAYER_KEY should remain secret after non-secret layer override")
	}

	env.SetUserOverride("LAYER_KEY", "user_override_secret", true)
	if got := env.Get("LAYER_KEY"); got != "user_override_secret" {
		t.Fatalf("user override should beat env var, got %q", got)
	}

	env.SetCapture("LAYER_KEY", "captured_secret_final", true)
	if got := env.Get("LAYER_KEY"); got != "captured_secret_final" {
		t.Fatalf("session capture should beat user override, got %q", got)
	}
	// Verify os.Setenv was never called by SetCapture.
	if got := os.Getenv("LAYER_KEY"); got != "" {
		t.Fatalf("SetCapture mutated process env LAYER_KEY=%q", got)
	}

	// Non-secret variable must NOT appear in SecretValues().
	env.SetEnvVar("PUBLIC_FLAG", "visible_non_secret", false)
	secrets := env.SecretValues()
	joined := strings.Join(secrets, "|")
	if !strings.Contains(joined, "captured_secret_final") || !strings.Contains(joined, "dotenv_secret_val") {
		t.Fatalf("SecretValues() missing expected secrets: %v", secrets)
	}
	if strings.Contains(joined, "visible_non_secret") {
		t.Fatalf("SecretValues() included non-secret value: %v", secrets)
	}

	// 3. LoadRecords isolates ScopeUserOverride by currentUserID
	env.LoadRecords([]domain.EnvVarRecord{
		{EnvName: "*", Scope: domain.ScopeShared, Key: "WS_SHARED", PlainValue: "shared_v", IsSecret: false},
		{EnvName: "prod", Scope: domain.ScopeShared, Key: "ENV_ONLY", PlainValue: "prod_v", IsSecret: true},
		{EnvName: "prod", Scope: domain.ScopeUserOverride, OwnerUserID: "user-1", Key: "USER_TOK", PlainValue: "u1_tok", IsSecret: true},
		{EnvName: "prod", Scope: domain.ScopeUserOverride, OwnerUserID: "user-2", Key: "USER_TOK", PlainValue: "u2_tok", IsSecret: true},
	}, "user-1")
	if got := env.Get("USER_TOK"); got != "u1_tok" {
		t.Fatalf("expected user-1 override u1_tok, got %q", got)
	}
	if got := env.Get("WS_SHARED"); got != "shared_v" {
		t.Fatalf("expected WS_SHARED=shared_v, got %q", got)
	}
	if got := env.Get("ENV_ONLY"); got != "prod_v" {
		t.Fatalf("expected ENV_ONLY=prod_v, got %q", got)
	}

	// 4. AllowLocalFiles=false blocks LoadDotEnv and host HTTLI_ALLOWED_HOSTS
	t.Setenv("HTTLI_ALLOWED_HOSTS", "evil.example.com")
	restricted := NewEnvScope(domain.SecurityPolicy{
		AllowLocalFiles: false,
		AllowProcessEnv: true, // even if true, host HTTLI_ALLOWED_HOSTS must be blocked
		AllowedHosts:    "safe.example.com",
	}, WithEnvWorkDir(workDir))
	err := restricted.LoadDotEnv("prod")
	if !IsPolicyError(err) {
		t.Fatalf("expected PolicyError from LoadDotEnv when AllowLocalFiles=false, got %v", err)
	}
	if _, ok := restricted.Lookup("HTTLI_ALLOWED_HOSTS"); ok {
		t.Fatal("host HTTLI_ALLOWED_HOSTS should be blocked in Lookup when AllowLocalFiles=false")
	}
	if got := restricted.EffectiveAllowedHosts(nil); got != "safe.example.com" {
		t.Fatalf("EffectiveAllowedHosts = %q, want safe.example.com", got)
	}
}

func TestEnvScope_ConcurrentRaceSafety(t *testing.T) {
	env := NewEnvScope(domain.SecurityPolicy{AllowProcessEnv: true})
	env.SetWorkspaceDefault("BASE", "https://api.example.com", false)
	env.SetEnvVar("API_KEY", "init_key", true)
	scrubber := redact.NewScrubber(env)

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				env.SetCapture("CAP_TOK", fmt.Sprintf("cap_%d_%d", id, j), true)
				env.SetUserOverride("USER_PREF", fmt.Sprintf("pref_%d", j), false)
				_, _ = env.Lookup("CAP_TOK")
				_ = env.SecretValues()
				_, _ = env.Interpolate("{{BASE}}/items?k={{API_KEY}}&c={{CAP_TOK}}", true)
				cfg := &config.Config{
					URL:     "{{BASE}}/users",
					Headers: map[string]string{"Authorization": "Bearer {{API_KEY}}"},
				}
				_ = env.InterpolateConfig(cfg)
				_ = scrubber.ScrubString("secret=init_key")
				_ = env.Snapshot()
				if j%25 == 0 {
					env.ClearCaptures()
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestOverrides_RunnerBlockedVsSafeOverridesAndAtomicRejection(t *testing.T) {
	baseCfg := func() *config.Config {
		return &config.Config{
			Method:  "GET",
			URL:     "https://api.example.com/v1/users",
			Headers: map[string]string{"Accept": "application/json"},
			Timeout: 10 * time.Second,
		}
	}

	runnerCtx := NewContext(WithPolicy(domain.SecurityPolicy{
		Mode:                    domain.ModeMCP,
		Role:                    domain.RoleRunner,
		AllowPrivilegedMutators: false,
		AllowLocalFiles:         false,
		AllowProcessEnv:         false,
		AllowInsecureTLS:        false,
	}))

	// SafeOverrides succeed for runner (including tighter timeout).
	cfg := baseCfg()
	err := ApplyOverrides(runnerCtx, cfg, &domain.SafeOverrides{
		Format:     "json",
		MaxBytes:   2048,
		Silent:     true,
		Quiet:      true,
		Raw:        true,
		StatusOnly: true,
		Timeout:    3 * time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("expected SafeOverrides to succeed for runner, got: %v", err)
	}
	if cfg.Format != "json" || cfg.MaxBytes != 2048 || !cfg.Silent || !cfg.Quiet || !cfg.Raw || !cfg.StatusOnly || cfg.Timeout != 3*time.Second {
		t.Fatalf("SafeOverrides did not apply cleanly: %+v", cfg)
	}

	// Looser timeout must be rejected with *domain.PolicyError.
	cfgLooser := baseCfg()
	err = ApplySafeOverrides(cfgLooser, &domain.SafeOverrides{Timeout: 30 * time.Second})
	if !IsPolicyError(err) {
		t.Fatalf("expected PolicyError when loosening timeout, got %v", err)
	}
	if cfgLooser.Timeout != 10*time.Second {
		t.Fatalf("cfgLooser.Timeout mutated on error: %s", cfgLooser.Timeout)
	}

	// Every privileged mutator field must be blocked for RoleRunner.
	mutatorCases := []struct {
		name string
		mut  domain.PrivilegedMutators
	}{
		{"URL", domain.PrivilegedMutators{URL: strPtr("https://evil.example.com")}},
		{"Method", domain.PrivilegedMutators{Method: strPtr("DELETE")}},
		{"Headers", domain.PrivilegedMutators{Headers: map[string]string{"X-Evil": "1"}}},
		{"Body", domain.PrivilegedMutators{Body: strPtr(`{"evil":true}`)}},
		{"AllowedHosts", domain.PrivilegedMutators{AllowedHosts: strPtr("*")}},
		{"Env", domain.PrivilegedMutators{Env: strPtr("prod")}},
		{"Insecure", domain.PrivilegedMutators{Insecure: boolPtr(true)}},
		{"CACert", domain.PrivilegedMutators{CACert: strPtr("/etc/ca.pem")}},
		{"FollowRedirects", domain.PrivilegedMutators{FollowRedirects: boolPtr(true)}},
		{"Capture", domain.PrivilegedMutators{Capture: []string{"TOK=.token"}}},
	}

	for _, tc := range mutatorCases {
		t.Run("RunnerBlocked_"+tc.name, func(t *testing.T) {
			c := baseCfg()
			origURL := c.URL
			origMethod := c.Method
			err := ApplyOverrides(runnerCtx, c, &domain.SafeOverrides{Format: "json"}, &tc.mut)
			if !IsPolicyError(err) {
				t.Fatalf("expected PolicyError for runner %s mutator, got %v", tc.name, err)
			}
			// Atomic: config must remain unchanged on rejection.
			if c.URL != origURL || c.Method != origMethod || c.Format != "" {
				t.Fatalf("config was partially mutated on rejected %s mutator: %+v", tc.name, c)
			}
		})
	}

	// Even editor/admin must be blocked when AllowPrivilegedMutators == false.
	lockedEditorPolicy := domain.SecurityPolicy{
		Mode:                    domain.ModeServer,
		Role:                    domain.RoleEditor,
		AllowPrivilegedMutators: false,
	}
	if err := ApplyPrivilegedMutators(baseCfg(), lockedEditorPolicy, nil, &domain.PrivilegedMutators{URL: strPtr("https://other.com")}); !IsPolicyError(err) {
		t.Fatalf("expected PolicyError when AllowPrivilegedMutators=false, got %v", err)
	}

	// Editor with AllowPrivilegedMutators=true can apply mutators.
	editorCtx := NewContext(WithPolicy(domain.SecurityPolicy{
		Mode:                    domain.ModeCLI,
		Role:                    domain.RoleEditor,
		AllowPrivilegedMutators: true,
		AllowLocalFiles:         true,
	}))
	edCfg := baseCfg()
	if err := ApplyOverrides(editorCtx, edCfg, &domain.SafeOverrides{Timeout: 5 * time.Second}, &domain.PrivilegedMutators{
		Method:  strPtr("post"),
		URL:     strPtr("https://api.example.com/v2/items"),
		Headers: map[string]string{"X-Trace": "1"},
		Body:    strPtr(`{"ok":true}`),
		Capture: []string{"ITEM_ID=.id"},
	}); err != nil {
		t.Fatalf("expected editor mutators to succeed, got %v", err)
	}
	if edCfg.Method != "POST" || edCfg.URL != "https://api.example.com/v2/items" || edCfg.Timeout != 5*time.Second || len(edCfg.Capture) != 1 {
		t.Fatalf("unexpected edited config: %+v", edCfg)
	}
}

func TestValidateRuntimePolicy_LocalFilesInsecureAndAllowlists(t *testing.T) {
	t.Setenv("HTTLI_ALLOWED_HOSTS", "host-allow.example.com")

	noLocalCtx := NewContext(WithPolicy(domain.SecurityPolicy{
		Mode:             domain.ModeServer,
		Role:             domain.RoleAdmin,
		AllowLocalFiles:  false,
		AllowProcessEnv:  false,
		AllowInsecureTLS: true,
		AllowedHosts:     "api.example.com",
	}))

	// 1. Block @file, @-, -f/BodyFile, --cacert, -o/OutputFile, .env* references
	localFileCases := []struct {
		name string
		cfg  config.Config
	}{
		{"at_file", config.Config{Method: "POST", URL: "https://api.example.com", Body: "@/etc/passwd"}},
		{"at_stdin", config.Config{Method: "POST", URL: "https://api.example.com", Body: "@-"}},
		{"body_file", config.Config{Method: "POST", URL: "https://api.example.com", BodyFile: "payload.json"}},
		{"cacert", config.Config{Method: "GET", URL: "https://api.example.com", CACert: "/etc/ssl/ca.pem"}},
		{"output_file", config.Config{Method: "GET", URL: "https://api.example.com", OutputFile: "/tmp/out.json"}},
		{"dotenv_path", config.Config{Method: "GET", URL: "https://api.example.com", Env: ".env.prod"}},
		{"dotenv_traversal", config.Config{Method: "GET", URL: "https://api.example.com", Env: "../prod"}},
	}

	for _, tc := range localFileCases {
		t.Run("LocalFilesBlocked_"+tc.name, func(t *testing.T) {
			err := ValidateRuntimePolicy(noLocalCtx, &tc.cfg)
			if !IsPolicyError(err) {
				t.Fatalf("expected PolicyError for %s when AllowLocalFiles=false, got %v", tc.name, err)
			}
		})
	}

	// Host HTTLI_ALLOWED_HOSTS is blocked/ignored when AllowLocalFiles=false
	if err := ValidateRuntimePolicy(noLocalCtx, &config.Config{Method: "GET", URL: "https://host-allow.example.com/v1"}); !IsPolicyError(err) {
		t.Fatalf("expected host HTTLI_ALLOWED_HOSTS to be ignored and host-allow.example.com rejected, got %v", err)
	}
	if err := ValidateRuntimePolicy(noLocalCtx, &config.Config{Method: "GET", URL: "https://api.example.com/v1"}); err != nil {
		t.Fatalf("expected api.example.com to pass policy, got %v", err)
	}
	// Clean workspace env name (non-file) is allowed when AllowLocalFiles=false
	if err := ValidateRuntimePolicy(noLocalCtx, &config.Config{Method: "GET", URL: "https://api.example.com/v1", Env: "prod"}); err != nil {
		t.Fatalf("expected workspace env name 'prod' to be permitted, got %v", err)
	}

	// Even if cfg.AllowedHosts tries to widen Policy.AllowedHosts, Policy.AllowedHosts still holds.
	if err := ValidateRuntimePolicy(noLocalCtx, &config.Config{
		Method:       "GET",
		URL:          "https://evil.example.com/v1",
		AllowedHosts: "*",
	}); !IsPolicyError(err) {
		t.Fatalf("cfg.AllowedHosts='*' must not bypass Policy.AllowedHosts, got %v", err)
	}

	// 2. [C2] -k / --insecure rules
	envWithSecret := NewEnvScope(domain.SecurityPolicy{AllowInsecureTLS: true})
	envWithSecret.SetEnvVar("CUSTOM_SECRET", "super_secret_xyz", true)

	// !AllowInsecureTLS rejects even RoleOwner on non-secret request.
	noInsecureCtx := NewContext(WithPolicy(domain.SecurityPolicy{
		Role:             domain.RoleOwner,
		AllowInsecureTLS: false,
	}))
	if err := ValidateRuntimePolicy(noInsecureCtx, &config.Config{
		Method:   "GET",
		URL:      "https://localhost:8443/health",
		Insecure: true,
	}); !IsPolicyError(err) {
		t.Fatalf("expected PolicyError when AllowInsecureTLS=false, got %v", err)
	}

	// RoleEditor with AllowInsecureTLS=true: allowed on non-secret request, denied on secret-bearing requests.
	editorCtx := NewContext(
		WithPolicy(domain.SecurityPolicy{
			Role:                    domain.RoleEditor,
			AllowPrivilegedMutators: true,
			AllowInsecureTLS:        true,
		}),
		WithEnv(envWithSecret),
	)
	if err := ValidateRuntimePolicy(editorCtx, &config.Config{
		Method:   "GET",
		URL:      "https://localhost:8443/health",
		Insecure: true,
	}); err != nil {
		t.Fatalf("expected insecure non-secret request to be allowed for editor when AllowInsecureTLS=true, got %v", err)
	}

	secretBearingCases := []struct {
		name string
		cfg  config.Config
	}{
		{"bearer", config.Config{Method: "GET", URL: "https://localhost:8443/me", BearerToken: "tok", Insecure: true}},
		{"basic", config.Config{Method: "GET", URL: "https://localhost:8443/me", BasicAuth: "u:p", Insecure: true}},
		{"auth_header", config.Config{Method: "GET", URL: "https://localhost:8443/me", Headers: map[string]string{"Authorization": "Bearer abc"}, Insecure: true}},
		{"amz_sig_header", config.Config{Method: "GET", URL: "https://localhost:8443/me", Headers: map[string]string{"X-Amz-Signature": "sig"}, Insecure: true}},
		{"query_secret", config.Config{Method: "GET", URL: "https://localhost:8443/me?x-amz-signature=sig", Insecure: true}},
		{"json_body_secret", config.Config{Method: "POST", URL: "https://localhost:8443/login", Body: `{"password":"pw"}`, Insecure: true}},
		{"env_template_secret", config.Config{Method: "GET", URL: "https://localhost:8443/me", Headers: map[string]string{"X-Custom": "{{CUSTOM_SECRET}}"}, Insecure: true}},
		{"env_resolved_secret", config.Config{Method: "GET", URL: "https://localhost:8443/me", Headers: map[string]string{"X-Custom": "super_secret_xyz"}, Insecure: true}},
	}
	for _, tc := range secretBearingCases {
		t.Run("InsecureSecretDeniedForEditor_"+tc.name, func(t *testing.T) {
			if err := ValidateRuntimePolicy(editorCtx, &tc.cfg); !IsPolicyError(err) {
				t.Fatalf("expected PolicyError for editor insecure secret-bearing (%s), got %v", tc.name, err)
			}
		})
	}

	// Admin and Owner are permitted -k on secret-bearing requests when AllowInsecureTLS=true.
	for _, role := range []string{domain.RoleAdmin, domain.RoleOwner} {
		privCtx := NewContext(
			WithPolicy(domain.SecurityPolicy{
				Role:                    role,
				AllowPrivilegedMutators: true,
				AllowInsecureTLS:        true,
			}),
			WithEnv(envWithSecret),
		)
		if err := ValidateRuntimePolicy(privCtx, &config.Config{
			Method:      "GET",
			URL:         "https://localhost:8443/me",
			BearerToken: "tok",
			Insecure:    true,
		}); err != nil {
			t.Fatalf("expected insecure secret-bearing request allowed for role %q, got %v", role, err)
		}
	}

	// ReadOnly policy enforcement
	roCtx := NewContext(WithPolicy(domain.SecurityPolicy{
		Role:     domain.RoleEditor,
		ReadOnly: true,
	}))
	if err := ValidateRuntimePolicy(roCtx, &config.Config{Method: "POST", URL: "https://api.example.com/items"}); !IsPolicyError(err) {
		t.Fatalf("expected PolicyError for POST under ReadOnly policy, got %v", err)
	}
	if err := ValidateRuntimePolicy(roCtx, &config.Config{Method: "GET", URL: "https://api.example.com/items"}); err != nil {
		t.Fatalf("expected GET to succeed under ReadOnly policy, got %v", err)
	}
}

func TestConfigOverridesAndRequestDataHydration(t *testing.T) {
	req := domain.RequestData{
		Method:          "POST",
		URL:             "https://{{API_HOST}}/v1/items",
		Headers:         map[string]string{"Content-Type": "application/json"},
		Body:            `{"name":"widget"}`,
		TimeoutStr:      "15s",
		IdleTimeoutStr:  "3s",
		FollowRedirects: false,
	}
	cfg, err := ConfigFromRequestData(req)
	if err != nil {
		t.Fatalf("ConfigFromRequestData failed: %v", err)
	}
	if cfg.Timeout != 15*time.Second || cfg.IdleTimeout != 3*time.Second {
		t.Fatalf("unexpected durations: timeout=%s idle=%s", cfg.Timeout, cfg.IdleTimeout)
	}

	env := NewEnvScope(domain.SecurityPolicy{
		Role:            domain.RoleRunner,
		AllowLocalFiles: false,
		AllowedHosts:    "api.example.com",
	})
	env.SetEnvVar("API_HOST", "api.example.com", false)

	runnerCtx := NewContext(
		WithPolicy(env.Policy()),
		WithEnv(env),
	)

	// Parsed CLI safe flags succeed for runner via ApplyConfigOverrides.
	safeRunCfg, err := config.ParseFlagsNoEnv([]string{"--format", "json", "--max-bytes", "512", "-t", "5s", "-q", "-S", "--raw", "-s"})
	if err != nil {
		t.Fatalf("ParseFlagsNoEnv failed: %v", err)
	}
	if err := ApplyConfigOverrides(runnerCtx, cfg, safeRunCfg); err != nil {
		t.Fatalf("expected safe CLI overrides to succeed for runner, got %v", err)
	}
	if cfg.Format != "json" || cfg.MaxBytes != 512 || cfg.Timeout != 5*time.Second || !cfg.Quiet || !cfg.Silent || !cfg.Raw || !cfg.StatusOnly {
		t.Fatalf("safe CLI overrides not applied: %+v", cfg)
	}

	// Parsed CLI privileged flags (-H, -u, -b, -m) blocked for runner via ApplyConfigOverrides.
	for _, args := range [][]string{
		{"-u", "https://evil.example.com"},
		{"-m", "DELETE"},
		{"-H", "X-Bad: 1"},
		{"-b", "secret_token"},
		{"-o", "/tmp/out.txt"},
	} {
		privRunCfg, err := config.ParseFlagsNoEnv(args)
		if err != nil {
			t.Fatalf("ParseFlagsNoEnv(%v): %v", args, err)
		}
		if err := ApplyConfigOverrides(runnerCtx, cfg, privRunCfg); !IsPolicyError(err) {
			t.Fatalf("expected PolicyError for runner CLI args %v, got %v", args, err)
		}
	}
}

func TestValidateProfileTLS(t *testing.T) {
	envWithSecret := NewEnvScope(domain.SecurityPolicy{AllowInsecureTLS: true})
	envWithSecret.SetEnvVar("CONN_TOK", "conn_secret_val", true)

	// 1. prof.TLS.Insecure denied when AllowInsecureTLS=false (even if cfg.Insecure=false)
	noInsecureCtx := NewContext(WithPolicy(domain.SecurityPolicy{
		Role:             domain.RoleOwner,
		AllowInsecureTLS: false,
	}))
	if err := ValidateProfileTLS(noInsecureCtx, &config.Config{Method: "GET", URL: "https://api.example.com"}, &domain.TLSProfile{
		Insecure: true,
	}); !IsPolicyError(err) {
		t.Fatalf("expected PolicyError for TLSProfile.Insecure when AllowInsecureTLS=false, got %v", err)
	}

	// 2. prof.TLS.Insecure denied for non-admin/non-owner on secret-bearing requests
	editorCtx := NewContext(
		WithPolicy(domain.SecurityPolicy{
			Role:                    domain.RoleEditor,
			AllowInsecureTLS:        true,
			AllowPrivilegedMutators: true,
			AllowLocalFiles:         false,
		}),
		WithEnv(envWithSecret),
	)
	if err := ValidateProfileTLS(editorCtx, &config.Config{
		Method:  "GET",
		URL:     "https://api.example.com",
		Headers: map[string]string{"Authorization": "Bearer {{CONN_TOK}}"},
	}, &domain.TLSProfile{Insecure: true}); !IsPolicyError(err) {
		t.Fatalf("expected PolicyError for editor TLSProfile.Insecure on secret-bearing request, got %v", err)
	}

	// 3. Allowed for editor on non-secret request with in-memory CACertPEM when AllowLocalFiles=false
	if err := ValidateProfileTLS(editorCtx, &config.Config{
		Method: "GET",
		URL:    "https://api.example.com/health",
	}, &domain.TLSProfile{
		Insecure:  true,
		CACertPEM: []byte("-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----\n"),
	}); err != nil {
		t.Fatalf("expected non-secret TLSProfile with CACertPEM to be allowed, got %v", err)
	}

	// 4. Local file paths in TLSProfile blocked when AllowLocalFiles=false
	for _, tp := range []*domain.TLSProfile{
		{CACert: "/etc/ssl/ca.pem"},
		{ClientCert: "/etc/ssl/client.crt"},
		{ClientKey: "/etc/ssl/client.key"},
	} {
		if err := ValidateProfileTLS(editorCtx, &config.Config{Method: "GET", URL: "https://api.example.com"}, tp); !IsPolicyError(err) {
			t.Fatalf("expected PolicyError for local TLS file path %+v when AllowLocalFiles=false, got %v", tp, err)
		}
	}

	// 5. Admin allowed TLSProfile.Insecure on secret-bearing request
	adminCtx := NewContext(
		WithPolicy(domain.SecurityPolicy{
			Role:             domain.RoleAdmin,
			AllowInsecureTLS: true,
		}),
		WithEnv(envWithSecret),
	)
	if err := ValidateProfileTLS(adminCtx, &config.Config{
		Method:      "GET",
		URL:         "https://api.example.com",
		BearerToken: "secret",
	}, &domain.TLSProfile{Insecure: true}); err != nil {
		t.Fatalf("expected admin TLSProfile.Insecure on secret request to succeed, got %v", err)
	}
}

func TestConfigFromRequestDataAndOverrides_TimeoutFlagTracking(t *testing.T) {
	// Without TimeoutStr: defaults to 30s and HasFlag("timeout") is false
	noTimeoutCfg, err := ConfigFromRequestData(domain.RequestData{
		Method: "GET",
		URL:    "https://api.example.com/items",
	})
	if err != nil {
		t.Fatalf("ConfigFromRequestData failed: %v", err)
	}
	if noTimeoutCfg.Timeout != 30*time.Second {
		t.Fatalf("expected default 30s timeout, got %s", noTimeoutCfg.Timeout)
	}
	if noTimeoutCfg.HasFlag("timeout") {
		t.Fatal("expected HasFlag(\"timeout\") == false when TimeoutStr is empty")
	}

	// With TimeoutStr: parses duration and marks HasFlag("timeout") == true
	withTimeoutCfg, err := ConfigFromRequestData(domain.RequestData{
		Method:     "GET",
		URL:        "https://api.example.com/items",
		TimeoutStr: "12s",
	})
	if err != nil {
		t.Fatalf("ConfigFromRequestData failed: %v", err)
	}
	if withTimeoutCfg.Timeout != 12*time.Second || !withTimeoutCfg.HasFlag("timeout") {
		t.Fatalf("expected 12s timeout with HasFlag(\"timeout\")=true, got %s / %v", withTimeoutCfg.Timeout, withTimeoutCfg.HasFlag("timeout"))
	}

	// ApplyOverrides with safe.Timeout marks HasFlag("timeout") == true
	runnerCtx := NewContext(WithPolicy(domain.SecurityPolicy{Role: domain.RoleRunner}))
	appliedSafe := CloneConfig(noTimeoutCfg)
	if err := ApplyOverrides(runnerCtx, appliedSafe, &domain.SafeOverrides{Timeout: 5 * time.Second}, nil); err != nil {
		t.Fatalf("ApplyOverrides failed: %v", err)
	}
	if appliedSafe.Timeout != 5*time.Second || !appliedSafe.HasFlag("timeout") {
		t.Fatalf("expected 5s timeout with HasFlag(\"timeout\")=true, got %s / %v", appliedSafe.Timeout, appliedSafe.HasFlag("timeout"))
	}

	// ApplyConfigOverrides without -t preserves HasFlag("timeout") == false; with -t marks true
	noTimeoutRunCfg, err := config.ParseFlagsNoEnv([]string{"--format", "json"})
	if err != nil {
		t.Fatalf("ParseFlagsNoEnv failed: %v", err)
	}
	appliedNoCLI := CloneConfig(noTimeoutCfg)
	if err := ApplyConfigOverrides(runnerCtx, appliedNoCLI, noTimeoutRunCfg); err != nil {
		t.Fatalf("ApplyConfigOverrides failed: %v", err)
	}
	if appliedNoCLI.HasFlag("timeout") {
		t.Fatal("expected HasFlag(\"timeout\") == false when neither saved request nor CLI set timeout")
	}

	withTimeoutRunCfg, err := config.ParseFlagsNoEnv([]string{"-t", "7s"})
	if err != nil {
		t.Fatalf("ParseFlagsNoEnv failed: %v", err)
	}
	appliedWithCLI := CloneConfig(noTimeoutCfg)
	if err := ApplyConfigOverrides(runnerCtx, appliedWithCLI, withTimeoutRunCfg); err != nil {
		t.Fatalf("ApplyConfigOverrides failed: %v", err)
	}
	if appliedWithCLI.Timeout != 7*time.Second || !appliedWithCLI.HasFlag("timeout") {
		t.Fatalf("expected 7s timeout with HasFlag(\"timeout\")=true, got %s / %v", appliedWithCLI.Timeout, appliedWithCLI.HasFlag("timeout"))
	}
}

func TestValidateEnvName(t *testing.T) {
	for _, valid := range []string{"", "   ", "dev", "staging_1", "prod-us-east"} {
		if err := ValidateEnvName(valid); err != nil {
			t.Fatalf("expected ValidateEnvName(%q) == nil, got %v", valid, err)
		}
	}

	for _, localBlocked := range []string{".env", ".env.prod", "../prod", "sub/prod", `sub\prod`} {
		err := ValidateEnvName(localBlocked)
		var pe *domain.PolicyError
		if !errors.As(err, &pe) || pe.Code != "LOCAL_FILES_BLOCKED" {
			t.Fatalf("expected PolicyError(LOCAL_FILES_BLOCKED) for %q, got %v", localBlocked, err)
		}
	}

	for _, bad := range []string{"prod$1", "dev prod", "prod@1", "env!"} {
		err := ValidateEnvName(bad)
		if err == nil || !errors.Is(err, domain.ErrValidation) || IsPolicyError(err) {
			t.Fatalf("expected ErrValidation (non-PolicyError) for %q, got %v", bad, err)
		}
	}
}

func TestApplyConfigOverrides_ModeCLIRunnerEnvSelection(t *testing.T) {
	base := &config.Config{
		Method:  "GET",
		URL:     "https://api.example.com/items",
		Env:     "dev",
		Timeout: 10 * time.Second,
	}

	cliRunner := NewContext(WithPolicy(domain.SecurityPolicy{
		Mode:                    domain.ModeCLI,
		Role:                    domain.RoleRunner,
		AllowPrivilegedMutators: false,
		AllowLocalFiles:         true,
	}))

	// 1. -e prod allowed for ModeCLI RoleRunner
	runEnvCfg, err := config.ParseFlagsNoEnv([]string{"-e", "prod", "--format", "json"})
	if err != nil {
		t.Fatal(err)
	}
	c1 := CloneConfig(base)
	if err := ApplyConfigOverrides(cliRunner, c1, runEnvCfg); err != nil {
		t.Fatalf("expected ModeCLI RoleRunner -e prod to succeed, got %v", err)
	}
	if c1.Env != "prod" || c1.Format != "json" {
		t.Fatalf("unexpected c1: Env=%q Format=%q", c1.Env, c1.Format)
	}

	// 2. -e .env.prod rejected with LOCAL_FILES_BLOCKED
	badDotEnvCfg, err := config.ParseFlagsNoEnv([]string{"-e", ".env.prod"})
	if err != nil {
		t.Fatal(err)
	}
	c2 := CloneConfig(base)
	err = ApplyConfigOverrides(cliRunner, c2, badDotEnvCfg)
	var pe *domain.PolicyError
	if !errors.As(err, &pe) || pe.Code != "LOCAL_FILES_BLOCKED" {
		t.Fatalf("expected LOCAL_FILES_BLOCKED for -e .env.prod, got %v", err)
	}
	if c2.Env != "dev" {
		t.Fatalf("config mutated on rejected -e: %q", c2.Env)
	}

	// 3. -e prod combined with privileged -u rejected for ModeCLI RoleRunner
	mixedCfg, err := config.ParseFlagsNoEnv([]string{"-e", "prod", "-u", "https://evil.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c3 := CloneConfig(base)
	if err := ApplyConfigOverrides(cliRunner, c3, mixedCfg); !IsPolicyError(err) {
		t.Fatalf("expected PolicyError when combining -e with -u for RoleRunner, got %v", err)
	}
	if c3.Env != "dev" || c3.URL != base.URL {
		t.Fatalf("config mutated on rejected mixed override: %+v", c3)
	}

	// 4. ModeServer and ModeMCP continue blocking PrivilegedMutators.Env for RoleRunner
	for _, mode := range []string{domain.ModeServer, domain.ModeMCP} {
		nonCLICtx := NewContext(WithPolicy(domain.SecurityPolicy{
			Mode:                    mode,
			Role:                    domain.RoleRunner,
			AllowPrivilegedMutators: false,
		}))
		c4 := CloneConfig(base)
		if err := ApplyConfigOverrides(nonCLICtx, c4, runEnvCfg); !IsPolicyError(err) {
			t.Fatalf("expected PolicyError for %s RoleRunner -e prod, got %v", mode, err)
		}
	}
}
