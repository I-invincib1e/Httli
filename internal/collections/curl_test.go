package collections

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/config"
)

func TestImportCurlCommand_AutoSanitizesSecretsAndBuildsSkill(t *testing.T) {
	tmpDir := setupLocalCollectionDir(t)

	curlSnippet := `curl -X POST 'https://api.example.com/v1/chat/completions?api_key=q_secret' \
  -H 'Authorization: Bearer sk-live-secret' \
  -H 'X-API-Key: api_secret_123' \
  -H 'Content-Type: application/json' \
  -d '{"stream":true,"password":"raw_pw","model":"gpt-4o"}'`

	placeholders, err := ImportCurlCommand("ai/chat", curlSnippet)
	if err != nil {
		t.Fatalf("ImportCurlCommand failed: %v", err)
	}
	if len(placeholders) < 4 {
		t.Fatalf("expected sanitized placeholders, got %v", placeholders)
	}

	colBytes, err := os.ReadFile(filepath.Join(tmpDir, ".httli", "collections.json"))
	if err != nil {
		t.Fatal(err)
	}
	colStr := string(colBytes)
	for _, secret := range []string{"sk-live-secret", "api_secret_123", "raw_pw", "q_secret"} {
		if strings.Contains(colStr, secret) {
			t.Fatalf("collections.json leaked literal secret %q:\n%s", secret, colStr)
		}
	}

	cfg, err := GetRequest("ai/chat")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Method != "POST" || !cfg.Stream || cfg.BearerToken != "{{API_TOKEN}}" {
		t.Errorf("unexpected imported config: %+v", cfg)
	}

	skillMD, err := BuildSkillMarkdown("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(skillMD, "ai/chat") || !strings.Contains(skillMD, "--shape") || !strings.Contains(skillMD, "API_TOKEN") {
		t.Errorf("unexpected skill markdown:\n%s", skillMD)
	}
}

func TestImportCurlCommand_GetFlagAppendsQueryParams(t *testing.T) {
	setupLocalCollectionDir(t)

	placeholders, err := ImportCurlCommand("users/search", `curl -G https://api.example.com/users -d "q=alice" -d "api_key=raw_q_secret"`)
	if err != nil {
		t.Fatalf("ImportCurlCommand -G failed: %v", err)
	}
	if len(placeholders) != 1 || placeholders[0] != "API_KEY" {
		t.Fatalf("expected [API_KEY], got %v", placeholders)
	}
	cfg, err := GetRequest("users/search")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Method != "GET" || cfg.Body != "" || cfg.URL != "https://api.example.com/users?q=alice&api_key={{API_KEY}}" {
		t.Errorf("unexpected -G config: %+v", cfg)
	}
}

func TestImportCurlCommand_EdgeCasesAndSecretSanitization(t *testing.T) {
	cases := []struct {
		name             string
		entryName        string
		snippet          string
		leakedSecrets    []string
		wantPlaceholders []string
		check            func(t *testing.T, cfg *config.Config)
	}{
		{
			name:             "basic auth user and pass",
			entryName:        "edge/basic",
			snippet:          `curl -u "alice:s3cr3t!pass" https://api.example.com/private`,
			leakedSecrets:    []string{"alice", "s3cr3t!pass"},
			wantPlaceholders: []string{"API_PASS", "API_USER"},
			check: func(t *testing.T, cfg *config.Config) {
				if cfg.BasicAuth != "{{API_USER}}:{{API_PASS}}" {
					t.Errorf("BasicAuth = %q, want {{API_USER}}:{{API_PASS}}", cfg.BasicAuth)
				}
			},
		},
		{
			name:             "basic auth token with trailing colon",
			entryName:        "edge/basic-tok",
			snippet:          `curl -u sk_live_987654: https://api.stripe.com/v1/charges`,
			leakedSecrets:    []string{"sk_live_987654"},
			wantPlaceholders: []string{"API_USER"},
			check: func(t *testing.T, cfg *config.Config) {
				if cfg.BasicAuth != "{{API_USER}}:" {
					t.Errorf("BasicAuth = %q, want {{API_USER}}:", cfg.BasicAuth)
				}
			},
		},
		{
			name:      "data-urlencode POST form body",
			entryName: "edge/urlencode-post",
			snippet: `curl -X POST https://auth.example.com/oauth/token ` +
				`--data-urlencode "grant_type=client_credentials" ` +
				`--data-urlencode "client_secret=my secret value"`,
			leakedSecrets:    []string{"my secret value", "my+secret+value", "my%20secret%20value"},
			wantPlaceholders: []string{"CLIENT_SECRET"},
			check: func(t *testing.T, cfg *config.Config) {
				if cfg.Method != "POST" {
					t.Errorf("Method = %q, want POST", cfg.Method)
				}
				if cfg.Body != "grant_type=client_credentials&client_secret={{CLIENT_SECRET}}" {
					t.Errorf("Body = %q", cfg.Body)
				}
				if !strings.Contains(strings.ToLower(cfg.Headers["Content-Type"]), "application/x-www-form-urlencoded") {
					t.Errorf("Content-Type = %q, want x-www-form-urlencoded", cfg.Headers["Content-Type"])
				}
			},
		},
		{
			name:      "data-urlencode with -G GET query",
			entryName: "edge/urlencode-get",
			snippet: `curl -G https://api.example.com/search ` +
				`--data-urlencode "q=hello world" ` +
				`--data-urlencode "api_key=raw query secret"`,
			leakedSecrets:    []string{"raw query secret", "raw+query+secret"},
			wantPlaceholders: []string{"API_KEY"},
			check: func(t *testing.T, cfg *config.Config) {
				if cfg.Method != "GET" || cfg.Body != "" {
					t.Errorf("expected GET with empty body, got method=%q body=%q", cfg.Method, cfg.Body)
				}
				if cfg.URL != "https://api.example.com/search?q=hello+world&api_key={{API_KEY}}" {
					t.Errorf("URL = %q", cfg.URL)
				}
			},
		},
		{
			name:             "form POST -d secret",
			entryName:        "edge/form-post",
			snippet:          `curl -d "username=bob&password=raw_form_pw" https://api.example.com/login`,
			leakedSecrets:    []string{"raw_form_pw"},
			wantPlaceholders: []string{"PASSWORD"},
			check: func(t *testing.T, cfg *config.Config) {
				if cfg.Body != "username=bob&password={{PASSWORD}}" {
					t.Errorf("Body = %q", cfg.Body)
				}
			},
		},
		{
			name:      "ANSI-C $'...' quoting and escapes",
			entryName: "edge/ansi-c",
			snippet: `curl -X POST $'https://api.example.com/v1/chat?token=raw_ansi_tok' ` +
				`-H $'Authorization: Bearer sk-ansi-secret' ` +
				`-H 'Content-Type: application/json' ` +
				`--data-raw $'{\n  "api_key": "raw_body_key",\n  "note": "it\'s fine"\n}'`,
			leakedSecrets:    []string{"raw_ansi_tok", "sk-ansi-secret", "raw_body_key"},
			wantPlaceholders: []string{"API_KEY", "API_TOKEN", "TOKEN"},
			check: func(t *testing.T, cfg *config.Config) {
				if cfg.BearerToken != "{{API_TOKEN}}" {
					t.Errorf("BearerToken = %q", cfg.BearerToken)
				}
				if !strings.Contains(cfg.Body, "it's fine") {
					t.Errorf("expected unescaped quote in Body, got %q", cfg.Body)
				}
			},
		},
		{
			name:      "CRLF and LF line continuations",
			entryName: "edge/line-cont",
			snippet: "curl -X POST https://api.example.com/v1/refresh \\\r\n" +
				"  -H \"X-Secret-Token: raw_crlf_tok\" \\\n" +
				"  -d '{\"refresh_token\":\"raw_rtok\"}'",
			leakedSecrets:    []string{"raw_crlf_tok", "raw_rtok"},
			wantPlaceholders: []string{"REFRESH_TOKEN", "X_SECRET_TOKEN"},
		},
		{
			name:          "cookie jar filename via -b is ignored cleanly",
			entryName:     "edge/cookie-file",
			snippet:       `curl -b /tmp/private_cookies.txt https://api.example.com/me`,
			leakedSecrets: []string{"private_cookies.txt"},
			check: func(t *testing.T, cfg *config.Config) {
				for k := range cfg.Headers {
					if strings.EqualFold(k, "cookie") {
						t.Errorf("did not expect Cookie header for cookie file path, got %q=%q", k, cfg.Headers[k])
					}
				}
			},
		},
		{
			name:      "inline -b cookie string merged with repeated Cookie headers",
			entryName: "edge/cookie-merge",
			snippet: `curl -b "sid=raw_sid_123; theme=dark" ` +
				`-H "Cookie: csrf=raw_csrf_456" ` +
				`-H "cookie: extra=raw_ex" ` +
				`https://api.example.com/me`,
			leakedSecrets:    []string{"raw_sid_123", "raw_csrf_456", "raw_ex", "dark"},
			wantPlaceholders: []string{"COOKIE_CSRF", "COOKIE_EXTRA", "COOKIE_SID", "COOKIE_THEME"},
		},
		{
			name:      "repeated case-variant headers collapse safely",
			entryName: "edge/repeated-headers",
			snippet: `curl -H "x-api-key: old_key_1" -H "X-API-Key: new_key_2" ` +
				`-H "Authorization: Bearer tok_bearer" https://api.example.com/v1/data`,
			leakedSecrets:    []string{"old_key_1", "new_key_2", "tok_bearer"},
			wantPlaceholders: []string{"API_TOKEN", "X_API_KEY"},
			check: func(t *testing.T, cfg *config.Config) {
				count := 0
				for k := range cfg.Headers {
					if strings.EqualFold(k, "x-api-key") {
						count++
					}
					if strings.EqualFold(k, "authorization") {
						t.Errorf("expected Bearer Authorization moved to BearerToken, not kept in Headers")
					}
				}
				if count != 1 {
					t.Errorf("expected 1 X-API-Key header, got %d (%v)", count, cfg.Headers)
				}
			},
		},
		{
			name:      "TLS insecure and cacert flags preserved",
			entryName: "edge/tls-flags",
			snippet: `curl -k --cacert ./router-ca.pem -H "Authorization: Bearer router-secret" ` +
				`https://router.local/v1/models`,
			leakedSecrets:    []string{"router-secret"},
			wantPlaceholders: []string{"API_TOKEN"},
			check: func(t *testing.T, cfg *config.Config) {
				if !cfg.Insecure || cfg.CACert != "./router-ca.pem" {
					t.Errorf("expected Insecure=true & CACert=./router-ca.pem, got %+v", cfg)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := setupLocalCollectionDir(t)
			placeholders, err := ImportCurlCommand(tc.entryName, tc.snippet)
			if err != nil {
				t.Fatalf("ImportCurlCommand failed: %v", err)
			}

			colBytes, err := os.ReadFile(filepath.Join(tmpDir, ".httli", "collections.json"))
			if err != nil {
				t.Fatal(err)
			}
			colStr := string(colBytes)
			for _, secret := range tc.leakedSecrets {
				if strings.Contains(colStr, secret) {
					t.Fatalf("collections.json leaked secret %q:\n%s", secret, colStr)
				}
			}

			pSet := make(map[string]bool, len(placeholders))
			for _, p := range placeholders {
				pSet[p] = true
			}
			for _, want := range tc.wantPlaceholders {
				if !pSet[want] {
					t.Errorf("missing expected placeholder %q in %v", want, placeholders)
				}
			}

			cfg, err := GetRequest(tc.entryName)
			if err != nil {
				t.Fatalf("GetRequest failed: %v", err)
			}
			if tc.check != nil {
				tc.check(t, cfg)
			}
		})
	}
}

func TestSaveRequest_RejectsLiteralFormSecret(t *testing.T) {
	setupLocalCollectionDir(t)

	err := SaveRequest("auth/form", &config.Config{
		Method: "POST",
		URL:    "https://auth.example.com/token",
		Body:   "grant_type=password&password=literal_secret",
	})
	if err == nil || !strings.Contains(err.Error(), "form body") {
		t.Fatalf("expected literal form secret rejection, got %v", err)
	}

	if err := SaveRequest("auth/form", &config.Config{
		Method: "POST",
		URL:    "https://auth.example.com/token",
		Body:   "grant_type=password&password={{PASSWORD}}",
	}); err != nil {
		t.Fatalf("expected placeholder form body to succeed, got %v", err)
	}
}
