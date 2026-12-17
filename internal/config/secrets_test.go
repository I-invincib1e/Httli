package config

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestIsPlaceholderOnly(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"{{API_TOKEN}}", true},
		{"  {{ API_TOKEN }}  ", true},
		{"{{USER}}_{{PASS}}", false},
		{"{{A}}{{B}}", true},
		{"rawtoken", false},
		{"prefix_{{API_TOKEN}}", false},
		{"", false},
		{"   ", false},
	}

	for _, tc := range tests {
		if got := IsPlaceholderOnly(tc.input); got != tc.want {
			t.Errorf("IsPlaceholderOnly(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}

func TestSanitizeURL(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{
			input: "https://api.example.com/v1/users?page=2&sort=asc",
			want:  "https://api.example.com/v1/users?page=2&sort=asc",
		},
		{
			input: "https://user:secret@api.example.com/v1/users",
			want:  "https://api.example.com/v1/users",
		},
		{
			input: "https://api.example.com/v1/users?page=1&api_key=sk_12345&token=tok_abc",
			want:  "https://api.example.com/v1/users?page=1&api_key=REDACTED&token=REDACTED",
		},
		{
			input: "https://api.example.com/v1/users?api_key={{API_KEY}}",
			want:  "https://api.example.com/v1/users?api_key={{API_KEY}}",
		},
	}

	for _, tc := range tests {
		if got := SanitizeURL(tc.input); got != tc.want {
			t.Errorf("SanitizeURL(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestValidateNoLiteralURLSecrets(t *testing.T) {
	if err := ValidateNoLiteralURLSecrets("https://{{USER}}:{{PASS}}@{{BASE_HOST}}/items?token={{TOK}}&page=1"); err != nil {
		t.Errorf("expected placeholders in URL to be allowed, got: %v", err)
	}
	if err := ValidateNoLiteralURLSecrets("https://admin:secret@api.example.com/items"); err == nil {
		t.Error("expected literal URL userinfo to be rejected")
	}
	if err := ValidateNoLiteralURLSecrets("https://api.example.com/items?api_key=literal123"); err == nil {
		t.Error("expected literal sensitive query param to be rejected")
	}
}

func TestValidateNoLiteralJSONSecrets(t *testing.T) {
	if err := ValidateNoLiteralJSONSecrets(`{"user":"admin","password":"{{USER_PASS}}"}`); err != nil {
		t.Errorf("expected placeholder password in JSON to be allowed, got: %v", err)
	}
	if err := ValidateNoLiteralJSONSecrets(`{"user":"admin","name":"Alice"}`); err != nil {
		t.Errorf("expected non-secret JSON fields to be allowed, got: %v", err)
	}
	if err := ValidateNoLiteralJSONSecrets(`{"user":"admin","password":"secret123"}`); err == nil {
		t.Error("expected literal password in JSON to be rejected")
	}
	if err := ValidateNoLiteralJSONSecrets(`{"nested":{"api_key":"raw_key"}}`); err == nil {
		t.Error("expected literal nested api_key in JSON to be rejected")
	}
}

func TestMaskHeaderValue(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  string
	}{
		{"Authorization", "Bearer real_secret", "Bearer ***"},
		{"Authorization", "Token real_secret", "Token ***"},
		{"Authorization", "raw_secret", "***"},
		{"Authorization", "Bearer {{API_TOKEN}}", "Bearer {{API_TOKEN}}"},
		{"Proxy-Authorization", "Basic dXNlcjpwYXNz", "Basic ***"},
		{"X-API-Key", "sk_live_12345", "***"},
		{"xi-api-key", "eleven_secret", "***"},
		{"Private-Token", "glpat_123", "***"},
		{"Cookie", "session=abc123; csrf=xyz", "session=***; csrf=***"},
		{"Set-Cookie", "sid=secret123; Path=/; HttpOnly; SameSite=Lax", "sid=***; Path=/; HttpOnly; SameSite=Lax"},
		{"Accept", "application/json", "application/json"},
		{"Idempotency-Key", "req-123", "req-123"},
	}

	for _, tc := range cases {
		if got := MaskHeaderValue(tc.name, tc.value); got != tc.want {
			t.Errorf("MaskHeaderValue(%q, %q) = %q, want %q", tc.name, tc.value, got, tc.want)
		}
	}
}

func TestMaskURLForDisplay(t *testing.T) {
	got := MaskURLForDisplay("https://user:pass@api.example.com/v1?api_key=sk_123&page=2")
	want := "https://***:***@api.example.com/v1?api_key=***&page=2"
	if got != want {
		t.Errorf("MaskURLForDisplay = %q, want %q", got, want)
	}

	placeholder := "https://{{USER}}:{{PASS}}@api.example.com/v1?api_key={{API_KEY}}"
	if got := MaskURLForDisplay(placeholder); got != placeholder {
		t.Errorf("MaskURLForDisplay altered placeholders: got %q", got)
	}
}

func TestMaskJSONBody(t *testing.T) {
	masked := MaskJSONBody(`{"user":"demo","password":"secret","nested":{"token":"tok123"}}`)
	if masked == `{"user":"demo","password":"secret","nested":{"token":"tok123"}}` {
		t.Fatal("expected sensitive fields to be masked")
	}
	if !IsSensitiveJSONKey("password") || !IsSensitiveJSONKey("token") {
		t.Fatal("expected password and token to be sensitive")
	}
	if got := MaskJSONBody(`{"user":"demo","password":"{{PASS}}"}`); got != `{"user":"demo","password":"{{PASS}}"}` {
		t.Errorf("expected placeholders in JSON body to remain intact, got %q", got)
	}
}

func TestIsSensitiveEnvKey(t *testing.T) {
	for _, k := range []string{"API_TOKEN", "OPENAI_API_KEY", "DB_PASS", "SESSION_SECRET", "GITHUB_JWT"} {
		if !IsSensitiveEnvKey(k) {
			t.Errorf("expected %q to be treated as sensitive env key", k)
		}
	}
	for _, k := range []string{"BASE_URL", "API_VERSION", "BYPASS_CACHE", "DEBUG"} {
		if IsSensitiveEnvKey(k) {
			t.Errorf("expected %q NOT to be treated as sensitive env key", k)
		}
	}
}

func TestMaskBodyForDisplay_FormEncoded(t *testing.T) {
	got := MaskBodyForDisplay("user=alice&password=secret_form_val&api_key=k123", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	want := "user=alice&password=***&api_key=***"
	if got != want {
		t.Errorf("MaskBodyForDisplay = %q, want %q", got, want)
	}
}

func TestSanitizeError_MasksURLUserAndQuery(t *testing.T) {
	orig := &url.Error{
		Op:  "Get",
		URL: "https://user:pass@127.0.0.1:1/fail?api_key=secret_q&ok=1",
		Err: errors.New("connection refused"),
	}
	san := SanitizeError(orig)
	s := san.Error()
	for _, secret := range []string{"user", "pass", "secret_q"} {
		if strings.Contains(s, secret) {
			t.Fatalf("SanitizeError leaked %q: %s", secret, s)
		}
	}
	if !strings.Contains(s, "https://***:***@127.0.0.1:1/fail?api_key=***&ok=1") {
		t.Errorf("unexpected sanitized error string: %s", s)
	}
}

func TestMaskBodyForDisplay_CamelCaseAndFallbackRedaction(t *testing.T) {
	camel := MaskBodyForDisplay(`{"user":"demo","accessToken":"tok_abc","clientSecret":"sec_xyz"}`, nil)
	if strings.Contains(camel, "tok_abc") || strings.Contains(camel, "sec_xyz") {
		t.Fatalf("camelCase secrets leaked: %s", camel)
	}
	if !strings.Contains(camel, `"accessToken": "***"`) || !strings.Contains(camel, `"clientSecret": "***"`) {
		t.Errorf("expected camelCase secrets masked: %s", camel)
	}

	malformed := MaskBodyForDisplay(`{"password":"raw_pw", Authorization: Bearer raw_tok`, nil)
	if strings.Contains(malformed, "raw_pw") || strings.Contains(malformed, "raw_tok") {
		t.Fatalf("malformed body leaked secret: %s", malformed)
	}

	plain := MaskBodyForDisplay("[INFO] starting service {ok}", map[string]string{"Content-Type": "text/plain"})
	if plain != "[INFO] starting service {ok}" {
		t.Errorf("legitimate plain text was altered: %q", plain)
	}
}
