package config

import "testing"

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
