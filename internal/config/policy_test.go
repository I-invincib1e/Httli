package config

import "testing"

func TestCheckHostAllowed_And_ParseCaptureAssert(t *testing.T) {
	if err := CheckHostAllowed("api.example.com:443", "api.example.com"); err != nil {
		t.Errorf("expected exact host to match: %v", err)
	}
	if err := CheckHostAllowed("sub.api.example.com", "*.example.com"); err != nil {
		t.Errorf("expected wildcard subdomain to match: %v", err)
	}
	if err := CheckHostAllowed("127.0.0.1:54321", "127.0.0.1:*"); err != nil {
		t.Errorf("expected wildcard port to match: %v", err)
	}
	if err := CheckHostAllowed("evil.com", "*.example.com"); err == nil {
		t.Error("expected disallowed host to fail")
	}
	if err := CheckHostAllowed("notexample.com", "*.example.com"); err == nil {
		t.Error("wildcard subdomain must require dot boundary")
	}

	k, v, err := ParseCaptureSpec("API_TOKEN=.data.token")
	if err != nil || k != "API_TOKEN" || v != ".data.token" {
		t.Fatalf("unexpected capture parse: %q %q %v", k, v, err)
	}
	if _, _, err := ParseCaptureSpec("bad-name=.x"); err == nil {
		t.Error("expected invalid var name error")
	}
	if err := ValidateAssertExpr(".data.ok==true"); err != nil {
		t.Errorf("expected valid assert expr: %v", err)
	}
	if err := ValidateAssertExpr("invalid"); err == nil {
		t.Error("expected invalid assert target to fail")
	}

	for _, u := range []string{"https://api.example.com", "localhost:20128/v1/chat", "127.0.0.1:8080/health"} {
		if !IsLikelyURLTarget(u) {
			t.Errorf("expected IsLikelyURLTarget(%q) = true", u)
		}
	}
	for _, nonURL := range []string{"auth/login", "collection", "--diag", ""} {
		if IsLikelyURLTarget(nonURL) {
			t.Errorf("expected IsLikelyURLTarget(%q) = false", nonURL)
		}
	}
}
