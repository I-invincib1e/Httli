package client

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
)

func TestSafeClientBuilder_EnforcesStrictSSRFProxyAndTLS(t *testing.T) {
	proxyURL, _ := url.Parse("http://proxy.internal:8080")
	t.Setenv("HTTP_PROXY", "http://env-proxy.invalid:3128")
	t.Setenv("HTTPS_PROXY", "http://env-proxy.invalid:3128")

	cli, err := NewSafeClientBuilder().
		WithTimeout(5*time.Second).
		WithTLSConfig(&tls.Config{InsecureSkipVerify: true}). // must be stripped in strict mode
		WithProxyURL(proxyURL).                              // must be cleared in strict mode
		WithDialGuard(domain.SecurityPolicy{
			Mode:             domain.ModeServer,
			SSRFMode:         domain.SSRFModeStrict,
			AllowInsecureTLS: true, // strict mode still enforces InsecureSkipVerify=false
		}).
		WithRedirectPolicy(nil).
		Build()
	if err != nil {
		t.Fatalf("SafeClientBuilder.Build failed: %v", err)
	}
	if cli.Timeout != 5*time.Second {
		t.Fatalf("expected 5s timeout, got %v", cli.Timeout)
	}
	tr, ok := cli.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", cli.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("expected Transport.Proxy == nil in strict SSRF mode")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify forced false in strict mode")
	}
	if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected TLS >= 1.2, got %d", tr.TLSClientConfig.MinVersion)
	}
	if cli.CheckRedirect == nil {
		t.Fatal("expected CheckRedirect policy to be installed")
	}

	// Attempting to dial loopback/IMDS under strict SafeClientBuilder must be blocked by netguard.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, dialErr := cli.Get(srv.URL)
	if dialErr == nil {
		t.Fatal("expected SafeClientBuilder strict client to block loopback test server")
	}
	if !strings.Contains(strings.ToLower(dialErr.Error()), "blocked") &&
		!strings.Contains(strings.ToLower(dialErr.Error()), "loopback") &&
		!strings.Contains(strings.ToLower(dialErr.Error()), "ssrf") {
		t.Logf("loopback blocked error: %v", dialErr)
	}
}

func TestSafeClientBuilder_ZeroValueVerifiedRejected(t *testing.T) {
	var uninitialized SafeClientBuilder[VerifiedClient]
	if _, err := uninitialized.Build(); err == nil {
		t.Fatal("expected error when calling Build() on bypassed zero-value SafeClientBuilder[VerifiedClient]")
	}
}
