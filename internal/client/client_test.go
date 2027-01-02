package client

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
)

func makeConfig(url string) *config.Config {
	return &config.Config{
		Method:  "GET",
		URL:     url,
		Headers: make(map[string]string),
		Timeout: 5 * time.Second,
	}
}

// --- Basic success ---

func TestExecuteRequest_200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	resp, err := ExecuteRequest(makeConfig(srv.URL))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	if string(resp.Body) != `{"ok":true}` {
		t.Errorf("unexpected body: %q", resp.Body)
	}
}

// --- 4xx returns response (not error) ---

func TestExecuteRequest_404_ReturnsResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`not found`))
	}))
	defer srv.Close()

	resp, err := ExecuteRequest(makeConfig(srv.URL))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 404 {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

// --- 5xx body is captured ---

func TestExecuteRequest_5xx_BodyCaptured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		w.Write([]byte(`service unavailable body`))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Retry = 0 // no retries

	resp, err := ExecuteRequest(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 503 {
		t.Errorf("expected 503, got %d", resp.StatusCode)
	}
	if string(resp.Body) != "service unavailable body" {
		t.Errorf("expected 5xx body to be captured, got %q", resp.Body)
	}
}

// --- Retry: retries on 5xx and returns last response ---

func TestExecuteRequest_Retry_5xx(t *testing.T) {
	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.WriteHeader(500)
		w.Write([]byte(`error`))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Retry = 2
	cfg.RetryDelay = 0 // instant for tests

	resp, err := ExecuteRequest(cfg)
	if err != nil {
		t.Fatalf("unexpected error after retries: %v", err)
	}
	if callCount != 3 { // initial + 2 retries
		t.Errorf("expected 3 total calls, got %d", callCount)
	}
	if resp.StatusCode != 500 {
		t.Errorf("expected final 500 response, got %d", resp.StatusCode)
	}
}

// --- Retry: succeeds on second attempt ---

func TestExecuteRequest_Retry_SucceedsOnSecondAttempt(t *testing.T) {
	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Retry = 2
	cfg.RetryDelay = 0

	resp, err := ExecuteRequest(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("expected 200 on second attempt, got %d", resp.StatusCode)
	}
	if callCount != 2 {
		t.Errorf("expected 2 calls, got %d", callCount)
	}
}

// --- calcDelay ---

func TestCalcDelay_NoBackoff_Fixed(t *testing.T) {
	base := 2 * time.Second
	if d := calcDelay(base, 0, false); d != base {
		t.Errorf("expected fixed delay %v, got %v", base, d)
	}
	if d := calcDelay(base, 3, false); d != base {
		t.Errorf("expected fixed delay %v, got %v", base, d)
	}
}

func TestCalcDelay_Backoff_Doubles(t *testing.T) {
	base := 1 * time.Second
	if d := calcDelay(base, 0, true); d != base {
		t.Errorf("attempt 0: expected %v, got %v", base, d)
	}
	if d := calcDelay(base, 1, true); d != 2*time.Second {
		t.Errorf("attempt 1: expected 2s, got %v", d)
	}
	if d := calcDelay(base, 2, true); d != 4*time.Second {
		t.Errorf("attempt 2: expected 4s, got %v", d)
	}
}

func TestCalcDelay_Backoff_CappedAt30s(t *testing.T) {
	base := 10 * time.Second
	d := calcDelay(base, 10, true) // would be 10240s without cap
	if d != maxBackoffDelay {
		t.Errorf("expected cap at %v, got %v", maxBackoffDelay, d)
	}
}

// --- Invalid JSON body ---

func TestExecuteRequest_InvalidJSON_ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Method = "POST"
	cfg.Body = `{invalid json`

	_, err := ExecuteRequest(cfg)
	if err == nil {
		t.Error("expected error for invalid JSON body")
	}
}

func TestExecuteRequest_DoesNotMutateConfigHeaders(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.BearerToken = "ephemeral-token"
	cfg.Headers["X-Custom"] = "val"

	if _, err := ExecuteRequest(cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotAuth != "Bearer ephemeral-token" {
		t.Errorf("expected Authorization header sent on wire, got %q", gotAuth)
	}
	if _, exists := cfg.Headers["Authorization"]; exists {
		t.Error("ExecuteRequest must not mutate cfg.Headers with resolved Authorization header")
	}
}

func TestExecuteRequest_DurationIncludesBodyRead_And_TTFB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(80 * time.Millisecond)
		_, _ = w.Write([]byte("delayed body"))
	}))
	defer srv.Close()

	resp, err := ExecuteRequest(makeConfig(srv.URL))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(resp.Body) != "delayed body" {
		t.Errorf("unexpected body: %q", resp.Body)
	}
	if resp.Duration < 70*time.Millisecond {
		t.Errorf("expected Duration >= 70ms (including body read), got %v", resp.Duration)
	}
	if resp.TTFB >= resp.Duration {
		t.Errorf("expected TTFB (%v) < Duration (%v)", resp.TTFB, resp.Duration)
	}
}

func TestExecuteRequest_429_HonorsRetryAfterAndReadOnlyAndAllowlist(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Retry = 1
	cfg.RetryDelay = 10 // Retry-After: 0 should override the 10s default delay
	resp, err := ExecuteRequest(cfg)
	if err != nil {
		t.Fatalf("unexpected error on 429 retry: %v", err)
	}
	if resp.StatusCode != 200 || calls != 2 {
		t.Fatalf("expected 429 retry -> 200 on attempt 2, got status=%d calls=%d", resp.StatusCode, calls)
	}

	// ReadOnly blocks POST without touching network
	postCfg := makeConfig(srv.URL)
	postCfg.Method = "POST"
	postCfg.ReadOnly = true
	if _, err := ExecuteRequest(postCfg); err == nil {
		t.Fatal("expected --read-only to block POST")
	}

	// Host allowlist blocks unapproved host and blocks cross-host redirect
	blockedCfg := makeConfig(srv.URL)
	blockedCfg.AllowedHosts = "api.allowed.example"
	if _, err := ExecuteRequest(blockedCfg); err == nil {
		t.Fatal("expected host allowlist to reject server host")
	}

	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer extSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, extSrv.URL+"/leak", http.StatusFound)
	}))
	defer redirSrv.Close()

	redirHost := strings.TrimPrefix(redirSrv.URL, "http://")
	redirCfg := makeConfig(redirSrv.URL)
	redirCfg.FollowRedirects = true
	redirCfg.AllowedHosts = redirHost
	redirCfg.Retry = 2
	redirCfg.RetryDelay = 0
	_, err = ExecuteRequest(redirCfg)
	if err == nil {
		t.Fatal("expected redirect to non-allowlisted host to be blocked")
	}
	var policyErr *config.PolicyError
	if !errors.As(err, &policyErr) {
		t.Fatalf("expected PolicyError for blocked redirect, got %T: %v", err, err)
	}
	if strings.Contains(err.Error(), "retries") {
		t.Errorf("policy validation failure must not report retry message, got: %v", err)
	}
}

func TestExecuteRequest_BodyValidation(t *testing.T) {
	var gotCT, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	// Plain-text bodies beginning with '{' or '[' must be allowed when Content-Type is non-JSON.
	for _, body := range []string{"{not valid json", "[INFO] server started"} {
		cfg := makeConfig(srv.URL)
		cfg.Method = "POST"
		cfg.Headers["Content-Type"] = "text/plain; charset=utf-8"
		cfg.Body = body
		resp, err := ExecuteRequest(cfg)
		if err != nil {
			t.Fatalf("expected text/plain body %q to succeed, got: %v", body, err)
		}
		if resp.StatusCode != 200 || gotBody != body || gotCT != "text/plain; charset=utf-8" {
			t.Errorf("unexpected server observation: status=%d ct=%q body=%q", resp.StatusCode, gotCT, gotBody)
		}
	}

	// NDJSON request bodies must be allowed.
	ndCfg := makeConfig(srv.URL)
	ndCfg.Method = "POST"
	ndCfg.Headers["Content-Type"] = "application/x-ndjson"
	ndCfg.Body = "{\"a\":1}\n{\"a\":2}\n"
	if _, err := ExecuteRequest(ndCfg); err != nil {
		t.Fatalf("expected NDJSON body to be allowed, got: %v", err)
	}

	// Explicit JSON Content-Type rejects invalid JSON even if it does not begin with '{' or '['.
	for _, ct := range []string{"application/json", "application/problem+json; charset=utf-8"} {
		badCfg := makeConfig(srv.URL)
		badCfg.Method = "POST"
		badCfg.Headers["Content-Type"] = ct
		badCfg.Body = "not json"
		if _, err := ExecuteRequest(badCfg); err == nil {
			t.Errorf("expected %q to reject non-JSON body", ct)
		}
	}

	// Valid JSON with default Content-Type succeeds and sends application/json.
	okCfg := makeConfig(srv.URL)
	okCfg.Method = "POST"
	okCfg.Body = `{"ok":true}`
	if _, err := ExecuteRequest(okCfg); err != nil {
		t.Fatalf("expected valid default JSON body to succeed: %v", err)
	}
	if gotCT != "application/json" {
		t.Errorf("expected default Content-Type application/json, got %q", gotCT)
	}
}

func TestExecuteRequest_RedirectCredentialProtection(t *testing.T) {
	// 1. Cross-origin redirect strips standard & custom credential headers while preserving safe headers.
	var mu sync.Mutex
	var destHeaders http.Header
	var bounceHeaders http.Header
	var originURL string

	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bounce-mid" {
			mu.Lock()
			target := originURL
			mu.Unlock()
			http.Redirect(w, r, target+"/bounce-end", http.StatusFound)
			return
		}
		mu.Lock()
		destHeaders = r.Header.Clone()
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte("dest"))
	}))
	defer destSrv.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross":
			http.Redirect(w, r, destSrv.URL+"/target", http.StatusFound)
		case "/same":
			http.Redirect(w, r, "/same-dest", http.StatusFound)
		case "/same-dest":
			mu.Lock()
			destHeaders = r.Header.Clone()
			mu.Unlock()
			w.WriteHeader(200)
		case "/bounce-start":
			http.Redirect(w, r, destSrv.URL+"/bounce-mid", http.StatusFound)
		case "/bounce-end":
			mu.Lock()
			bounceHeaders = r.Header.Clone()
			mu.Unlock()
			w.WriteHeader(200)
		}
	}))
	defer originSrv.Close()

	mu.Lock()
	originURL = originSrv.URL
	mu.Unlock()

	makeAuthedCfg := func(u string) *config.Config {
		cfg := makeConfig(u)
		cfg.FollowRedirects = true
		cfg.BearerToken = "secret-bearer"
		cfg.Headers["Proxy-Authorization"] = "Basic dXNlcjpwYXNz"
		cfg.Headers["Cookie"] = "sid=secret-cookie"
		cfg.Headers["X-API-Key"] = "secret-api-key"
		cfg.Headers["X-Auth-Token"] = "secret-auth-tok"
		cfg.Headers["X-Custom-Secret"] = "secret-custom"
		cfg.Headers["Accept"] = "application/json"
		cfg.Headers["X-Trace-Id"] = "trace-123"
		return cfg
	}

	if _, err := ExecuteRequest(makeAuthedCfg(originSrv.URL + "/cross")); err != nil {
		t.Fatalf("cross-origin redirect failed: %v", err)
	}
	for _, sensitive := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-API-Key", "X-Auth-Token", "X-Custom-Secret"} {
		if v := destHeaders.Get(sensitive); v != "" {
			t.Errorf("cross-origin redirect leaked %s=%q", sensitive, v)
		}
	}
	if destHeaders.Get("Accept") != "application/json" || destHeaders.Get("X-Trace-Id") != "trace-123" {
		t.Errorf("expected non-sensitive headers preserved across redirect, got Accept=%q X-Trace-Id=%q",
			destHeaders.Get("Accept"), destHeaders.Get("X-Trace-Id"))
	}

	// 2. Same-origin redirect preserves credentials.
	if _, err := ExecuteRequest(makeAuthedCfg(originSrv.URL + "/same")); err != nil {
		t.Fatalf("same-origin redirect failed: %v", err)
	}
	if destHeaders.Get("Authorization") != "Bearer secret-bearer" || destHeaders.Get("X-API-Key") != "secret-api-key" {
		t.Errorf("expected same-origin redirect to preserve credentials, got Auth=%q X-API-Key=%q",
			destHeaders.Get("Authorization"), destHeaders.Get("X-API-Key"))
	}

	// 3. Multi-hop bounce (origin -> cross-origin -> origin) does NOT re-attach credentials.
	if _, err := ExecuteRequest(makeAuthedCfg(originSrv.URL + "/bounce-start")); err != nil {
		t.Fatalf("bounce redirect failed: %v", err)
	}
	for _, sensitive := range []string{"Authorization", "Cookie", "X-API-Key", "X-Custom-Secret"} {
		if v := bounceHeaders.Get(sensitive); v != "" {
			t.Errorf("bounce redirect resurrected %s=%q", sensitive, v)
		}
	}

	// 4. HTTPS-to-HTTP downgrade strips credential headers conservatively (live TLS -> HTTP).
	var downgradeHeaders http.Header
	plainHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downgradeHeaders = r.Header.Clone()
		w.WriteHeader(200)
	}))
	defer plainHTTP.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainHTTP.URL+"/downgraded", http.StatusFound)
	}))
	defer tlsSrv.Close()

	downgradeCfg := makeAuthedCfg(tlsSrv.URL + "/start")
	if _, err := executeRequestWithTransport(context.Background(), downgradeCfg, nil, tlsSrv.Client().Transport); err != nil {
		t.Fatalf("HTTPS->HTTP redirect failed: %v", err)
	}
	for _, sensitive := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-API-Key", "X-Auth-Token", "X-Custom-Secret"} {
		if v := downgradeHeaders.Get(sensitive); v != "" {
			t.Errorf("HTTPS->HTTP downgrade leaked %s=%q", sensitive, v)
		}
	}
	if downgradeHeaders.Get("X-Trace-Id") != "trace-123" {
		t.Errorf("expected non-sensitive header preserved on downgrade redirect, got %q", downgradeHeaders.Get("X-Trace-Id"))
	}

	// 5. Same-host HTTPS -> HTTP downgrade (port 443 -> port 80) is treated conservatively.
	httpsOrigin, _ := url.Parse("https://api.example.com/start")
	httpDowngrade, _ := url.Parse("http://api.example.com/next")
	httpsSameDefaultPort, _ := url.Parse("https://api.example.com:443/next")
	if !shouldStripRedirectCredentials([]*http.Request{{URL: httpsOrigin}}, &http.Request{URL: httpDowngrade}) {
		t.Error("expected https://api.example.com -> http://api.example.com downgrade to strip credentials")
	}
	if shouldStripRedirectCredentials([]*http.Request{{URL: httpsOrigin}}, &http.Request{URL: httpsSameDefaultPort}) {
		t.Error("expected https://api.example.com -> https://api.example.com:443 to remain same-origin")
	}
}

func TestExecuteRequest_TLSInsecureAndCACert(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tlsSrv.Close()

	// 1. Default system roots reject untrusted test server cert
	defaultCfg := makeConfig(tlsSrv.URL)
	if _, err := ExecuteRequest(defaultCfg); err == nil {
		t.Fatal("expected TLS verification error without -k or --cacert")
	}

	// 2. -k / --insecure allows self-signed cert
	insecureCfg := makeConfig(tlsSrv.URL)
	insecureCfg.Insecure = true
	resp, err := ExecuteRequest(insecureCfg)
	if err != nil {
		t.Fatalf("Insecure=true request failed: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}

	// 3. --cacert trusts custom CA PEM
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "router-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}
	caCfg := makeConfig(tlsSrv.URL)
	caCfg.CACert = caPath
	resp, err = ExecuteRequest(caCfg)
	if err != nil {
		t.Fatalf("CACert request failed: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}

	// 4. Missing and invalid --cacert files fail with clear errors
	missingCfg := makeConfig(tlsSrv.URL)
	missingCfg.CACert = filepath.Join(tmpDir, "does-not-exist.pem")
	if _, err := ExecuteRequest(missingCfg); err == nil || !strings.Contains(err.Error(), "failed to read --cacert") {
		t.Errorf("expected --cacert read error, got %v", err)
	}

	badCAPath := filepath.Join(tmpDir, "bad.pem")
	if err := os.WriteFile(badCAPath, []byte("not a pem"), 0600); err != nil {
		t.Fatal(err)
	}
	badCfg := makeConfig(tlsSrv.URL)
	badCfg.CACert = badCAPath
	if _, err := ExecuteRequest(badCfg); err == nil || !strings.Contains(err.Error(), "no valid PEM") {
		t.Errorf("expected invalid PEM error, got %v", err)
	}
}

func TestExecuteRequest_RetryMethodSafety(t *testing.T) {
	runStatusCase := func(t *testing.T, method string, retryUnsafe bool, status int, header string, wantCalls int) {
		t.Helper()
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 1 {
				if header != "" {
					w.Header().Set("Retry-After", header)
				}
				w.WriteHeader(status)
				return
			}
			w.WriteHeader(200)
		}))
		defer srv.Close()

		cfg := makeConfig(srv.URL)
		cfg.Method = method
		cfg.Retry = 2
		cfg.RetryDelay = 0
		cfg.RetryUnsafe = retryUnsafe

		resp, err := ExecuteRequest(cfg)
		if err != nil {
			t.Fatalf("%s retryUnsafe=%v status=%d unexpected error: %v", method, retryUnsafe, status, err)
		}
		if calls != wantCalls {
			t.Fatalf("%s retryUnsafe=%v status=%d calls = %d, want %d (status=%d)", method, retryUnsafe, status, calls, wantCalls, resp.StatusCode)
		}
	}

	// Non-idempotent methods must not retry 5xx or 429 by default.
	runStatusCase(t, "POST", false, http.StatusInternalServerError, "", 1)
	runStatusCase(t, "POST", false, http.StatusTooManyRequests, "0", 1)
	runStatusCase(t, "PATCH", false, http.StatusBadGateway, "", 1)
	runStatusCase(t, "PATCH", false, http.StatusTooManyRequests, "0", 1)

	// Explicit opt-in retries POST and PATCH on 5xx and 429.
	runStatusCase(t, "POST", true, http.StatusInternalServerError, "", 2)
	runStatusCase(t, "POST", true, http.StatusTooManyRequests, "0", 2)
	runStatusCase(t, "PATCH", true, http.StatusServiceUnavailable, "", 2)

	// Idempotent methods retry by default on 5xx and 429.
	runStatusCase(t, "PUT", false, http.StatusInternalServerError, "", 2)
	runStatusCase(t, "DELETE", false, http.StatusTooManyRequests, "0", 2)

	// Network error: POST/PATCH must not retry by default, but retry when RetryUnsafe=true; GET retries by default.
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	runNetCase := func(t *testing.T, method string, retryUnsafe bool, wantRetryMsg bool) {
		t.Helper()
		cfg := makeConfig(closedURL)
		cfg.Method = method
		cfg.Retry = 2
		cfg.RetryDelay = 0
		cfg.RetryUnsafe = retryUnsafe

		_, err := ExecuteRequest(cfg)
		if err == nil {
			t.Fatalf("expected network error for %s", method)
		}
		gotRetryMsg := strings.Contains(err.Error(), "after 2 retries")
		if gotRetryMsg != wantRetryMsg {
			t.Fatalf("%s retryUnsafe=%v err=%q (wantRetryMsg=%v)", method, retryUnsafe, err.Error(), wantRetryMsg)
		}
	}

	runNetCase(t, "POST", false, false)
	runNetCase(t, "PATCH", false, false)
	runNetCase(t, "POST", true, true)
	runNetCase(t, "PATCH", true, true)
	runNetCase(t, "GET", false, true)
}
