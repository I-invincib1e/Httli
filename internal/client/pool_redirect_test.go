package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
)

func TestTransportPool_StrictModeProxyNilAndNoDialTLSBypass(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8888")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8888")

	pool := NewTransportPool()
	strictPolicy := domain.SecurityPolicy{
		Mode:     domain.ModeServer,
		SSRFMode: domain.SSRFModeStrict,
	}

	tr, err := pool.Get(TransportOptions{Policy: strictPolicy})
	if err != nil {
		t.Fatalf("unexpected error getting strict transport: %v", err)
	}
	if tr.Proxy != nil {
		t.Fatal("expected Transport.Proxy == nil in strict SSRF mode, even when HTTP_PROXY env is set")
	}
	if tr.DialTLSContext != nil {
		t.Fatal("expected Transport.DialTLSContext == nil so DialContext/netguard is never bypassed")
	}
	if tr.DialContext == nil {
		t.Fatal("expected Transport.DialContext to be wired with netguard")
	}

	// Custom ProxyURL must be blocked in strict mode.
	if _, err := pool.Get(TransportOptions{
		Policy:   strictPolicy,
		ProxyURL: "http://proxy.internal:8080",
	}); err == nil {
		t.Fatal("expected custom ProxyURL to be blocked in strict SSRF mode")
	} else {
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
		}
	}

	// Live request to local httptest server must fail via netguard.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	hc := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	if _, err := hc.Get(srv.URL); err == nil {
		t.Fatal("expected strict TransportPool transport to block loopback server")
	} else {
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
		}
	}

	// Resolve override bypass attempt in strict mode must also fail.
	resolveTr, err := pool.Get(TransportOptions{
		Policy:  strictPolicy,
		Resolve: map[string]string{"api.example.com:443": "169.254.169.254"},
	})
	if err != nil {
		t.Fatalf("unexpected pool build error: %v", err)
	}
	if _, err := (&http.Client{Transport: resolveTr, Timeout: 2 * time.Second}).Get("https://api.example.com/latest/meta-data"); err == nil {
		t.Fatal("expected --resolve IMDS attempt to be blocked by netguard")
	}
}

func TestTransportPool_ReuseAndTLSProfileIsolation(t *testing.T) {
	pool := NewTransportPool()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	pemA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	pemB := generateSelfSignedCertPEM(t)

	cliPolicy := domain.SecurityPolicy{
		Mode:             domain.ModeCLI,
		SSRFMode:         domain.SSRFModeOff,
		AllowInsecureTLS: true,
		AllowLocalFiles:  true,
	}

	// Identical profiles return exact same *http.Transport instance and reuse TCP/TLS connections.
	opts1 := TransportOptions{
		Policy: cliPolicy,
		TLS:    &domain.TLSProfile{CACertPEM: pemA},
	}
	opts1Dup := TransportOptions{
		Policy: cliPolicy,
		TLS:    &domain.TLSProfile{CACertPEM: append([]byte(nil), pemA...)},
	}

	tr1, key1, err := pool.GetWithKey(opts1)
	if err != nil {
		t.Fatalf("GetWithKey(opts1) failed: %v", err)
	}
	tr1Dup, key1Dup, err := pool.GetWithKey(opts1Dup)
	if err != nil {
		t.Fatalf("GetWithKey(opts1Dup) failed: %v", err)
	}
	if tr1 != tr1Dup || key1 != key1Dup {
		t.Fatalf("expected identical profiles to reuse *http.Transport and key")
	}

	// Verify actual TCP/TLS connection reuse across two requests.
	hc := &http.Client{Transport: tr1, Timeout: 3 * time.Second}
	var reusedFlags []bool
	for i := 0; i < 2; i++ {
		var reused atomic.Bool
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ping", nil)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				reused.Store(info.Reused)
			},
		}))
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		reusedFlags = append(reusedFlags, reused.Load())
	}
	if reusedFlags[0] || !reusedFlags[1] {
		t.Fatalf("expected first request fresh conn and second request reused conn, got %v", reusedFlags)
	}

	// Different TLS/insecure profiles MUST produce isolated transports.
	trInsecure, keyInsecure, err := pool.GetWithKey(TransportOptions{
		Policy: cliPolicy,
		TLS:    &domain.TLSProfile{Insecure: true},
	})
	if err != nil {
		t.Fatalf("GetWithKey(insecure) failed: %v", err)
	}
	if trInsecure == tr1 || keyInsecure.TLSConfigHash == key1.TLSConfigHash {
		t.Fatal("expected Insecure=true profile to be isolated from verified CA profile")
	}

	trOtherCA, keyOtherCA, err := pool.GetWithKey(TransportOptions{
		Policy: cliPolicy,
		TLS:    &domain.TLSProfile{CACertPEM: pemB},
	})
	if err != nil {
		t.Fatalf("GetWithKey(pemB) failed: %v", err)
	}
	if trOtherCA == tr1 || keyOtherCA.TLSConfigHash == key1.TLSConfigHash {
		t.Fatal("expected different CACertPEM to produce distinct TLSConfigHash and transport")
	}

	// Request with wrong CA must fail TLS verification (proving isolation from pemA & insecure).
	if _, err := (&http.Client{Transport: trOtherCA, Timeout: 2 * time.Second}).Get(srv.URL); err == nil {
		t.Fatal("expected transport with pemB CA to reject srv certificate")
	}

	// Different Proxy, Resolve, and Policy also isolate transports.
	trProxy, keyProxy, err := pool.GetWithKey(TransportOptions{
		Policy:   cliPolicy,
		ProxyURL: "http://127.0.0.1:9999",
	})
	if err != nil {
		t.Fatalf("GetWithKey(proxy) failed: %v", err)
	}
	if trProxy == tr1 || keyProxy.ProxyHash == key1.ProxyHash {
		t.Fatal("expected distinct ProxyHash")
	}

	trResolve, keyResolve, err := pool.GetWithKey(TransportOptions{
		Policy:  cliPolicy,
		Resolve: map[string]string{"example.com:443": "93.184.216.34"},
	})
	if err != nil {
		t.Fatalf("GetWithKey(resolve) failed: %v", err)
	}
	if trResolve == tr1 || keyResolve.ResolveHash == key1.ResolveHash {
		t.Fatal("expected distinct ResolveHash")
	}

	strictWithCIDR := domain.SecurityPolicy{
		Mode:         domain.ModeServer,
		SSRFMode:     domain.SSRFModeStrict,
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	}
	trPolicy, keyPolicy, err := pool.GetWithKey(TransportOptions{Policy: strictWithCIDR})
	if err != nil {
		t.Fatalf("GetWithKey(strictWithCIDR) failed: %v", err)
	}
	if trPolicy == tr1 || keyPolicy.PolicyHash == key1.PolicyHash {
		t.Fatal("expected distinct PolicyHash")
	}
}

func TestTransportPool_PolicyBlocksInsecureAndLocalFilesInServerMode(t *testing.T) {
	pool := NewTransportPool()
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caPath, generateSelfSignedCertPEM(t), 0600); err != nil {
		t.Fatal(err)
	}

	serverPolicy := domain.SecurityPolicy{
		Mode:             domain.ModeServer,
		SSRFMode:         domain.SSRFModeStrict,
		AllowInsecureTLS: false,
		AllowLocalFiles:  false,
	}

	if _, err := pool.Get(TransportOptions{
		Policy: serverPolicy,
		TLS:    &domain.TLSProfile{Insecure: true},
	}); err == nil {
		t.Fatal("expected server policy with AllowInsecureTLS=false to reject Insecure=true")
	} else {
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
		}
	}

	if _, err := pool.Get(TransportOptions{
		Policy: serverPolicy,
		TLS:    &domain.TLSProfile{CACert: caPath},
	}); err == nil {
		t.Fatal("expected server policy with AllowLocalFiles=false to reject CACert file path")
	} else {
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
		}
	}
}

func TestTransportPool_Concurrency(t *testing.T) {
	pool := NewTransportPool()
	opts := TransportOptions{
		Policy: domain.SecurityPolicy{Mode: domain.ModeServer, SSRFMode: domain.SSRFModeStrict},
	}

	const workers = 32
	results := make([]*http.Transport, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tr, err := pool.Get(opts)
			if err != nil {
				t.Errorf("worker %d failed: %v", idx, err)
				return
			}
			results[idx] = tr
		}(i)
	}
	wg.Wait()

	for i := 1; i < workers; i++ {
		if results[i] != results[0] {
			t.Fatalf("expected all goroutines to share identical pooled transport")
		}
	}
	if pool.Len() != 1 {
		t.Fatalf("expected pool.Len() == 1, got %d", pool.Len())
	}
}

func TestCheckRedirect_SecurityPolicies(t *testing.T) {
	// 1. Reject non-http/https schemes
	check := NewCheckRedirect(RedirectPolicy{FollowRedirects: true})
	originReq, _ := http.NewRequest(http.MethodGet, "https://api.example.com/start", nil)
	for _, badTarget := range []string{
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"ftp://files.example.com/dump",
		"javascript:alert(1)",
		"data:text/plain,hello",
	} {
		u, err := url.Parse(badTarget)
		if err != nil {
			t.Fatalf("url.Parse(%q) failed: %v", badTarget, err)
		}
		err = check(&http.Request{Method: http.MethodGet, URL: u, Header: http.Header{}}, []*http.Request{originReq})
		if err == nil {
			t.Fatalf("expected redirect to %q to be blocked", badTarget)
		}
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError for %q, got %T: %v", badTarget, err, err)
		}
	}

	// 2. Cross-origin query-string secret & header stripping (live servers)
	var destURL *url.URL
	var destHeaders http.Header
	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destURL = r.URL
		destHeaders = r.Header.Clone()
		w.WriteHeader(200)
	}))
	defer destSrv.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-secrets":
			http.Redirect(w, r, destSrv.URL+"/cb?token=secret-tok&api_key=ak-123&custom=my-secret-val&keep=yes&page=2", http.StatusFound)
		case "/redirect-307":
			http.Redirect(w, r, destSrv.URL+"/hook", http.StatusTemporaryRedirect)
		case "/redirect-308":
			http.Redirect(w, r, destSrv.URL+"/hook", http.StatusPermanentRedirect)
		case "/same-origin-307":
			http.Redirect(w, r, "/final-307", http.StatusTemporaryRedirect)
		case "/final-307":
			b, _ := io.ReadAll(r.Body)
			w.WriteHeader(200)
			_, _ = w.Write(b)
		case "/same-origin-ok":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("same-ok"))
		case "/same-origin-redir":
			http.Redirect(w, r, "/same-origin-ok?token=keep-same", http.StatusFound)
		}
	}))
	defer originSrv.Close()

	var crossCount atomic.Int32
	hc := &http.Client{
		CheckRedirect: NewCheckRedirect(RedirectPolicy{
			FollowRedirects: true,
			SecretValues:    []string{"my-secret-val"},
			OnCrossOriginRedirect: func(_, _ *url.URL) {
				crossCount.Add(1)
			},
		}),
	}
	req, _ := http.NewRequest(http.MethodGet, originSrv.URL+"/redirect-secrets", nil)
	req.Header.Set("Authorization", "Bearer my-secret-val")
	req.Header.Set("X-API-Key", "ak-123")
	req.Header.Set("X-Non-Sensitive", "hello")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("cross-origin GET redirect failed: %v", err)
	}
	_ = resp.Body.Close()

	if crossCount.Load() != 1 {
		t.Fatalf("expected OnCrossOriginRedirect called once, got %d", crossCount.Load())
	}
	if destHeaders.Get("Authorization") != "" || destHeaders.Get("X-API-Key") != "" {
		t.Fatalf("expected sensitive headers stripped, got Auth=%q X-API-Key=%q", destHeaders.Get("Authorization"), destHeaders.Get("X-API-Key"))
	}
	if destHeaders.Get("X-Non-Sensitive") != "hello" {
		t.Fatalf("expected non-sensitive header kept, got %q", destHeaders.Get("X-Non-Sensitive"))
	}
	q := destURL.Query()
	if q.Get("token") != "" || q.Get("api_key") != "" || q.Get("custom") != "" {
		t.Fatalf("expected sensitive query params stripped, got rawQuery=%q", destURL.RawQuery)
	}
	if q.Get("keep") != "yes" || q.Get("page") != "2" {
		t.Fatalf("expected safe query params preserved, got rawQuery=%q", destURL.RawQuery)
	}

	// 3. Block 307/308 POST/PUT/PATCH body forwarding across origins
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/redirect-307"},
		{http.MethodPut, "/redirect-307"},
		{http.MethodPatch, "/redirect-308"},
		{http.MethodPost, "/redirect-308"},
	} {
		r, _ := http.NewRequest(tc.method, originSrv.URL+tc.path, strings.NewReader(`{"secret":"payload"}`))
		_, err := hc.Do(r)
		if err == nil {
			t.Fatalf("expected %s %s cross-origin body redirect to be blocked", tc.method, tc.path)
		}
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError for %s %s, got %T: %v", tc.method, tc.path, err, err)
		}
	}

	// Same-origin 307 POST preserves body safely.
	same307Req, _ := http.NewRequest(http.MethodPost, originSrv.URL+"/same-origin-307", strings.NewReader(`{"ok":true}`))
	same307Resp, err := hc.Do(same307Req)
	if err != nil {
		t.Fatalf("expected same-origin 307 POST to succeed: %v", err)
	}
	sameBody, _ := io.ReadAll(same307Resp.Body)
	_ = same307Resp.Body.Close()
	if string(sameBody) != `{"ok":true}` {
		t.Fatalf("expected same-origin 307 POST body preserved, got %q", sameBody)
	}

	// 4. RoleRunner blocks cross-origin redirects completely while permitting same-origin redirects.
	runnerClient := &http.Client{
		CheckRedirect: NewCheckRedirect(RedirectPolicy{
			FollowRedirects: true,
			Role:            domain.RoleRunner,
		}),
	}

	if _, err := runnerClient.Get(originSrv.URL + "/redirect-secrets"); err == nil {
		t.Fatal("expected RoleRunner to block cross-origin redirect")
	} else {
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError for RoleRunner cross-origin redirect, got %T: %v", err, err)
		}
	}

	sameResp, err := runnerClient.Get(originSrv.URL + "/same-origin-redir")
	if err != nil {
		t.Fatalf("expected RoleRunner same-origin redirect to succeed: %v", err)
	}
	sameOK, _ := io.ReadAll(sameResp.Body)
	_ = sameResp.Body.Close()
	if string(sameOK) != "same-ok" {
		t.Fatalf("unexpected same-origin response: %q", sameOK)
	}
}

func generateSelfSignedCertPEM(t *testing.T) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCheckRedirect_AllActiveHostAllowlistsAndPathCredentialHardening(t *testing.T) {
	var destURL *url.URL
	var destHeaders http.Header
	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destURL = r.URL
		destHeaders = r.Header.Clone()
		w.WriteHeader(200)
	}))
	defer destSrv.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-dest":
			http.Redirect(w, r, destSrv.URL+"/ok?x-amz-signature=sig123&x-amz-credential=cred123&keep=1", http.StatusFound)
		case "/to-dest-path-secret":
			http.Redirect(w, r, destSrv.URL+"/leak/top-secret-tok/end", http.StatusFound)
		case "/to-dest-encoded-path-secret":
			http.Redirect(w, r, destSrv.URL+"/leak/top%2Dsecret%2Dtok/end", http.StatusFound)
		case "/same-path-secret":
			http.Redirect(w, r, "/ok/top-secret-tok", http.StatusFound)
		case "/ok/top-secret-tok":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("same-secret-ok"))
		}
	}))
	defer originSrv.Close()

	originHost := strings.TrimPrefix(originSrv.URL, "http://")
	destHost := strings.TrimPrefix(destSrv.URL, "http://")

	// [M-1] Table-driven redirect allowlist intersection tests
	allowTests := []struct {
		name             string
		policyAllowed    string
		optsAllowed      string
		cfgAllowed       string
		wantRedirectPass bool
	}{
		{
			name:             "all lists allow both origin and dest",
			policyAllowed:    originHost + "," + destHost,
			optsAllowed:      originHost + "," + destHost,
			cfgAllowed:       originHost + "," + destHost,
			wantRedirectPass: true,
		},
		{
			name:             "opts.AllowedHosts restricts redirect even when policy & cfg allow dest",
			policyAllowed:    originHost + "," + destHost,
			optsAllowed:      originHost,
			cfgAllowed:       originHost + "," + destHost,
			wantRedirectPass: false,
		},
		{
			name:             "cfg.AllowedHosts restricts redirect even when policy & opts allow dest",
			policyAllowed:    originHost + "," + destHost,
			optsAllowed:      originHost + "," + destHost,
			cfgAllowed:       originHost,
			wantRedirectPass: false,
		},
		{
			name:             "policy.AllowedHosts restricts redirect even when opts & cfg allow dest",
			policyAllowed:    originHost,
			optsAllowed:      originHost + "," + destHost,
			cfgAllowed:       originHost + "," + destHost,
			wantRedirectPass: false,
		},
	}

	for _, tc := range allowTests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Method:          http.MethodGet,
				URL:             originSrv.URL + "/to-dest",
				FollowRedirects: true,
				AllowedHosts:    tc.cfgAllowed,
				Timeout:         3 * time.Second,
			}
			opts := ExecutionOptions{
				HasPolicy: true,
				Policy: domain.SecurityPolicy{
					Mode:         domain.ModeCLI,
					SSRFMode:     domain.SSRFModeOff,
					AllowedHosts: tc.policyAllowed,
				},
				AllowedHosts: tc.optsAllowed,
			}
			resp, err := ExecuteRequestWithOptions(context.Background(), cfg, opts)
			if tc.wantRedirectPass {
				if err != nil || resp == nil || resp.StatusCode != 200 {
					t.Fatalf("expected redirect to succeed, got resp=%+v err=%v", resp, err)
				}
			} else {
				if err == nil {
					t.Fatal("expected redirect to unapproved host to be blocked")
				}
				var pe *config.PolicyError
				if !errors.As(err, &pe) {
					t.Fatalf("expected *config.PolicyError for blocked redirect host, got %T: %v", err, err)
				}
			}
		})
	}

	// [M-3] Cross-origin strips x-amz-signature & x-amz-credential even with heuristic disabled
	scrubberNoHeuristic := redact.NewScrubber(
		redact.SecretProviderFunc(func() []string { return []string{"top-secret-tok"} }),
		redact.WithHeuristic(false),
	)
	hc := &http.Client{
		CheckRedirect: NewCheckRedirect(RedirectPolicy{
			FollowRedirects: true,
			Scrubber:        scrubberNoHeuristic,
		}),
	}

	req, _ := http.NewRequest(http.MethodGet, originSrv.URL+"/to-dest", nil)
	req.Header.Set("X-Amz-Signature", "aws-sig-val")
	req.Header.Set("X-Amz-Credential", "aws-cred-val")
	req.Header.Set("X-Safe", "keep-me")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("redirect failed: %v", err)
	}
	_ = resp.Body.Close()

	if destHeaders.Get("X-Amz-Signature") != "" || destHeaders.Get("X-Amz-Credential") != "" {
		t.Fatalf("expected x-amz-* headers stripped, got sig=%q cred=%q", destHeaders.Get("X-Amz-Signature"), destHeaders.Get("X-Amz-Credential"))
	}
	if destHeaders.Get("X-Safe") != "keep-me" {
		t.Fatalf("expected non-sensitive header preserved, got %q", destHeaders.Get("X-Safe"))
	}
	q := destURL.Query()
	if q.Get("x-amz-signature") != "" || q.Get("x-amz-credential") != "" {
		t.Fatalf("expected x-amz-* query params stripped, got rawQuery=%q", destURL.RawQuery)
	}
	if q.Get("keep") != "1" {
		t.Fatalf("expected non-sensitive query param preserved, got rawQuery=%q", destURL.RawQuery)
	}

	// [M-3] Cross-origin redirect with secret in URL Path or RawPath is blocked with PolicyError
	for _, pathTarget := range []string{"/to-dest-path-secret", "/to-dest-encoded-path-secret"} {
		_, err := hc.Get(originSrv.URL + pathTarget)
		if err == nil {
			t.Fatalf("expected cross-origin redirect with secret path (%s) to be blocked", pathTarget)
		}
		var pe *domain.PolicyError
		if !errors.As(err, &pe) || pe.Code != "redirect_secret_path_blocked" {
			t.Fatalf("expected PolicyError(redirect_secret_path_blocked) for %s, got %T: %v", pathTarget, err, err)
		}
	}

	// Same-origin redirect with secret in path remains allowed
	sameResp, err := hc.Get(originSrv.URL + "/same-path-secret")
	if err != nil {
		t.Fatalf("expected same-origin redirect to succeed, got: %v", err)
	}
	body, _ := io.ReadAll(sameResp.Body)
	_ = sameResp.Body.Close()
	if string(body) != "same-secret-ok" {
		t.Fatalf("unexpected body: %q", body)
	}
}
