package conn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
)

func TestConnectionsFile_LoadSaveAndRejectWildcards(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, ".httli", "connections.json")

	cf := &domain.ConnectionsFile{
		Connections: map[string]domain.ConnectionProfile{
			"prod": {
				BaseURL:    "https://api.example.com",
				DefaultEnv: "prod",
				Auth: &domain.AuthProfile{
					Type:     "bearer",
					TokenRef: "PROD_TOKEN",
				},
				Match: domain.MatchRule{
					ExactOrigins: []string{"https://api.example.com:443"},
					Priority:     10,
				},
			},
		},
	}

	if err := SaveConnectionsFile(path, cf); err != nil {
		t.Fatalf("SaveConnectionsFile failed: %v", err)
	}

	loaded, err := LoadConnectionsFile(path)
	if err != nil {
		t.Fatalf("LoadConnectionsFile failed: %v", err)
	}
	if loaded.Connections["prod"].Name != "prod" {
		t.Fatalf("expected Name normalized to 'prod', got %q", loaded.Connections["prod"].Name)
	}

	// Reject wildcard BaseURL or ExactOrigins on save
	badCF := &domain.ConnectionsFile{
		Connections: map[string]domain.ConnectionProfile{
			"wild": {
				BaseURL: "https://*.example.com",
			},
		},
	}
	if err := SaveConnectionsFile(path, badCF); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for wildcard BaseURL, got %v", err)
	}

	badOriginCF := &domain.ConnectionsFile{
		Connections: map[string]domain.ConnectionProfile{
			"wild2": {
				BaseURL: "https://api.example.com",
				Match: domain.MatchRule{
					ExactOrigins: []string{"https://*.example.com"},
				},
			},
		},
	}
	if err := SaveConnectionsFile(path, badOriginCF); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for wildcard exact_origins, got %v", err)
	}

	resolver := NewConnectionResolver(loaded)
	sums := resolver.Summaries()
	if len(sums) != 1 || sums[0].Name != "prod" || sums[0].Origin != "https://api.example.com" || sums[0].AuthType != "bearer" {
		t.Fatalf("unexpected summaries: %+v", sums)
	}
}

func TestConnectionResolver_AtSyntaxAndBarePathSafety(t *testing.T) {
	cf := &domain.ConnectionsFile{
		Connections: map[string]domain.ConnectionProfile{
			"stripe": {
				Name:       "stripe",
				BaseURL:    "https://api.stripe.com/v1",
				DefaultEnv: "prod",
				Auth: &domain.AuthProfile{
					Type:     "bearer",
					TokenRef: "STRIPE_KEY",
				},
			},
		},
	}
	resolver := NewConnectionResolver(cf)

	// 1. @conn/path expands cleanly and logs to Stderr
	var stderr bytes.Buffer
	res, err := resolver.Resolve(context.Background(), ResolveInput{
		Target: "@stripe/charges?limit=5",
		Env:    "staging",
		Policy: domain.SecurityPolicy{Mode: domain.ModeCLI},
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("unexpected error resolving @stripe/charges: %v", err)
	}
	if res == nil || res.TargetURL != "https://api.stripe.com/v1/charges?limit=5" {
		t.Fatalf("unexpected TargetURL: %+v", res)
	}
	if res.Origin != "https://api.stripe.com" || res.EffectiveEnv != "staging" || res.MatchedBy != "at_syntax" {
		t.Fatalf("unexpected ResolvedConnection: %+v", res)
	}
	wantLog := "[conn: stripe (staging) -> https://api.stripe.com]\n"
	if stderr.String() != wantLog {
		t.Fatalf("expected stderr log %q, got %q", wantLog, stderr.String())
	}

	// 2. @conn without path expands to BaseURL
	stderr.Reset()
	res, err = resolver.Resolve(context.Background(), ResolveInput{
		Target: "@stripe",
		Policy: domain.SecurityPolicy{Mode: domain.ModeCLI},
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("unexpected error resolving @stripe: %v", err)
	}
	if res.TargetURL != "https://api.stripe.com/v1" || res.EffectiveEnv != "prod" {
		t.Fatalf("unexpected result for @stripe: %+v", res)
	}

	// 3. Bare /path MUST NOT expand (protects against Git Bash MSYS2 path rewriting & accidental prod hits)
	stderr.Reset()
	res, err = resolver.Resolve(context.Background(), ResolveInput{
		Target: "/charges",
		Policy: domain.SecurityPolicy{Mode: domain.ModeCLI},
		Stderr: &stderr,
	})
	if err != nil || res != nil || stderr.Len() != 0 {
		t.Fatalf("expected bare /path without --conn to return (nil, nil), got res=%+v err=%v stderr=%q", res, err, stderr.String())
	}

	// Bare /path even with --conn MUST be refused instead of expanding
	if _, err := resolver.Resolve(context.Background(), ResolveInput{
		Target:       "/charges",
		ExplicitConn: "stripe",
		Policy:       domain.SecurityPolicy{Mode: domain.ModeCLI},
	}); err == nil {
		t.Fatal("expected bare /path with --conn to be refused")
	}

	// Unknown @conn returns ErrNotFound
	if _, err := resolver.Resolve(context.Background(), ResolveInput{
		Target: "@missing/charges",
		Policy: domain.SecurityPolicy{Mode: domain.ModeCLI},
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown connection, got %v", err)
	}
}

func TestConnectionResolver_TrailingSlashPreservation(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		target  string
		wantURL string
	}{
		{
			name:    "root base with trailing slash path",
			baseURL: "https://api.example.com",
			target:  "@svc/v1/items/",
			wantURL: "https://api.example.com/v1/items/",
		},
		{
			name:    "base path with trailing slash suffix and query",
			baseURL: "https://api.example.com/api",
			target:  "@svc/v1/items/?active=true#top",
			wantURL: "https://api.example.com/api/v1/items/?active=true#top",
		},
		{
			name:    "base path with trailing slash and suffix without trailing slash",
			baseURL: "https://api.example.com/api/",
			target:  "@svc/v1/items",
			wantURL: "https://api.example.com/api/v1/items",
		},
		{
			name:    "root slash suffix on base path",
			baseURL: "https://api.example.com/api",
			target:  "@svc/",
			wantURL: "https://api.example.com/api/",
		},
		{
			name:    "dot-dot normalization preserves trailing slash",
			baseURL: "https://api.example.com",
			target:  "@svc/v1/foo/../items/",
			wantURL: "https://api.example.com/v1/items/",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resolver := NewConnectionResolver(&domain.ConnectionsFile{
				Connections: map[string]domain.ConnectionProfile{
					"svc": {
						Name:    "svc",
						BaseURL: tc.baseURL,
					},
				},
			})
			res, err := resolver.Resolve(context.Background(), ResolveInput{
				Target: tc.target,
				Policy: domain.SecurityPolicy{Mode: domain.ModeCLI},
			})
			if err != nil {
				t.Fatalf("Resolve(%q) failed: %v", tc.target, err)
			}
			if res == nil || res.TargetURL != tc.wantURL {
				t.Fatalf("Resolve(%q) = %+v, want TargetURL %q", tc.target, res, tc.wantURL)
			}
		})
	}
}

func TestConnectionResolver_OriginLockAndWildcardProtection(t *testing.T) {
	cf := &domain.ConnectionsFile{
		Connections: map[string]domain.ConnectionProfile{
			"api": {
				Name:          "api",
				BaseURL:       "https://api.example.com",
				DefaultEnv:    "prod",
				AllowLocalDev: true,
				Auth: &domain.AuthProfile{
					Type:     "bearer",
					TokenRef: "API_TOKEN",
				},
				Match: domain.MatchRule{
					ExactOrigins: []string{"https://api.example.com:443", "https://alt.example.com:8443"},
					// Even if legacy/bad data includes wildcard hosts or wildcard origins, resolver MUST NEVER auto-match them!
					Hosts:        []string{"*.example.com", "sub.example.com"},
					PathPrefixes: []string{"/v1"},
				},
			},
		},
	}
	resolver := NewConnectionResolver(cf)

	// 1. Exact (scheme, host, port) + path prefix matches
	var stderr bytes.Buffer
	res, err := resolver.Resolve(context.Background(), ResolveInput{
		Target: "https://api.example.com:443/v1/users",
		Policy: domain.SecurityPolicy{Mode: domain.ModeServer, Role: domain.RoleRunner, SSRFMode: domain.SSRFModeStrict},
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("exact origin match failed: %v", err)
	}
	if res == nil || res.Profile.Name != "api" || res.Origin != "https://api.example.com" {
		t.Fatalf("unexpected match: %+v", res)
	}
	if !strings.Contains(stderr.String(), "[conn: api (prod) -> https://api.example.com]") {
		t.Fatalf("missing expected stderr log, got %q", stderr.String())
	}

	// 2. Wildcard subdomains and Match.Hosts without exact origin MUST NOT match
	for _, target := range []string{
		"https://sub.example.com/v1/users",
		"https://evil.example.com/v1/users",
		"http://api.example.com/v1/users",       // wrong scheme/port
		"https://api.example.com:8443/v1/users", // wrong port
		"https://api.example.com/v2/users",      // wrong path prefix
	} {
		res, err := resolver.Resolve(context.Background(), ResolveInput{
			Target: target,
			Policy: domain.SecurityPolicy{Mode: domain.ModeCLI},
		})
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", target, err)
		}
		if res != nil {
			t.Fatalf("target %s MUST NOT auto-match origin-locked profile, matched %+v", target, res)
		}
	}

	// 3. RoleRunner is strictly locked to approved origins even with AllowLocalDev=true and explicit --conn!
	runnerPolicy := domain.SecurityPolicy{
		Mode:     domain.ModeServer,
		Role:     domain.RoleRunner,
		SSRFMode: domain.SSRFModeStrict,
	}
	for _, overrideURL := range []string{
		"http://127.0.0.1:8080/v1/users",
		"http://localhost:3000/v1/users",
		"https://staging.example.com/v1/users",
	} {
		_, err := resolver.Resolve(context.Background(), ResolveInput{
			Target:       overrideURL,
			ExplicitConn: "api",
			Policy:       runnerPolicy,
		})
		if err == nil {
			t.Fatalf("expected RoleRunner to reject override %s", overrideURL)
		}
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError for RoleRunner, got %T: %v", err, err)
		}
	}

	// RoleRunner succeeds on approved exact origin via --conn.
	if res, err := resolver.Resolve(context.Background(), ResolveInput{
		Target:       "https://alt.example.com:8443/v1/users",
		ExplicitConn: "api",
		Policy:       runnerPolicy,
	}); err != nil || res == nil || res.Origin != "https://alt.example.com:8443" {
		t.Fatalf("expected RoleRunner to succeed on approved exact_origin, got res=%+v err=%v", res, err)
	}

	// 4. Editor/Admin/Owner can do frictionless local dev & staging overrides with explicit --conn or AllowLocalDev.
	for _, role := range []string{domain.RoleEditor, domain.RoleAdmin, domain.RoleOwner} {
		rolePolicy := domain.SecurityPolicy{Mode: domain.ModeServer, Role: role}

		// Local dev via ProfileHint + AllowLocalDev=true
		stderr.Reset()
		devRes, err := resolver.Resolve(context.Background(), ResolveInput{
			Target:      "http://127.0.0.1:8080/v1/users",
			ProfileHint: "api",
			Env:         "dev",
			Policy:      rolePolicy,
			Stderr:      &stderr,
		})
		if err != nil || devRes == nil || !devRes.IsOverride {
			t.Fatalf("expected %s local dev override via AllowLocalDev to succeed, got res=%+v err=%v", role, devRes, err)
		}
		if !strings.Contains(stderr.String(), "[conn: api (dev) -> http://127.0.0.1:8080]") {
			t.Fatalf("missing local dev log for %s: %q", role, stderr.String())
		}

		// Staging HTTPS override via explicit --conn
		stderr.Reset()
		stgRes, err := resolver.Resolve(context.Background(), ResolveInput{
			Target:       "https://staging.example.com/v1/users",
			ExplicitConn: "api",
			Env:          "staging",
			Policy:       rolePolicy,
			Stderr:       &stderr,
		})
		if err != nil || stgRes == nil || !stgRes.IsOverride || stgRes.Origin != "https://staging.example.com" {
			t.Fatalf("expected %s explicit --conn staging override to succeed, got res=%+v err=%v", role, stgRes, err)
		}
		if !strings.Contains(stderr.String(), "[conn: api (staging) -> https://staging.example.com]") {
			t.Fatalf("missing staging log for %s: %q", role, stderr.String())
		}
	}

	// 5. Plaintext remote HTTP with auth secret (AllowHTTPAuth=false) is blocked even for editor.
	_, err = resolver.Resolve(context.Background(), ResolveInput{
		Target:       "http://staging.example.com/v1/users",
		ExplicitConn: "api",
		Policy:       domain.SecurityPolicy{Mode: domain.ModeCLI, Role: domain.RoleEditor},
	})
	if err == nil {
		t.Fatal("expected remote plaintext HTTP auth without AllowHTTPAuth to be blocked")
	}
	var pe *domain.PolicyError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
	}
}

func TestBuildAuthHeaders_DoesNotMutateProfile(t *testing.T) {
	prof := domain.ConnectionProfile{
		Name:    "svc",
		Headers: map[string]string{"Accept": "application/json"},
		Auth: &domain.AuthProfile{
			Type:     "bearer",
			TokenRef: "SVC_TOKEN",
		},
	}
	headers, err := BuildAuthHeaders(prof, nil, func(ref string) (string, bool) {
		if ref == "SVC_TOKEN" {
			return "tok-secret", true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("BuildAuthHeaders failed: %v", err)
	}
	if headers["Authorization"] != "Bearer tok-secret" || headers["Accept"] != "application/json" {
		t.Fatalf("unexpected headers: %+v", headers)
	}
	if _, exists := prof.Headers["Authorization"]; exists {
		t.Fatal("BuildAuthHeaders must not mutate profile.Headers")
	}
}

func TestRefreshCoordinator_ConcurrentSingleflightDeduplication(t *testing.T) {
	var refreshCalls atomic.Int32
	var apiCalls atomic.Int32
	var currentValidToken atomic.Value
	currentValidToken.Store("tok-1")

	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		auth := r.Header.Get("Authorization")
		want := "Bearer " + currentValidToken.Load().(string)
		if auth != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("authorized"))
	}))
	defer srv.Close()

	coord := NewRefreshCoordinator(RefreshCoordinatorOptions{})
	key := domain.SessionKey{
		WorkspaceID:    "ws-1",
		EnvName:        "prod",
		UserID:         "user-1",
		ConnectionName: "billing",
		Origin:         srv.URL,
	}
	prof := domain.ConnectionProfile{
		Name:    "billing",
		BaseURL: srv.URL,
		Auth: &domain.AuthProfile{
			Type:          "oauth2_cc",
			RefreshOn401:  true,
			AllowHTTPAuth: true,
		},
	}

	refresher := func(ctx context.Context, k domain.SessionKey, p domain.ConnectionProfile) (*domain.SessionRecord, error) {
		refreshCalls.Add(1)
		time.Sleep(30 * time.Millisecond) // Hold window open so concurrent callers collide inside singleflight.
		currentValidToken.Store("tok-2")
		return &domain.SessionRecord{
			Key:         k,
			AccessToken: "tok-2",
			ExpiresAt:   time.Now().Add(time.Hour),
			UpdatedAt:   time.Now(),
		}, nil
	}

	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			resp, err := coord.DoWithRefresh(
				context.Background(),
				srv.Client(),
				key,
				prof,
				"tok-0", // All workers start with expired token tok-0
				func(ctx context.Context, accessToken string) (*http.Request, error) {
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/data", nil)
					if err != nil {
						return nil, err
					}
					req.Header.Set("Authorization", "Bearer "+accessToken)
					return req, nil
				},
				refresher,
			)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- errors.New("expected 200 after refresh, got " + resp.Status)
			}
		}()
	}

	close(gate)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("worker failed: %v", err)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected singleflight to deduplicate 20 concurrent 401s into 1 refresh, got %d", refreshCalls.Load())
	}

	// Latecomer still carrying failedToken "tok-0" reuses cached "tok-2" without triggering another refresh!
	rec, shared, err := coord.Refresh(context.Background(), key, prof, "tok-0", refresher)
	if err != nil || !shared || rec.AccessToken != "tok-2" {
		t.Fatalf("expected latecomer to reuse cached tok-2, got rec=%+v shared=%v err=%v", rec, shared, err)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected refreshCalls to remain 1 for latecomer, got %d", refreshCalls.Load())
	}

	// Different (workspace_id, env, user_id, conn_name) keys are isolated and refresh independently.
	keyUser2 := key
	keyUser2.UserID = "user-2"
	rec2, _, err := coord.Refresh(context.Background(), keyUser2, prof, "tok-0", refresher)
	if err != nil || rec2.AccessToken != "tok-2" {
		t.Fatalf("expected isolated refresh for user-2: %v", err)
	}
	if refreshCalls.Load() != 2 {
		t.Fatalf("expected distinct user key to trigger its own refresh (total 2), got %d", refreshCalls.Load())
	}
}

func TestRefreshCoordinator_CappedAtOneAndBlocksCrossOriginRedirects(t *testing.T) {
	// 1. Capped at 1 refresh attempt even if server keeps returning 401.
	always401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer always401.Close()

	var refreshCount atomic.Int32
	coord := NewRefreshCoordinator(RefreshCoordinatorOptions{})
	key := domain.SessionKey{
		WorkspaceID:    "ws-1",
		EnvName:        "prod",
		UserID:         "u-1",
		ConnectionName: "svc",
		Origin:         always401.URL,
	}
	prof := domain.ConnectionProfile{
		Name:    "svc",
		BaseURL: always401.URL,
		Auth: &domain.AuthProfile{
			Type:          "oauth2_cc",
			RefreshOn401:  true,
			AllowHTTPAuth: true,
		},
	}

	resp, err := coord.DoWithRefresh(
		context.Background(),
		always401.Client(),
		key,
		prof,
		"stale",
		func(ctx context.Context, tok string) (*http.Request, error) {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, always401.URL+"/fail", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			return req, nil
		},
		func(ctx context.Context, k domain.SessionKey, p domain.ConnectionProfile) (*domain.SessionRecord, error) {
			refreshCount.Add(1)
			return &domain.SessionRecord{Key: k, AccessToken: "fresh-still-401"}, nil
		},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected final 401 response, got %d", resp.StatusCode)
	}
	if refreshCount.Load() != 1 {
		t.Fatalf("expected refresh capped at 1 attempt, got %d", refreshCount.Load())
	}

	// 2. NEVER refresh after direct cross-origin redirect OR multi-hop cross-origin bounce.
	var originURL string
	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bounce-mid" {
			http.Redirect(w, r, originURL+"/bounce-end", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer destSrv.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross":
			http.Redirect(w, r, destSrv.URL+"/401", http.StatusFound)
		case "/bounce":
			http.Redirect(w, r, destSrv.URL+"/bounce-mid", http.StatusFound)
		case "/bounce-end":
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer originSrv.Close()
	originURL = originSrv.URL

	for _, path := range []string{"/cross", "/bounce"} {
		refreshCount.Store(0)
		coord2 := NewRefreshCoordinator(RefreshCoordinatorOptions{})
		key2 := domain.SessionKey{
			WorkspaceID:    "ws-1",
			EnvName:        "prod",
			UserID:         "u-1",
			ConnectionName: "svc",
			Origin:         originSrv.URL,
		}
		r, err := coord2.DoWithRefresh(
			context.Background(),
			originSrv.Client(),
			key2,
			prof,
			"tok-1",
			func(ctx context.Context, tok string) (*http.Request, error) {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, originSrv.URL+path, nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				return req, nil
			},
			func(ctx context.Context, k domain.SessionKey, p domain.ConnectionProfile) (*domain.SessionRecord, error) {
				refreshCount.Add(1)
				return &domain.SessionRecord{Key: k, AccessToken: "should-never-happen"}, nil
			},
		)
		if err != nil {
			t.Fatalf("path %s unexpected error: %v", path, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("path %s expected 401, got %d", path, r.StatusCode)
		}
		if refreshCount.Load() != 0 {
			t.Fatalf("path %s MUST NOT refresh after cross-origin redirect, got %d refreshes", path, refreshCount.Load())
		}
	}
}

func TestRefreshCoordinator_BuiltInOAuth2ClientCredentialsAndCancelIsolation(t *testing.T) {
	var tokenHits atomic.Int32
	oauthSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			tokenHits.Add(1)
			time.Sleep(40 * time.Millisecond)
			_ = r.ParseForm()
			if r.FormValue("grant_type") != "client_credentials" ||
				r.FormValue("client_id") != "cid-1" ||
				r.FormValue("client_secret") != "csec-1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"access_token": "oauth2-fresh-tok",
				"expires_in":   3600,
			})
		case "/resource":
			if r.Header.Get("Authorization") != "Bearer oauth2-fresh-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer oauthSrv.Close()

	coord := NewRefreshCoordinator(RefreshCoordinatorOptions{
		HTTPClient: oauthSrv.Client(),
		SecretLookup: func(ref string) (string, bool) {
			switch ref {
			case "CID":
				return "cid-1", true
			case "CSEC":
				return "csec-1", true
			default:
				return "", false
			}
		},
	})
	key := domain.SessionKey{
		WorkspaceID:    "ws",
		EnvName:        "prod",
		UserID:         "u1",
		ConnectionName: "idp",
		Origin:         oauthSrv.URL,
	}
	prof := domain.ConnectionProfile{
		Name:    "idp",
		BaseURL: oauthSrv.URL,
		Auth: &domain.AuthProfile{
			Type:            "oauth2_cc",
			TokenURL:        oauthSrv.URL + "/oauth/token",
			ClientIDRef:     "CID",
			ClientSecretRef: "CSEC",
			Scopes:          []string{"read", "write"},
			RefreshOn401:    true,
		},
	}

	// First caller cancels mid-flight; second caller sharing singleflight still succeeds!
	ctx1, cancel1 := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)

	var err1, err2 error
	var rec2 *domain.SessionRecord

	go func() {
		defer wg.Done()
		_, _, err1 = coord.Refresh(ctx1, key, prof, "old", nil)
	}()
	go func() {
		defer wg.Done()
		rec2, _, err2 = coord.Refresh(context.Background(), key, prof, "old", nil)
	}()

	time.Sleep(10 * time.Millisecond)
	cancel1()
	wg.Wait()

	if !errors.Is(err1, context.Canceled) {
		t.Fatalf("expected canceled caller to get context.Canceled, got %v", err1)
	}
	if err2 != nil || rec2 == nil || rec2.AccessToken != "oauth2-fresh-tok" {
		t.Fatalf("expected second caller to survive first caller cancel, got rec=%+v err=%v", rec2, err2)
	}
	if tokenHits.Load() != 1 {
		t.Fatalf("expected 1 OAuth2 token call, got %d", tokenHits.Load())
	}

	// Use refreshed token via DoWithRefresh cleanly.
	resp, err := coord.DoWithRefresh(
		context.Background(),
		oauthSrv.Client(),
		key,
		prof,
		"",
		func(ctx context.Context, tok string) (*http.Request, error) {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, oauthSrv.URL+"/resource", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			return req, nil
		},
		nil,
	)
	if err != nil {
		t.Fatalf("DoWithRefresh failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, body)
	}
	if apiCalls := tokenHits.Load(); apiCalls != 1 {
		t.Fatalf("expected tokenHits == 1, got %d", apiCalls)
	}
}

type memSessionBackend struct {
	mu   sync.Mutex
	recs map[domain.SessionKey]domain.SessionRecord
}

func (m *memSessionBackend) GetSession(_ context.Context, key domain.SessionKey) (*domain.SessionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[key]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := r
	return &cp, nil
}

func (m *memSessionBackend) PutSession(_ context.Context, rec domain.SessionRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recs == nil {
		m.recs = make(map[domain.SessionKey]domain.SessionRecord)
	}
	m.recs[rec.Key] = rec
	return nil
}

func TestRefreshCoordinator_PersistsToBackend(t *testing.T) {
	backend := &memSessionBackend{}
	coord := NewRefreshCoordinator(RefreshCoordinatorOptions{
		Backend: backend,
	})
	key := domain.SessionKey{
		WorkspaceID:    "ws1",
		EnvName:        "prod",
		UserID:         "u1",
		ConnectionName: "api",
		Origin:         "https://api.example.com",
	}
	prof := domain.ConnectionProfile{
		Name:    "api",
		BaseURL: "https://api.example.com",
		Auth: &domain.AuthProfile{
			Type:         "collection_login",
			RefreshOn401: true,
		},
	}

	rec, _, err := coord.Refresh(context.Background(), key, prof, "old", func(_ context.Context, k domain.SessionKey, _ domain.ConnectionProfile) (*domain.SessionRecord, error) {
		return &domain.SessionRecord{Key: k, AccessToken: "persisted-tok", ExpiresAt: time.Now().Add(time.Hour)}, nil
	})
	if err != nil || rec.AccessToken != "persisted-tok" {
		t.Fatalf("Refresh failed: rec=%+v err=%v", rec, err)
	}

	// A second coordinator backed by the same SessionBackend reads the persisted token.
	coord2 := NewRefreshCoordinator(RefreshCoordinatorOptions{Backend: backend})
	got, ok := coord2.GetCachedToken(context.Background(), key)
	if !ok || got.AccessToken != "persisted-tok" {
		t.Fatalf("expected second coordinator to load persisted token, got ok=%v rec=%+v", ok, got)
	}
}
