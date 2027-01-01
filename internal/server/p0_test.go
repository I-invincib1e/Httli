package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/auth"
	"github.com/I-invincib1e/httli/internal/domain"
)

func TestP0_BFFCookieSessionCSRFAndProxySecure(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	pwHash, err := h.auth.HashPassword("SuperSecret!123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_bff", Slug: "bff", Name: "BFF"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_bff", Username: "bffuser", PasswordHash: pwHash, SystemRole: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_bff", UserID: "usr_bff", EnvName: "dev", Role: domain.RoleEditor})

	trustedProxy := netip.MustParsePrefix("10.10.0.0/16")
	srv, err := NewServer(Config{
		Store:             h.store,
		Auth:              h.auth,
		Runner:            h.runner,
		Scrubber:          h.scrubber,
		TrustProxyHeaders: true,
		TrustedProxyCIDRs: []netip.Prefix{trustedProxy},
		AuthRateLimit:     -1,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Untrusted peer spoofing X-Forwarded-Proto: https must NOT mark session cookie Secure.
	loginBody, _ := json.Marshal(map[string]string{"username": "bffuser", "password": "SuperSecret!123"})
	reqUntrusted := httptest.NewRequest(http.MethodPost, "/v1/auth/session", strings.NewReader(string(loginBody)))
	reqUntrusted.RemoteAddr = "203.0.113.5:5000"
	reqUntrusted.Header.Set("X-Forwarded-Proto", "https")
	recUntrusted := httptest.NewRecorder()
	srv.ServeHTTP(recUntrusted, reqUntrusted)
	if recUntrusted.Code != http.StatusOK {
		t.Fatalf("POST /v1/auth/session failed: %d %s", recUntrusted.Code, recUntrusted.Body.String())
	}
	if strings.Contains(recUntrusted.Body.String(), "access_token") {
		t.Fatalf("BFF session response should not expose access_token in JSON body: %s", recUntrusted.Body.String())
	}
	var untrustedCookie *http.Cookie
	for _, c := range recUntrusted.Result().Cookies() {
		if c.Name == sessionCookieName {
			untrustedCookie = c
		}
	}
	if untrustedCookie == nil || !untrustedCookie.HttpOnly || untrustedCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax %s cookie, got %+v", sessionCookieName, untrustedCookie)
	}
	if untrustedCookie.Secure {
		t.Fatal("expected Secure=false when untrusted peer spoofs X-Forwarded-Proto: https")
	}

	// 2. Trusted proxy sending X-Forwarded-Proto: https must set Secure=true.
	reqTrusted := httptest.NewRequest(http.MethodPost, "/v1/auth/session", strings.NewReader(string(loginBody)))
	reqTrusted.RemoteAddr = "10.10.1.5:5000"
	reqTrusted.Header.Set("X-Forwarded-Proto", "https")
	recTrusted := httptest.NewRecorder()
	srv.ServeHTTP(recTrusted, reqTrusted)
	if recTrusted.Code != http.StatusOK {
		t.Fatalf("trusted proxy session login failed: %d", recTrusted.Code)
	}
	var sessCookie *http.Cookie
	for _, c := range recTrusted.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.Secure {
		t.Fatalf("expected Secure=true for trusted proxy X-Forwarded-Proto: https, got %+v", sessCookie)
	}

	// 3. GET /v1/auth/me works with httli_session cookie without Bearer header.
	meReq := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	meReq.AddCookie(sessCookie)
	meRec := httptest.NewRecorder()
	srv.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), "bffuser") {
		t.Fatalf("GET /v1/auth/me with cookie failed: %d %s", meRec.Code, meRec.Body.String())
	}

	// 4. CSRF defense on unsafe cookie-authenticated requests:
	//    a) Cross-site Sec-Fetch-Site must return 403
	crossReq := httptest.NewRequest(http.MethodPost, "/v1/workspaces/ws_bff/run", strings.NewReader(`{"collection_id":"c","request_id":"r","env_name":"dev"}`))
	crossReq.AddCookie(sessCookie)
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossRec := httptest.NewRecorder()
	srv.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site cookie POST, got %d %s", crossRec.Code, crossRec.Body.String())
	}

	//    b) Mismatched Origin must return 403
	evilOriginReq := httptest.NewRequest(http.MethodPost, "/v1/workspaces/ws_bff/run", strings.NewReader(`{"collection_id":"c","request_id":"r","env_name":"dev"}`))
	evilOriginReq.Host = "httli.internal"
	evilOriginReq.AddCookie(sessCookie)
	evilOriginReq.Header.Set("Origin", "https://evil.example")
	evilOriginRec := httptest.NewRecorder()
	srv.ServeHTTP(evilOriginRec, evilOriginReq)
	if evilOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched Origin cookie POST, got %d %s", evilOriginRec.Code, evilOriginRec.Body.String())
	}

	//    c) Missing same-origin headers altogether must return 403
	noHdrReq := httptest.NewRequest(http.MethodPost, "/v1/workspaces/ws_bff/run", strings.NewReader(`{"collection_id":"c","request_id":"r","env_name":"dev"}`))
	noHdrReq.AddCookie(sessCookie)
	noHdrRec := httptest.NewRecorder()
	srv.ServeHTTP(noHdrRec, noHdrReq)
	if noHdrRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cookie POST without Sec-Fetch-Site/Origin, got %d", noHdrRec.Code)
	}

	//    d) Same-origin cookie POST succeeds!
	sameOriginReq := httptest.NewRequest(http.MethodPost, "/v1/workspaces/ws_bff/run", strings.NewReader(`{"collection_id":"c","request_id":"r","env_name":"dev"}`))
	sameOriginReq.Host = "httli.internal"
	sameOriginReq.AddCookie(sessCookie)
	sameOriginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sameOriginReq.Header.Set("Origin", "https://httli.internal")
	sameOriginRec := httptest.NewRecorder()
	srv.ServeHTTP(sameOriginRec, sameOriginReq)
	if sameOriginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-origin cookie POST, got %d %s", sameOriginRec.Code, sameOriginRec.Body.String())
	}

	// 5. POST /v1/auth/logout clears session cookie cleanly.
	logoutReq := httptest.NewRequest(http.MethodPost, "/v1/auth/logout", nil)
	logoutReq.Host = "httli.internal"
	logoutReq.AddCookie(sessCookie)
	logoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutRec := httptest.NewRecorder()
	srv.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", logoutRec.Code)
	}
	var cleared *http.Cookie
	for _, c := range logoutRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			cleared = c
		}
	}
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("expected logout to clear %s cookie, got %+v", sessionCookieName, cleared)
	}
}

func TestP0_OIDCBrowserFlowSetsHttpOnlyCookieAndRedirectsUI(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	var mu sync.Mutex
	nonces := map[string]string{}
	var idpURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                 idpURL,
			"authorization_endpoint": idpURL + "/authorize",
			"token_endpoint":         idpURL + "/token",
			"jwks_uri":               idpURL + "/jwks.json",
		})
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]string{{
				"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
				"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.FormValue("code")
		mu.Lock()
		nonce := nonces[code]
		mu.Unlock()
		now := time.Now().UTC().Unix()
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		pay, _ := json.Marshal(map[string]interface{}{
			"iss": idpURL, "sub": "sub-browser-1", "aud": "cli-browser", "nonce": nonce,
			"iat": now, "exp": now + 300, "preferred_username": "oidc_browser",
		})
		inp := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
		d := sha256.Sum256([]byte(inp))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id_token": inp + "." + base64.RawURLEncoding.EncodeToString(sig),
		})
	})
	idp := httptest.NewServer(mux)
	defer idp.Close()
	idpURL = idp.URL

	h := newTestHarness(t, &auth.OIDCConfig{
		Issuer:            idp.URL,
		ClientID:          "cli-browser",
		RedirectURL:       "http://localhost/v1/auth/oidc/callback",
		AutoProvision:     true,
		AllowInsecureHTTP: true,
	})

	loginRec := doReq(t, h.srv, http.MethodGet, "/v1/auth/oidc/login?flow=browser", "", nil)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d (%s)", loginRec.Code, loginRec.Body.String())
	}
	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == oidcStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("expected oidcStateCookie to be set")
	}

	u, _ := url.Parse(loginRec.Header().Get("Location"))
	state := u.Query().Get("state")
	code := "code-browser-1"
	mu.Lock()
	nonces[code] = u.Query().Get("nonce")
	mu.Unlock()

	cbReq := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?code="+code+"&state="+url.QueryEscape(state), nil)
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	h.srv.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect to /ui/, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}
	loc := cbRec.Header().Get("Location")
	if loc != "/ui/" {
		t.Fatalf("expected redirect Location=/ui/, got %q", loc)
	}
	if strings.Contains(loc, "token") || strings.Contains(cbRec.Body.String(), "access_token") {
		t.Fatalf("browser OIDC callback leaked token in redirect/body")
	}

	var sessCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax %s cookie, got %+v", sessionCookieName, sessCookie)
	}

	// Browser session cookie immediately authenticates /v1/auth/me
	meReq := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
	meReq.AddCookie(sessCookie)
	meRec := httptest.NewRecorder()
	h.srv.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), "oidc_browser") {
		t.Fatalf("expected authenticated OIDC user on /v1/auth/me, got %d %s", meRec.Code, meRec.Body.String())
	}
}
