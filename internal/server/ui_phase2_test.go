package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
)

func TestPhase2_EmbeddedWorkbenchBFFAndCSPInvariants(t *testing.T) {
	h := newTestHarness(t, nil)

	htmlRec := doReq(t, h.srv, http.MethodGet, "/ui/", "", nil)
	if htmlRec.Code != http.StatusOK {
		t.Fatalf("GET /ui/: %d", htmlRec.Code)
	}
	csp := htmlRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	htmlBody := htmlRec.Body.String()
	for _, want := range []string{
		`id="role-badge"`,
		`id="secret-setter-form"`,
		`id="pat-mint-btn"`,
		`id="pat-modal"`,
		`id="cancel-run-btn"`,
		`id="stream-view-toggle"`,
		`id="copy-httli-btn"`,
		`id="copy-curl-btn"`,
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("UI HTML missing %s", want)
		}
	}

	jsRec := doReq(t, h.srv, http.MethodGet, "/ui/app.js", "", nil)
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET /ui/app.js: %d", jsRec.Code)
	}
	js := jsRec.Body.String()
	for _, forbidden := range []string{"httli_session_token", "TOKEN_KEY", "sessionStorage.setItem(\"token", "localStorage"} {
		if strings.Contains(js, forbidden) {
			t.Fatalf("UI JS must not persist session secrets via %q", forbidden)
		}
	}
	for _, required := range []string{
		`"/v1/auth/session"`,
		`"/v1/auth/logout"`,
		`"/v1/auth/oidc/login?flow=browser"`,
		`AbortController`,
		`requestAnimationFrame`,
		`resolveActiveEnvRole`,
		`"/v1/tokens"`,
	} {
		if !strings.Contains(js, required) {
			t.Fatalf("UI JS missing Phase 2 feature %s", required)
		}
	}

	cssRec := doReq(t, h.srv, http.MethodGet, "/ui/app.css", "", nil)
	if cssRec.Code != http.StatusOK || !strings.Contains(cssRec.Body.String(), ".method-post") {
		t.Fatalf("UI CSS missing method color badge styles")
	}
}

func TestPhase2_WorkbenchBFFWorkflowEndToEnd(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	pwHash, err := h.auth.HashPassword("WorkbenchPass!123")
	if err != nil {
		t.Fatal(err)
	}
	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_ui", Slug: "ui", Name: "UI"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_ui", Username: "uieditor", PasswordHash: pwHash, SystemRole: domain.RoleViewer})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_ui", UserID: "usr_ui", EnvName: "dev", Role: domain.RoleEditor})

	// 1. Login via /v1/auth/session -> receives HttpOnly httli_session cookie.
	loginReq := httptest.NewRequest(http.MethodPost, "/v1/auth/session", strings.NewReader(`{"username":"uieditor","password":"WorkbenchPass!123"}`))
	loginRec := httptest.NewRecorder()
	h.srv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/auth/session: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing httli_session cookie")
	}

	doCookie := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = "ui.httli.test"
		req.AddCookie(sessCookie)
		if method != http.MethodGet {
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Origin", "http://ui.httli.test")
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, req)
		return rec
	}

	// 2. Editor writes write-only secret via PUT /v1/workspaces/ws_ui/secrets/dev and deletes it cleanly.
	putSec := doCookie(http.MethodPut, "/v1/workspaces/ws_ui/secrets/dev", `{"key":"UI_VAR","value":"super_ui_sec","is_secret":true,"scope":"shared"}`)
	if putSec.Code != http.StatusOK {
		t.Fatalf("PUT secret: %d %s", putSec.Code, putSec.Body.String())
	}
	delSec := doCookie(http.MethodDelete, "/v1/workspaces/ws_ui/secrets/dev/UI_VAR?scope=shared&version=1", "")
	if delSec.Code != http.StatusOK {
		t.Fatalf("DELETE secret: %d %s", delSec.Code, delSec.Body.String())
	}

	// 3. Two-click PAT Mint + Revoke via BFF cookie.
	mintRec := doCookie(http.MethodPost, "/v1/tokens", `{"workspace_id":"ws_ui","name":"ui-agent","env_roles":{"dev":"runner"},"expires_in":"24h"}`)
	if mintRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/tokens: %d %s", mintRec.Code, mintRec.Body.String())
	}
	var minted struct {
		Token  string             `json:"token"`
		Record domain.TokenRecord `json:"record"`
	}
	if err := json.Unmarshal(mintRec.Body.Bytes(), &minted); err != nil || !strings.HasPrefix(minted.Token, "httli_pat_") || minted.Record.ID == "" {
		t.Fatalf("unexpected minted PAT response: err=%v body=%s", err, mintRec.Body.String())
	}
	revRec := doCookie(http.MethodDelete, "/v1/tokens/"+minted.Record.ID, "")
	if revRec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/tokens/%s: %d %s", minted.Record.ID, revRec.Code, revRec.Body.String())
	}

	// 4. Logout clears cookie cleanly.
	outRec := doCookie(http.MethodPost, "/v1/auth/logout", "")
	if outRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/auth/logout: %d %s", outRec.Code, outRec.Body.String())
	}
}
