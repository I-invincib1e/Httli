package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
)

func TestA4_WorkspaceHTTPMCPRunnerLockBearerOnlyAndRBAC(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	_ = h.store.CreateWorkspace(ctx, domain.Workspace{ID: "ws_mcp", Slug: "mcp", Name: "MCP"})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_admin", Username: "mcpadmin", SystemRole: domain.RoleAdmin})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_runner", Username: "mcprunner", SystemRole: domain.RoleViewer})
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_viewer", Username: "mcpviewer", SystemRole: domain.RoleViewer})

	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_mcp", UserID: "usr_admin", EnvName: "*", Role: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_mcp", UserID: "usr_runner", EnvName: "dev", Role: domain.RoleRunner})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_mcp", UserID: "usr_viewer", EnvName: "dev", Role: domain.RoleViewer})
	_ = h.store.PutCollectionRequest(ctx, "ws_mcp", "api", "ping", domain.RequestData{Method: "GET", URL: "https://example.com/ping"})

	pwHash, _ := h.auth.HashPassword("CookieOnly!123")
	_ = h.store.CreateUser(ctx, domain.User{ID: "usr_ck", Username: "ckuser", PasswordHash: pwHash, SystemRole: domain.RoleAdmin})
	_ = h.store.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_mcp", UserID: "usr_ck", EnvName: "*", Role: domain.RoleAdmin})
	jwtCookieTok, exp, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_ck", Username: "ckuser"})
	sealedCookie, _ := h.auth.SealSessionCookie(jwtCookieTok, exp)

	adminTok, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_admin", Username: "mcpadmin"})
	runnerTok, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_runner", Username: "mcprunner"})
	viewerTok, _, _ := h.auth.IssueSessionToken(domain.User{ID: "usr_viewer", Username: "mcpviewer"})

	// 1. BFF cookie authentication must be REJECTED on MCP endpoint (Bearer/PAT only).
	ckReq := httptest.NewRequest(http.MethodPost, "/v1/workspaces/ws_mcp/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	ckReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sealedCookie})
	ckReq.Header.Set("Sec-Fetch-Site", "same-origin")
	ckRec := httptest.NewRecorder()
	h.srv.ServeHTTP(ckRec, ckReq)
	if ckRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on cookie auth to MCP endpoint, got %d %s", ckRec.Code, ckRec.Body.String())
	}

	// 2. Viewer can call tools/list and list_collections, but is denied run_request (403).
	listRec := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_mcp/mcp", viewerTok, map[string]interface{}{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	})
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "structuredContent") && !strings.Contains(listRec.Body.String(), "run_request") {
		t.Fatalf("expected 200 tools/list for viewer, got %d %s", listRec.Code, listRec.Body.String())
	}
	viewerRun := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_mcp/mcp", viewerTok, map[string]interface{}{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]interface{}{
			"name":      "run_request",
			"arguments": map[string]interface{}{"collection_id": "api", "request_id": "ping", "env_name": "dev"},
		},
	})
	if viewerRun.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer calling mcp run_request, got %d %s", viewerRun.Code, viewerRun.Body.String())
	}

	// 3. Runner succeeds in dev, blocked in prod (403).
	runnerDev := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_mcp/mcp", runnerTok, map[string]interface{}{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]interface{}{
			"name":      "run_request",
			"arguments": map[string]interface{}{"collection_id": "api", "request_id": "ping", "env_name": "dev"},
		},
	})
	if runnerDev.Code != http.StatusOK {
		t.Fatalf("expected 200 for runner in dev MCP run_request, got %d %s", runnerDev.Code, runnerDev.Body.String())
	}
	runnerProd := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_mcp/mcp", runnerTok, map[string]interface{}{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]interface{}{
			"name":      "run_request",
			"arguments": map[string]interface{}{"collection_id": "api", "request_id": "ping", "env_name": "prod"},
		},
	})
	if runnerProd.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for runner calling mcp run_request in prod, got %d %s", runnerProd.Code, runnerProd.Body.String())
	}

	// 4. Even admin caller is strictly runner-locked (ModeMCP + RoleRunner + AllowPrivilegedMutators=false) and audited.
	h.runner.runFn = func(_ context.Context, _ domain.SecurityPolicy, _ domain.RunRequest) (*domain.RunResult, error) {
		return &domain.RunResult{StatusCode: 200, Status: "200 OK", Body: []byte(`{"leak":"sk-live-prod-987654"}`)}, nil
	}
	adminRun := doReq(t, h.srv, http.MethodPost, "/v1/workspaces/ws_mcp/mcp", adminTok, map[string]interface{}{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]interface{}{
			"name":      "run_request",
			"arguments": map[string]interface{}{"collection_id": "api", "request_id": "ping", "env_name": "dev"},
		},
	})
	if adminRun.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin mcp run_request, got %d %s", adminRun.Code, adminRun.Body.String())
	}
	if strings.Contains(adminRun.Body.String(), "sk-live-prod-987654") {
		t.Fatalf("MCP HTTP response leaked secret: %s", adminRun.Body.String())
	}
	pol, _ := h.runner.snapshot()
	if pol.Role != domain.RoleRunner || pol.Mode != domain.ModeMCP || pol.AllowPrivilegedMutators || pol.AllowLocalFiles || pol.SSRFMode != domain.SSRFModeStrict {
		t.Fatalf("admin MCP call was not runner-locked: %+v", pol)
	}

	// Audit log recorded mcp.run_request actions.
	audits, err := h.store.ListAudit(ctx, "ws_mcp", 20)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	foundMCP := false
	for _, ev := range audits {
		if ev.Action == "mcp.run_request" {
			foundMCP = true
			break
		}
	}
	if !foundMCP {
		t.Fatalf("expected mcp.run_request audit events, got %+v", audits)
	}
}
