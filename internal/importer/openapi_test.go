package importer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/workspace"
)

func TestImportOpenAPI_V30YAML_ConnectionsAndSecrets(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "openapi_v30.yaml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	res, err := ImportOpenAPI(data, OpenAPIOptions{})
	if err != nil {
		t.Fatalf("ImportOpenAPI YAML: %v", err)
	}

	// Verify servers -> ConnectionProfiles in connections.json.
	prodConn, ok := res.Connections.Connections["acme-inventory-api"]
	if !ok {
		t.Fatalf("missing primary connection 'acme-inventory-api'; keys=%v", sortedConnKeys(res.Connections.Connections))
	}
	if prodConn.BaseURL != "https://api.acme.example.com/v1" {
		t.Fatalf("prod BaseURL = %q", prodConn.BaseURL)
	}
	if len(prodConn.Match.ExactOrigins) != 1 || prodConn.Match.ExactOrigins[0] != "https://api.acme.example.com" {
		t.Fatalf("unexpected ExactOrigins: %+v", prodConn.Match)
	}
	if len(prodConn.Match.PathPrefixes) != 1 || prodConn.Match.PathPrefixes[0] != "/v1" {
		t.Fatalf("unexpected PathPrefixes: %+v", prodConn.Match)
	}
	if prodConn.Auth == nil || prodConn.Auth.Type != "bearer" || prodConn.Auth.TokenRef != "API_TOKEN" {
		t.Fatalf("unexpected primary AuthProfile: %+v", prodConn.Auth)
	}
	if prodConn.TLS == nil || prodConn.TLS.ClientCert != "{{MTLS_CLIENT_CERT}}" || prodConn.TLS.ClientKey != "{{MTLS_CLIENT_KEY}}" {
		t.Fatalf("unexpected primary TLSProfile: %+v", prodConn.TLS)
	}

	regConn, ok := res.Connections.Connections["acme-inventory-api-regional"]
	if !ok {
		t.Fatalf("missing secondary connection 'acme-inventory-api-regional'")
	}
	if regConn.BaseURL != "https://{{ENV}}.acme.example.com/v1" {
		t.Fatalf("regional BaseURL = %q", regConn.BaseURL)
	}
	if len(regConn.Match.Hosts) != 1 || regConn.Match.Hosts[0] != "staging.acme.example.com" {
		t.Fatalf("regional Hosts = %+v, want [staging.acme.example.com]", regConn.Match.Hosts)
	}

	// Verify tag -> namespace mapping and requests.
	for _, key := range []string{"system/get-health", "inventory/get-item", "inventory/create-item", "inventory/stream-events"} {
		if _, exists := res.Collection.Requests[key]; !exists {
			t.Fatalf("missing request %q; keys=%v", key, sortedReqKeys(res.Collection.Requests))
		}
	}

	// security: [] must opt out of global bearerAuth.
	health := res.Collection.Requests["system/get-health"]
	if health.BearerToken != "" || health.Connection != "acme-inventory-api" {
		t.Fatalf("unexpected system/get-health: %+v", health)
	}

	// Path param, query param secret sanitization, and operation-level apiKey override.
	getItem := res.Collection.Requests["inventory/get-item"]
	if getItem.BearerToken != "" || getItem.Headers["X-ACME-Key"] != "{{X_ACME_KEY}}" {
		t.Fatalf("expected apiKey header override on get-item: %+v", getItem)
	}
	if !strings.Contains(getItem.URL, "/items/{{ITEM_ID}}") {
		t.Fatalf("expected path param converted to {{ITEM_ID}}, got %q", getItem.URL)
	}
	if !strings.Contains(getItem.URL, "limit=25") || !strings.Contains(getItem.URL, "api_key={{API_KEY}}") {
		t.Fatalf("unexpected query params in get-item URL: %q", getItem.URL)
	}

	// $ref requestBody & schema resolution with password secret sanitization.
	createItem := res.Collection.Requests["inventory/create-item"]
	if createItem.BearerToken != "{{API_TOKEN}}" {
		t.Fatalf("expected inherited bearer {{API_TOKEN}}, got %q", createItem.BearerToken)
	}
	if !strings.Contains(createItem.Body, `"password":"{{PASSWORD}}"`) || !strings.Contains(createItem.Body, `"title":"Widget"`) {
		t.Fatalf("unexpected create-item body: %s", createItem.Body)
	}

	// SSE streaming detection.
	streamReq := res.Collection.Requests["inventory/stream-events"]
	if !streamReq.Stream || streamReq.Headers["Accept"] != "text/event-stream" {
		t.Fatalf("expected SSE streaming enabled, got %+v", streamReq)
	}

	colBytes, _ := json.MarshalIndent(res.Collection, "", "  ")
	for _, secret := range []string{"sk-leak-query", "hunter2-yaml"} {
		if strings.Contains(string(colBytes), secret) {
			t.Fatalf("collections.json leaked literal secret %q:\n%s", secret, string(colBytes))
		}
	}

	// Write both collections.json and connections.json to workspace.
	ws, err := workspace.Resolve(workspace.ResolveOptions{
		WorkspaceFlag: filepath.Join(t.TempDir(), "ws"),
		HomeDir:       t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteToWorkspace(ws, res, "replace"); err != nil {
		t.Fatalf("WriteToWorkspace: %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{ws.CollectionsPath(), ws.ConnectionsPath()} {
			info, err := os.Stat(p)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("perm check for %q failed: info=%v err=%v", p, info, err)
			}
		}
	}
}

func TestImportOpenAPI_V31JSON_NullableTypesAndSanitization(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "openapi_v31.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	res, err := ImportOpenAPI(data, OpenAPIOptions{ConnectionName: "accounts"})
	if err != nil {
		t.Fatalf("ImportOpenAPI 3.1 JSON: %v", err)
	}

	conn, ok := res.Connections.Connections["accounts"]
	if !ok {
		t.Fatalf("missing 'accounts' connection")
	}
	if conn.Auth == nil || conn.Auth.Type != "basic" {
		t.Fatalf("expected basic auth profile, got %+v", conn.Auth)
	}

	req, ok := res.Collection.Requests["accounts/update-account"]
	if !ok {
		t.Fatalf("missing 'accounts/update-account'; keys=%v", sortedReqKeys(res.Collection.Requests))
	}
	if req.Method != "PATCH" || req.BasicAuth != "{{API_USER}}:{{API_PASS}}" {
		t.Fatalf("unexpected method/basic auth: %+v", req)
	}
	if !strings.Contains(req.URL, "/accounts/{{ACCOUNT_ID}}") {
		t.Fatalf("expected {{ACCOUNT_ID}} path param, got %q", req.URL)
	}
	if req.Headers["X-Session-Token"] != "{{X_SESSION_TOKEN}}" {
		t.Fatalf("expected sanitized X-Session-Token header, got %+v", req.Headers)
	}
	if req.Headers["Cookie"] != "sid={{COOKIE_SID}}" {
		t.Fatalf("expected sanitized Cookie header, got %+v", req.Headers)
	}
	if !strings.Contains(req.Body, `"nickname":"Rex"`) || !strings.Contains(req.Body, `"secret_token":"{{SECRET_TOKEN}}"`) {
		t.Fatalf("unexpected OpenAPI 3.1 body: %s", req.Body)
	}

	colBytes, _ := json.Marshal(res.Collection)
	for _, secret := range []string{"sess-leak", "tok-leak-json"} {
		if strings.Contains(string(colBytes), secret) {
			t.Fatalf("OpenAPI 3.1 output leaked literal secret %q: %s", secret, string(colBytes))
		}
	}
}

func TestImportOpenAPI_RejectsSwagger2(t *testing.T) {
	_, err := ImportOpenAPI([]byte(`{"swagger":"2.0","info":{"title":"Old","version":"1.0"}}`), OpenAPIOptions{})
	if err == nil {
		t.Fatal("expected Swagger 2.0 to be rejected")
	}
}

func sortedReqKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func sortedConnKeys[V any](m map[string]V) []string {
	return sortedReqKeys(m)
}
