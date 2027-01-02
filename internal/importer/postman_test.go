package importer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/workspace"
)

func TestImportPostmanCollection_GoldenAndSecretSanitization(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "postman_v21_sample.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	res, err := ImportPostmanCollection(data, PostmanOptions{
		InferConnections: true,
	})
	if err != nil {
		t.Fatalf("ImportPostmanCollection: %v", err)
	}

	// Verify nested folder -> namespace mapping.
	expectedKeys := []string{
		"auth/login",
		"auth/token-refresh",
		"users/admin/get-user",
		"users/admin/update-basic",
		"billing/list-invoices",
	}
	for _, k := range expectedKeys {
		if _, ok := res.Collection.Requests[k]; !ok {
			t.Fatalf("missing expected request key %q; got keys=%v", k, sortedReqKeys(res.Collection.Requests))
		}
	}

	// Verify auth/login: noauth overrides collection bearer, disabled header dropped, JSON secrets sanitized.
	login := res.Collection.Requests["auth/login"]
	if login.Method != "POST" || login.BearerToken != "" {
		t.Fatalf("unexpected auth/login method/bearer: %+v", login)
	}
	if _, hasDisabled := login.Headers["X-Disabled"]; hasDisabled {
		t.Fatalf("disabled header X-Disabled should be skipped")
	}
	if !strings.Contains(login.Body, `"password":"{{PASSWORD}}"`) || !strings.Contains(login.Body, `"client_secret":"{{CLIENT_SECRET}}"`) {
		t.Fatalf("auth/login JSON secrets not sanitized: %s", login.Body)
	}
	if !strings.Contains(login.Body, `"email":"alice@example.com"`) {
		t.Fatalf("non-secret JSON field email should be preserved: %s", login.Body)
	}

	// Verify auth/token-refresh: form-urlencoded secrets sanitized, disabled field skipped.
	refresh := res.Collection.Requests["auth/token-refresh"]
	if strings.Contains(refresh.Body, "skip_field") {
		t.Fatalf("disabled urlencoded field should be skipped: %s", refresh.Body)
	}
	if !strings.Contains(refresh.Body, "refresh_token={{REFRESH_TOKEN}}") || !strings.Contains(refresh.Body, "grant_type=refresh_token") {
		t.Fatalf("unexpected token-refresh body: %s", refresh.Body)
	}

	// Verify users/admin/get-user: folder apikey header, Private-Token header, :userId path var, query param secret, disabled query skipped.
	getUser := res.Collection.Requests["users/admin/get-user"]
	if getUser.Headers["X-Admin-Key"] != "{{X_ADMIN_KEY}}" {
		t.Fatalf("expected X-Admin-Key={{X_ADMIN_KEY}}, got %q", getUser.Headers["X-Admin-Key"])
	}
	if getUser.Headers["Private-Token"] != "{{PRIVATE_TOKEN}}" {
		t.Fatalf("expected Private-Token={{PRIVATE_TOKEN}}, got %q", getUser.Headers["Private-Token"])
	}
	if !strings.Contains(getUser.URL, ":8443/v1/users/{{userId}}") {
		t.Fatalf("expected port preserved and :userId converted to {{userId}}, got %q", getUser.URL)
	}
	if !strings.Contains(getUser.URL, "api_key={{API_KEY}}") || strings.Contains(getUser.URL, "debug=true") {
		t.Fatalf("unexpected query params in URL %q", getUser.URL)
	}
	if getUser.Description != "Fetch an admin user by ID" {
		t.Fatalf("unexpected description %q", getUser.Description)
	}

	// Verify users/admin/update-basic: basic auth + URL userinfo sanitized.
	updBasic := res.Collection.Requests["users/admin/update-basic"]
	if updBasic.BasicAuth != "{{API_USER}}:{{API_PASS}}" {
		t.Fatalf("expected sanitized BasicAuth, got %q", updBasic.BasicAuth)
	}
	if !strings.Contains(updBasic.URL, "{{URL_USER}}:{{URL_PASS}}@api.example.com") {
		t.Fatalf("expected sanitized URL userinfo, got %q", updBasic.URL)
	}

	// Verify billing/list-invoices: folder query apikey sanitized into query param placeholder.
	billing := res.Collection.Requests["billing/list-invoices"]
	if !strings.Contains(billing.URL, "billing_key={{BILLING_KEY}}") {
		t.Fatalf("expected billing_key={{BILLING_KEY}}, got %q", billing.URL)
	}

	// Verify NO literal secrets appear anywhere in serialized collections.json or connections.json.
	colJSON, err := json.MarshalIndent(res.Collection, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	leakedSecrets := []string{
		"sk-collection-secret-123",
		"raw-coll-secret",
		"raw-login-password",
		"raw-client-secret",
		"raw-refresh-tok",
		"adm-raw-key-999",
		"glpat-raw-777",
		"raw-query-secret",
		"raw-basic-pass",
		"rawurlpw",
		"bill-raw-secret",
	}
	for _, sec := range leakedSecrets {
		if strings.Contains(string(colJSON), sec) {
			t.Fatalf("collections.json leaked literal secret %q:\n%s", sec, string(colJSON))
		}
	}

	// Verify collection variables extraction & secret classification.
	varMap := make(map[string]ImportedVariable)
	for _, v := range res.Variables {
		varMap[v.Key] = v
	}
	if v, ok := varMap["service_secret"]; !ok || !v.IsSecret {
		t.Fatalf("expected service_secret classified as secret, got %+v", varMap["service_secret"])
	}
	if v, ok := varMap["base_url"]; !ok || v.IsSecret {
		t.Fatalf("expected base_url classified as non-secret, got %+v", varMap["base_url"])
	}
	if _, ok := varMap["ignored_disabled"]; ok {
		t.Fatal("disabled variable should not be imported")
	}

	// Verify WriteToWorkspace writes 0600 files cleanly.
	homeDir := t.TempDir()
	ws, err := workspace.Resolve(workspace.ResolveOptions{
		WorkspaceFlag: filepath.Join(t.TempDir(), "ws"),
		HomeDir:       homeDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteToWorkspace(ws, res, "merge"); err != nil {
		t.Fatalf("WriteToWorkspace: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(ws.CollectionsPath()); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("collections.json perm check failed: info=%v err=%v", info, err)
		}
	}
}

func TestParsePostmanEnvironment(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "postman_env_staging.json"))
	if err != nil {
		t.Fatal(err)
	}
	env, err := ParsePostmanEnvironment(data)
	if err != nil {
		t.Fatalf("ParsePostmanEnvironment: %v", err)
	}
	if env.Name != "Staging" {
		t.Fatalf("env.Name = %q, want Staging", env.Name)
	}
	if len(env.Variables) != 3 {
		t.Fatalf("expected 3 enabled variables, got %d: %+v", len(env.Variables), env.Variables)
	}
	byKey := make(map[string]ImportedVariable)
	for _, v := range env.Variables {
		byKey[v.Key] = v
	}
	if byKey["base_url"].IsSecret {
		t.Fatal("base_url should not be secret")
	}
	if !byKey["api_token"].IsSecret || !byKey["x_admin_key"].IsSecret {
		t.Fatalf("expected api_token and x_admin_key to be flagged secret: %+v", byKey)
	}
}

func TestValidateCollection_RejectsLiteralSecrets(t *testing.T) {
	bad := domain.CollectionStorage{
		Requests: map[string]domain.RequestData{
			"bad/req": {
				Method:      "GET",
				URL:         "https://api.example.com/v1/items",
				BearerToken: "sk-raw-literal-secret",
			},
		},
	}
	if err := ValidateCollection(bad); err == nil {
		t.Fatal("expected ValidateCollection to reject literal bearer token")
	}

	badHeader := domain.CollectionStorage{
		Requests: map[string]domain.RequestData{
			"bad/header": {
				Method:  "GET",
				URL:     "https://api.example.com/v1/items",
				Headers: map[string]string{"X-API-Key": "literal-key-123"},
			},
		},
	}
	if err := ValidateCollection(badHeader); err == nil {
		t.Fatal("expected ValidateCollection to reject literal X-API-Key header")
	}
}

func TestImportPostmanCollection_DigestAuthWarnsAndNeverDowngradesToBasic(t *testing.T) {
	raw := []byte(`{
		"info": {"name": "DigestDemo", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
		"item": [
			{
				"name": "legacy-endpoint",
				"request": {
					"method": "GET",
					"url": "https://api.example.com/secure",
					"auth": {
						"type": "digest",
						"digest": [
							{"key": "username", "value": "alice"},
							{"key": "password", "value": "super-secret-digest-pw"}
						]
					}
				}
			}
		]
	}`)

	res, err := ImportPostmanCollection(raw, PostmanOptions{})
	if err != nil {
		t.Fatalf("ImportPostmanCollection: %v", err)
	}
	req, ok := res.Collection.Requests["legacy-endpoint"]
	if !ok {
		t.Fatalf("missing imported request, got %v", sortedReqKeys(res.Collection.Requests))
	}
	if req.BasicAuth != "" || req.BearerToken != "" {
		t.Fatalf("digest auth must never downgrade to Basic or Bearer auth, got BasicAuth=%q BearerToken=%q", req.BasicAuth, req.BearerToken)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.ToLower(strings.Join(res.Warnings, "\n")), "digest") {
		t.Fatalf("expected explicit digest warning, got warnings=%v", res.Warnings)
	}
	colJSON, err := json.Marshal(res.Collection)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(colJSON), "super-secret-digest-pw") {
		t.Fatal("digest password leaked into imported collection JSON")
	}
}
