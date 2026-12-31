package exporter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/importer"
	"gopkg.in/yaml.v3"
)

func sampleExportFixture() (domain.CollectionStorage, *domain.ConnectionsFile) {
	order1 := 1
	order2 := 2
	col := domain.CollectionStorage{
		Requests: map[string]domain.RequestData{
			"auth/login": {
				Method:      "POST",
				URL:         "@billing/v1/auth/login",
				Description: "Exchange client credentials",
				Headers:     map[string]string{"Content-Type": "application/json"},
				Body:        `{"client_id":"{{CLIENT_ID}}","secret":"{{CLIENT_SECRET}}"}`,
				Capture:     []string{"API_TOKEN=.access_token"},
				Order:       &order1,
			},
			"billing/charges": {
				Method:      "POST",
				URL:         "@billing/v1/charges?mode=live",
				Description: "Create charge",
				Headers:     map[string]string{"Content-Type": "application/json"},
				Body:        `{"amount":1200,"currency":"usd"}`,
				Order:       &order2,
			},
			"ai/stream": {
				Method:      "POST",
				URL:         "https://llm.example.com/v1/chat/completions",
				Description: "Stream chat completion",
				BearerToken: "{{LLM_API_KEY}}",
				Headers:     map[string]string{"Content-Type": "application/json"},
				Body:        `{"model":"gpt-4o","stream":true}`,
				Stream:      true,
			},
		},
	}
	conns := &domain.ConnectionsFile{
		Connections: map[string]domain.ConnectionProfile{
			"billing": {
				Name:    "billing",
				BaseURL: "https://billing.example.com:8443",
				Headers: map[string]string{"X-Client": "httli"},
				Auth: &domain.AuthProfile{
					Type:     "bearer",
					TokenRef: "BILLING_TOKEN",
				},
			},
		},
	}
	return col, conns
}

func TestExport_RefusesLiteralSecretsAcrossAllFormats(t *testing.T) {
	col := domain.CollectionStorage{
		Requests: map[string]domain.RequestData{
			"bad/req": {
				Method:      "GET",
				URL:         "https://api.example.com/me",
				BearerToken: "sk-live-secret-plaintext",
			},
		},
	}
	for _, fmtName := range []Format{FormatHttli, FormatPostman, FormatOpenAPIYAML, FormatOpenAPIJSON, FormatCurl} {
		if _, err := ExportData(col, nil, Options{Format: fmtName}); err == nil {
			t.Fatalf("expected secret refusal for format %s", fmtName)
		}
	}
}

func TestExport_PostmanV21_RoundTrip(t *testing.T) {
	col, conns := sampleExportFixture()
	raw, err := ExportData(col, conns, Options{
		Format: FormatPostman,
		Name:   "Acme API",
	})
	if err != nil {
		t.Fatalf("ExportData Postman: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, postmanSchemaV21) {
		t.Fatalf("missing Postman v2.1 schema in export:\n%s", text)
	}
	if !strings.Contains(text, "https://billing.example.com:8443/v1/charges") || !strings.Contains(text, "{{BILLING_TOKEN}}") {
		t.Fatalf("expected @billing connection expansion and placeholder inheritance, got:\n%s", text)
	}

	// Re-import through Httli's Postman importer cleanly.
	imp, err := importer.ImportPostmanCollection(raw, importer.PostmanOptions{})
	if err != nil {
		t.Fatalf("round-trip ImportPostmanCollection failed: %v", err)
	}
	if len(imp.Collection.Requests) != 3 {
		t.Fatalf("expected 3 round-tripped Postman requests, got %d (%+v)", len(imp.Collection.Requests), imp.Collection.Requests)
	}
}

func TestExport_OpenAPI30_YAMLAndJSON_RoundTrip(t *testing.T) {
	col, conns := sampleExportFixture()

	yamlBytes, err := ExportData(col, conns, Options{
		Format: FormatOpenAPIYAML,
		Name:   "Acme OpenAPI",
	})
	if err != nil {
		t.Fatalf("ExportData OpenAPI YAML: %v", err)
	}
	var parsedYAML map[string]interface{}
	if err := yaml.Unmarshal(yamlBytes, &parsedYAML); err != nil {
		t.Fatalf("invalid exported YAML: %v\n%s", err, yamlBytes)
	}
	if parsedYAML["openapi"] != "3.0.3" {
		t.Fatalf("unexpected openapi version: %v", parsedYAML["openapi"])
	}
	if !strings.Contains(string(yamlBytes), "text/event-stream") {
		t.Fatalf("expected text/event-stream response for streaming request:\n%s", yamlBytes)
	}

	impYAML, err := importer.ImportOpenAPI(yamlBytes, importer.OpenAPIOptions{})
	if err != nil {
		t.Fatalf("round-trip ImportOpenAPI YAML failed: %v\n%s", err, yamlBytes)
	}
	if len(impYAML.Collection.Requests) < 3 {
		t.Fatalf("expected >=3 round-tripped OpenAPI requests, got %d", len(impYAML.Collection.Requests))
	}

	jsonBytes, err := ExportData(col, conns, Options{
		Format: FormatOpenAPIJSON,
		Name:   "Acme OpenAPI JSON",
		Prefix: "ai/",
	})
	if err != nil {
		t.Fatalf("ExportData OpenAPI JSON: %v", err)
	}
	var parsedJSON map[string]interface{}
	if err := json.Unmarshal(jsonBytes, &parsedJSON); err != nil {
		t.Fatalf("invalid exported OpenAPI JSON: %v", err)
	}
	impJSON, err := importer.ImportOpenAPI(jsonBytes, importer.OpenAPIOptions{})
	if err != nil {
		t.Fatalf("round-trip ImportOpenAPI JSON failed: %v", err)
	}
	if len(impJSON.Collection.Requests) != 1 {
		t.Fatalf("expected 1 prefix-filtered OpenAPI request, got %d", len(impJSON.Collection.Requests))
	}
}

func TestExport_CurlAndShellQuoting(t *testing.T) {
	col := domain.CollectionStorage{
		Requests: map[string]domain.RequestData{
			"safe/quote": {
				Method:          "POST",
				URL:             "https://api.example.com/v1/echo?note=a'b",
				Description:     "Test shell quoting",
				BearerToken:     "{{API_TOKEN}}",
				Headers:         map[string]string{"X-Test": "don't break"},
				Body:            `{"msg":"it's $SAFE"}`,
				Stream:          true,
				FollowRedirects: true,
			},
		},
	}
	raw, err := ExportData(col, nil, Options{Format: FormatCurl, Name: "Quotes"})
	if err != nil {
		t.Fatalf("ExportData curl: %v", err)
	}
	script := string(raw)
	for _, want := range []string{
		"#!/usr/bin/env sh",
		"-N",
		"-L",
		"Authorization: Bearer {{API_TOKEN}}",
		`'X-Test: don'\''t break'`,
		`'{"msg":"it'\''s $SAFE"}'`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("curl script missing %q:\n%s", want, script)
		}
	}
}
