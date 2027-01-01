package mcp

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
)

type captureRunner struct {
	mu      sync.Mutex
	lastReq domain.RunRequest
	result  *domain.RunResult
}

func (r *captureRunner) RunCollectionRequest(_ context.Context, _ domain.SecurityPolicy, req domain.RunRequest) (*domain.RunResult, error) {
	r.mu.Lock()
	r.lastReq = req
	r.mu.Unlock()
	if r.result != nil {
		return r.result, nil
	}
	return &domain.RunResult{StatusCode: 200, Status: "200 OK", Body: []byte(`{"id":"1"}`)}, nil
}

func (r *captureRunner) StreamCollectionRequest(context.Context, domain.SecurityPolicy, domain.RunRequest, func(domain.StreamChunk) error) (*domain.RunResult, error) {
	return nil, nil
}

func TestA1AndA2_ToolAnnotationsStructuredContentAndShapeExtract(t *testing.T) {
	st := &mockStore{
		collections: []domain.CollectionSummary{
			{ID: "api", Name: "api", Requests: []domain.RequestSummary{{CollectionID: "api", RequestID: "get"}}},
		},
	}
	rnr := &captureRunner{
		result: &domain.RunResult{
			StatusCode: 200,
			Status:     "200 OK",
			Body:       []byte("secret_mcp_leak_999 ok"),
		},
	}
	srv := NewServer(st, rnr, &testScrubber{secret: "secret_mcp_leak_999"}, Options{
		WorkspaceID: "ws_1",
		ReadOnly:    true,
	})

	// 1. tools/list returns ToolAnnotations with ReadOnlyHint reflected accurately.
	defs := srv.ToolDefinitions()
	if len(defs) != 4 {
		t.Fatalf("expected 4 tools, got %d", len(defs))
	}
	for _, d := range defs {
		if d.Annotations == nil || d.Annotations.ReadOnlyHint == nil || d.Annotations.DestructiveHint == nil || d.Annotations.OpenWorldHint == nil {
			t.Fatalf("missing ToolAnnotations on %s: %+v", d.Name, d.Annotations)
		}
		if d.Name == "run_request" {
			if _, ok := d.InputSchema.Properties["shape"]; !ok {
				t.Fatal("run_request missing shape property")
			}
			if _, ok := d.InputSchema.Properties["extract"]; !ok {
				t.Fatal("run_request missing extract property")
			}
			if !*d.Annotations.ReadOnlyHint || *d.Annotations.DestructiveHint || !*d.Annotations.OpenWorldHint {
				t.Fatalf("unexpected run_request annotations when ReadOnly=true: %+v", d.Annotations)
			}
		} else if !*d.Annotations.ReadOnlyHint || *d.Annotations.DestructiveHint || *d.Annotations.OpenWorldHint {
			t.Fatalf("unexpected read-only tool annotations on %s: %+v", d.Name, d.Annotations)
		}
	}

	// 2. tools/call populates scrubbed StructuredContent alongside Content[0].Text and forwards Shape/Extract.
	callBytes, ok := srv.HandleStatelessMessage(context.Background(), []byte(`{
		"jsonrpc": "2.0",
		"id": 7,
		"method": "tools/call",
		"params": {
			"name": "run_request",
			"arguments": {
				"collection_id": "api",
				"request_id": "get",
				"env_name": "dev",
				"extract": ".data.id",
				"max_bytes": 512
			}
		}
	}`))
	if !ok {
		t.Fatal("expected JSON-RPC response for run_request")
	}
	respStr := string(callBytes)
	if strings.Contains(respStr, "secret_mcp_leak_999") {
		t.Fatalf("MCP response leaked secret: %s", respStr)
	}
	var rpcResp struct {
		Result CallToolResult `json:"result"`
	}
	if err := json.Unmarshal(callBytes, &rpcResp); err != nil {
		t.Fatalf("unmarshal rpcResp: %v", err)
	}
	if rpcResp.Result.StructuredContent == nil || len(rpcResp.Result.Content) == 0 {
		t.Fatalf("expected both Content and StructuredContent on MCP result: %+v", rpcResp.Result)
	}
	if rnr.lastReq.Overrides == nil || rnr.lastReq.Overrides.Extract != ".data.id" || rnr.lastReq.Overrides.MaxBytes != 512 {
		t.Fatalf("expected Extract/MaxBytes SafeOverrides passed to runner, got %+v", rnr.lastReq.Overrides)
	}

	// 3. Combining shape + extract must fail with -32602.
	badBytes, _ := srv.HandleStatelessMessage(context.Background(), []byte(`{
		"jsonrpc":"2.0","id":8,"method":"tools/call",
		"params":{"name":"run_request","arguments":{"collection_id":"api","request_id":"get","env_name":"dev","shape":true,"extract":".id"}}
	}`))
	if !strings.Contains(string(badBytes), "-32602") {
		t.Fatalf("expected -32602 when combining shape and extract: %s", string(badBytes))
	}
}

func TestA4_HandleStatelessMessageDoesNotMutateStateUnderConcurrency(t *testing.T) {
	st := &mockStore{}
	rnr := &captureRunner{}
	srv := NewServer(st, rnr, nil, Options{WorkspaceID: "ws_conc"})

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Notification must return ok=false and never mutate initialized
			if resp, ok := srv.HandleStatelessMessage(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); ok || resp != nil {
				t.Errorf("notification returned ok=%v resp=%s", ok, resp)
			}
			// tools/list executes cleanly concurrently
			resp, ok := srv.HandleStatelessMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			if !ok || !strings.Contains(string(resp), `"run_request"`) {
				t.Errorf("concurrent tools/list failed: ok=%v resp=%s", ok, resp)
			}
		}(i)
	}
	wg.Wait()
	if srv.initialized.Load() {
		t.Fatal("stateless HandleStatelessMessage must not mutate srv.initialized")
	}
}

type testScrubber struct{ secret string }

func (s *testScrubber) ScrubString(in string) string {
	return strings.ReplaceAll(in, s.secret, "[REDACTED]")
}
func (s *testScrubber) ScrubBytes(in []byte) []byte {
	return []byte(s.ScrubString(string(in)))
}
func (s *testScrubber) ScrubError(err error) error { return err }
func (s *testScrubber) WrapWriter(w io.Writer) io.Writer {
	return w
}
