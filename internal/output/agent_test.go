package output

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/styles"
)

func TestSummarizeShape_JSONUnionAndPrimitives(t *testing.T) {
	payload := `{"items":[{"id":1,"name":"a"},{"id":2,"name":"b","role":"admin"},{"id":3,"name":null}],"next_cursor":"c1","meta":{}}`
	shape := SummarizeShape(http.Header{"Content-Type": {"application/json"}}, []byte(payload))
	for _, want := range []string{"items:", "(len=3)", "id: number", "name: null|string", "role?: string", "next_cursor: string", "meta: {}"} {
		if !strings.Contains(shape, want) {
			t.Errorf("expected %q in shape output:\n%s", want, shape)
		}
	}
}

func TestDisplayResponse_MaxBytesJSONStaysValidJSONAndHTMLDigest(t *testing.T) {
	longJSON := `{"items":[` + strings.Repeat(`{"name":"very-long-item-value-for-truncation"},`, 20) + `{"name":"last"}]}`
	cfg := &config.Config{Format: "json", MaxBytes: 350}
	resp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Duration:   10 * time.Millisecond,
		Headers:    http.Header{"Content-Type": {"application/json"}},
		Body:       []byte(longJSON),
	}

	out := captureStdout(t, func() {
		if err := DisplayResponse(cfg, resp, styles.New()); err != nil {
			t.Fatal(err)
		}
	})
	var parsed JSONResponse
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("expected valid JSON even after --max-bytes truncation: %v\n%s", err, out)
	}
	bodyMap, ok := parsed.Body.(map[string]interface{})
	if !ok || bodyMap["_truncated"] != true {
		t.Fatalf("expected _truncated marker in JSON body, got %#v", parsed.Body)
	}

	htmlErr := `<!doctype html><html><head><title>502 Bad Gateway</title><style>body{color:red}</style></head><body><h1>502 Bad Gateway</h1><p>nginx upstream timed out</p><script>alert(1)</script></body></html>`
	htmlCfg := &config.Config{Quiet: true}
	htmlResp := &client.Response{
		StatusCode: 502,
		Status:     "502 Bad Gateway",
		Headers:    http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:       []byte(htmlErr),
	}
	htmlOut := captureStdout(t, func() {
		if err := DisplayResponse(htmlCfg, htmlResp, styles.New()); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(htmlOut, "[HTML 502: 502 Bad Gateway]") || strings.Contains(htmlOut, "<script>") {
		t.Errorf("expected condensed HTML error digest without tags, got:\n%s", htmlOut)
	}
}

func TestAssertionsAndCaptures(t *testing.T) {
	resp := &client.Response{
		StatusCode: 200,
		Duration:   45 * time.Millisecond,
		TTFB:       12 * time.Millisecond,
		TTFE:       25 * time.Millisecond,
		HasTTFE:    true,
		Body:       []byte(`{"ok":true,"data":{"token":"tok_abc","count":3,"msg":"login succeeded"}}`),
	}
	if err := EvaluateAssertions(resp, []string{"status=200", "ttfb_ms<50", "ttfe_ms>=20", ".ok==true", ".data.count>=3", ".data.msg~=succeeded", ".error==null"}); err != nil {
		t.Fatalf("expected assertions to pass, got: %v", err)
	}
	if err := EvaluateAssertions(resp, []string{".data.count>10"}); err == nil {
		t.Fatal("expected .data.count>10 assertion to fail")
	}

	capMap, err := ExtractCaptures(resp, []string{"AUTH_TOK=.data.token", "CODE=status"})
	if err != nil {
		t.Fatal(err)
	}
	if capMap["AUTH_TOK"] != "tok_abc" || capMap["CODE"] != "200" {
		t.Errorf("unexpected captures: %+v", capMap)
	}
}

func TestCompareResponses_JSONDiff(t *testing.T) {
	rep := CompareResponses(
		DiffSide{Label: "staging", Method: "GET", URL: "https://staging/u", StatusCode: 200, StatusText: "200 OK", DurationMs: 40, TTFBMs: 10, Body: []byte(`{"v":1,"same":"ok","old":"gone"}`)},
		DiffSide{Label: "prod", Method: "GET", URL: "https://prod/u", StatusCode: 200, StatusText: "200 OK", DurationMs: 85, TTFBMs: 30, Body: []byte(`{"v":2,"same":"ok","added":true}`)},
	)
	if rep.Equal || !rep.StatusEqual || rep.LatencyDeltaMs != 45 || rep.TTFBDeltaMs != 20 {
		t.Fatalf("unexpected diff report metrics: %+v", rep)
	}
	if len(rep.Changes) != 3 {
		t.Fatalf("expected 3 JSON changes (added, old removed, v changed), got %+v", rep.Changes)
	}
}
