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

func TestFormatStreamMetrics_ProtocolHonest(t *testing.T) {
	rawResp := &client.Response{
		Duration:   150 * time.Millisecond,
		TTFB:       20 * time.Millisecond,
		StreamMode: client.StreamModeRaw,
		BytesRead:  512,
	}
	rawStr := FormatStreamMetrics(rawResp)
	if !strings.Contains(rawStr, "Time: 150ms") || !strings.Contains(rawStr, "TTFB: 20ms") {
		t.Errorf("missing Time/TTFB in raw metrics: %s", rawStr)
	}
	if strings.Contains(rawStr, "TTFE:") || strings.Contains(rawStr, "TTFT:") || strings.Contains(rawStr, "Events:") {
		t.Errorf("raw metrics must not include TTFE/TTFT/Events: %s", rawStr)
	}

	sseNoExtract := &client.Response{
		Duration:   200 * time.Millisecond,
		TTFB:       15 * time.Millisecond,
		TTFE:       30 * time.Millisecond,
		HasTTFE:    true,
		StreamMode: client.StreamModeSSE,
		EventCount: 5,
		BytesRead:  1024,
	}
	sseStr := FormatStreamMetrics(sseNoExtract)
	if !strings.Contains(sseStr, "TTFB: 15ms") || !strings.Contains(sseStr, "TTFE: 30ms") || !strings.Contains(sseStr, "Events: 5") {
		t.Errorf("missing expected SSE metrics: %s", sseStr)
	}
	if strings.Contains(sseStr, "TTFT:") {
		t.Errorf("SSE without token extraction must not report TTFT: %s", sseStr)
	}

	sseWithToken := &client.Response{
		Duration:   250 * time.Millisecond,
		TTFB:       15 * time.Millisecond,
		TTFE:       30 * time.Millisecond,
		HasTTFE:    true,
		TTFT:       75 * time.Millisecond,
		HasTTFT:    true,
		StreamMode: client.StreamModeSSE,
		EventCount: 6,
		BytesRead:  1200,
	}
	tokStr := FormatStreamMetrics(sseWithToken)
	if !strings.Contains(tokStr, "TTFB: 15ms") || !strings.Contains(tokStr, "TTFE: 30ms") || !strings.Contains(tokStr, "TTFT: 75ms") {
		t.Errorf("expected all three distinct metrics in token-extracted stream: %s", tokStr)
	}
}

func TestStreamRenderer_JSONSummaryOmitsInapplicableMetrics(t *testing.T) {
	cfg := &config.Config{Format: "json", Stream: true}
	sr, cb := NewStreamRenderer(cfg, styles.New())

	out := captureStdout(t, func() {
		if _, err := cb.OnHeaders(200, "200 OK", http.Header{"Content-Type": {"text/event-stream"}}, client.StreamModeSSE, 12*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		if _, err := cb.OnEvent(client.StreamEvent{Event: "message", Data: []byte(`{"x":1}`), At: 24 * time.Millisecond}); err != nil {
			t.Fatal(err)
		}
		resp := &client.Response{
			StatusCode: 200,
			Status:     "200 OK",
			Streamed:   true,
			StreamMode: client.StreamModeSSE,
			Duration:   50 * time.Millisecond,
			TTFB:       12 * time.Millisecond,
			TTFE:       24 * time.Millisecond,
			HasTTFE:    true,
			HasTTFT:    false,
			EventCount: 1,
			BytesRead:  15,
		}
		if err := sr.Finish(resp); err != nil {
			t.Fatal(err)
		}
	})

	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines (event + summary), got %d:\n%s", len(lines), out)
	}
	var summary map[string]interface{}
	if err := json.Unmarshal([]byte(lines[1]), &summary); err != nil {
		t.Fatal(err)
	}
	if _, ok := summary["ttfb_ms"]; !ok {
		t.Errorf("expected ttfb_ms in summary: %v", summary)
	}
	if _, ok := summary["ttfe_ms"]; !ok {
		t.Errorf("expected ttfe_ms in summary: %v", summary)
	}
	if _, ok := summary["ttft_ms"]; ok {
		t.Errorf("expected ttft_ms omitted when HasTTFT=false, got: %v", summary)
	}
}

func TestStreamRenderer_RejectsExtractOnRawStream(t *testing.T) {
	cfg := &config.Config{Stream: true, Extract: ".delta"}
	_, cb := NewStreamRenderer(cfg, styles.New())

	_, err := cb.OnHeaders(200, "200 OK", http.Header{"Content-Type": {"text/plain"}}, client.StreamModeRaw, 5*time.Millisecond)
	if err == nil {
		t.Fatal("expected error when combining --extract with raw unframed stream")
	}
	if !strings.Contains(err.Error(), "SSE, NDJSON, or JSON") {
		t.Errorf("unexpected error message: %v", err)
	}
}
