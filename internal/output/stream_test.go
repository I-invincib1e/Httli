package output

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/redact"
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

func TestStreamRenderer_CrossChunkSecretScrubbing(t *testing.T) {
	secret := "sk_live_stream_split_secret_12345"
	scrubber := redact.NewScrubber(nil, redact.WithStaticSecrets(secret))

	// 1. Extracted SSE token stream where secret is split across two SSE events
	var outBuf, errBuf bytes.Buffer
	cfg := &config.Config{Stream: true, Extract: ".delta"}
	sinks := Sinks{Stdout: &outBuf, Stderr: &errBuf, Scrubber: scrubber}
	sr, cb := NewStreamRendererTo(cfg, styles.NewForWriter(&outBuf), sinks)

	if _, err := cb.OnHeaders(200, "200 OK", http.Header{"Content-Type": {"text/event-stream"}}, client.StreamModeSSE, 5*time.Millisecond); err != nil {
		t.Fatalf("OnHeaders: %v", err)
	}
	if _, err := cb.OnEvent(client.StreamEvent{Event: "message", Data: []byte(`{"delta":"Hello "}`), At: 10 * time.Millisecond}); err != nil {
		t.Fatalf("OnEvent 1: %v", err)
	}
	// Non-matching short chunk must flush immediately before stream ends.
	if !strings.Contains(outBuf.String(), "Hello ") {
		t.Fatalf("expected non-secret chunk flushed immediately, got %q", outBuf.String())
	}
	if _, err := cb.OnEvent(client.StreamEvent{Event: "message", Data: []byte(`{"delta":"key=sk_live_stream_"}`), At: 15 * time.Millisecond}); err != nil {
		t.Fatalf("OnEvent 2: %v", err)
	}
	if _, err := cb.OnEvent(client.StreamEvent{Event: "message", Data: []byte(`{"delta":"split_secret_12345 done"}`), At: 20 * time.Millisecond}); err != nil {
		t.Fatalf("OnEvent 3: %v", err)
	}

	resp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Streamed:   true,
		StreamMode: client.StreamModeSSE,
		Duration:   30 * time.Millisecond,
		TTFB:       5 * time.Millisecond,
		EventCount: 3,
	}
	if err := sr.Finish(resp); err != nil {
		t.Fatalf("Finish: %v", err)
	}

	got := outBuf.String()
	if strings.Contains(got, secret) || strings.Contains(got, "sk_live_stream_") || strings.Contains(got, "split_secret_12345") {
		t.Fatalf("extracted SSE stream leaked split secret: %q", got)
	}
	if !strings.Contains(got, "Hello key=[REDACTED] done") {
		t.Fatalf("unexpected extracted SSE output: %q", got)
	}

	// 2. Raw stream where secret is split across two rawSink writes
	var rawOut, rawErr bytes.Buffer
	rawCfg := &config.Config{Stream: true, Raw: true}
	rawSR, rawCB := NewStreamRendererTo(rawCfg, styles.NewForWriter(&rawOut), Sinks{Stdout: &rawOut, Stderr: &rawErr, Scrubber: scrubber})
	rawSink, err := rawCB.OnHeaders(200, "200 OK", http.Header{"Content-Type": {"text/plain"}}, client.StreamModeRaw, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("raw OnHeaders: %v", err)
	}
	_, _ = io.WriteString(rawSink, "hdr=sk_live_stream_")
	_, _ = io.WriteString(rawSink, "split_secret_12345!")
	if err := rawSR.Finish(&client.Response{StatusCode: 200, Status: "200 OK", Streamed: true, StreamMode: client.StreamModeRaw}); err != nil {
		t.Fatalf("raw Finish: %v", err)
	}
	if rawOut.String() != "hdr=[REDACTED]!" {
		t.Fatalf("raw stream leaked or failed to flush split secret: %q", rawOut.String())
	}
}

func TestStreamRenderer_BoundedBodyCaptureAndParity(t *testing.T) {
	// 1. Finish populates resp.Body from ev.Data (skipping [DONE]) so --assert and --capture work.
	var outBuf, errBuf bytes.Buffer
	cfg := &config.Config{Stream: true, Quiet: true}
	sr, cb := NewStreamRendererTo(cfg, styles.NewForWriter(&outBuf), Sinks{Stdout: &outBuf, Stderr: &errBuf})
	if _, err := cb.OnHeaders(200, "200 OK", http.Header{"Content-Type": {"text/event-stream"}}, client.StreamModeSSE, 5*time.Millisecond); err != nil {
		t.Fatalf("OnHeaders: %v", err)
	}
	if _, err := cb.OnEvent(client.StreamEvent{Event: "message", Data: []byte(`{"ok":true,"token":"tok_abc"}`), At: 10 * time.Millisecond}); err != nil {
		t.Fatalf("OnEvent data: %v", err)
	}
	if _, err := cb.OnEvent(client.StreamEvent{Event: "message", Data: []byte(`[DONE]`), At: 15 * time.Millisecond}); err != nil {
		t.Fatalf("OnEvent [DONE]: %v", err)
	}

	resp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Streamed:   true,
		StreamMode: client.StreamModeSSE,
		Duration:   20 * time.Millisecond,
		TTFB:       5 * time.Millisecond,
		EventCount: 2,
	}
	if err := sr.Finish(resp); err != nil {
		t.Fatalf("Finish: %v", err)
	}

	if err := EvaluateAssertionsWithUsage(resp, nil, []string{".ok==true", ".token==tok_abc"}); err != nil {
		t.Fatalf("EvaluateAssertionsWithUsage failed on streamed response: %v", err)
	}
	captured, err := ExtractCaptures(resp, []string{"API_TOKEN=.token"})
	if err != nil {
		t.Fatalf("ExtractCaptures failed on streamed response: %v", err)
	}
	if captured["API_TOKEN"] != "tok_abc" {
		t.Fatalf("expected captured API_TOKEN=tok_abc, got %q", captured["API_TOKEN"])
	}

	// 2. FinishAborted populates resp.Body even when Silent=true, and skips if resp.Body is already populated.
	silentCfg := &config.Config{Stream: true, Silent: true}
	silentSR, silentCB := NewStreamRendererTo(silentCfg, styles.NewForWriter(&outBuf), Sinks{Stdout: &outBuf, Stderr: &errBuf})
	_, _ = silentCB.OnHeaders(200, "200 OK", http.Header{"Content-Type": {"text/plain"}}, client.StreamModeRaw, 2*time.Millisecond)
	_, _ = silentCB.OnEvent(client.StreamEvent{Data: []byte("partial-chunk"), At: 5 * time.Millisecond})

	abortedResp := &client.Response{StatusCode: 200, Streamed: true, StreamMode: client.StreamModeRaw}
	silentSR.FinishAborted(abortedResp, io.ErrUnexpectedEOF)
	if string(abortedResp.Body) != "partial-chunk" {
		t.Fatalf("expected FinishAborted to populate resp.Body in Silent mode, got %q", abortedResp.Body)
	}

	prePopulated := &client.Response{StatusCode: 200, Streamed: true, StreamMode: client.StreamModeRaw, Body: []byte("existing")}
	silentSR.FinishAborted(prePopulated, io.ErrUnexpectedEOF)
	if string(prePopulated.Body) != "existing" {
		t.Fatalf("expected FinishAborted not to overwrite existing resp.Body, got %q", prePopulated.Body)
	}

	// 3. Bounded capture stops at defaultStreamBodyCap (4 MiB).
	capSR, capCB := NewStreamRendererTo(&config.Config{Stream: true, Silent: true}, styles.NewForWriter(&outBuf), Sinks{Stdout: &outBuf, Stderr: &errBuf})
	_, _ = capCB.OnHeaders(200, "200 OK", http.Header{"Content-Type": {"text/plain"}}, client.StreamModeRaw, 1*time.Millisecond)
	chunk := bytes.Repeat([]byte("a"), 1<<20) // 1 MiB
	for i := 0; i < 5; i++ {
		_, _ = capCB.OnEvent(client.StreamEvent{Data: chunk, At: time.Duration(i) * time.Millisecond})
	}
	cappedResp := &client.Response{StatusCode: 200, Streamed: true, StreamMode: client.StreamModeRaw}
	if err := capSR.Finish(cappedResp); err != nil {
		t.Fatalf("Finish capped: %v", err)
	}
	if len(cappedResp.Body) != defaultStreamBodyCap {
		t.Fatalf("expected resp.Body capped at %d bytes, got %d", defaultStreamBodyCap, len(cappedResp.Body))
	}
}
