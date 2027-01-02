package output

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/styles"
)

func TestUsageExtractor_OpenAIAnthropicAndCustom(t *testing.T) {
	// OpenAI SSE trailing usage chunk
	ue, err := NewUsageExtractor("openai")
	if err != nil {
		t.Fatal(err)
	}
	ue.ObserveJSON([]byte(`{"choices":[{"delta":{"content":"hi"}}]}`))
	ue.ObserveJSON([]byte(`{"choices":[],"usage":{"prompt_tokens":128,"completion_tokens":247}}`))

	resp := &client.Response{
		StatusCode: 200,
		Duration:   3210 * time.Millisecond,
		TTFE:       120 * time.Millisecond,
		HasTTFE:    true,
		TTFT:       428 * time.Millisecond,
		HasTTFT:    true,
	}
	stats := ue.Finalize(resp)
	if stats == nil || stats.InputTokens != 128 || stats.OutputTokens != 247 || stats.TokensPerSec <= 0 {
		t.Fatalf("unexpected OpenAI usage stats: %+v", stats)
	}

	// Anthropic splits input_tokens (message_start) and output_tokens (message_delta) across separate frames
	ant, err := NewUsageExtractor("anthropic")
	if err != nil {
		t.Fatal(err)
	}
	ant.ObserveJSON([]byte(`{"type":"message_start","message":{"usage":{"input_tokens":50}}}`))
	ant.ObserveJSON([]byte(`{"type":"message_delta","usage":{"output_tokens":90}}`))
	antStats := ant.Finalize(resp)
	if antStats == nil || antStats.InputTokens != 50 || antStats.OutputTokens != 90 {
		t.Fatalf("unexpected Anthropic usage stats: %+v", antStats)
	}

	// Custom path preset error on invalid syntax
	if _, err := NewUsageExtractor("unknown_preset"); err == nil {
		t.Error("expected unknown preset to return error")
	}

	// Non-streaming responses must not label total HTTP latency as decode tok/s
	nonStreamResp := &client.Response{
		StatusCode: 200,
		Duration:   1500 * time.Millisecond,
	}
	nonStreamStats := ant.Finalize(nonStreamResp)
	if nonStreamStats == nil || nonStreamStats.TokensPerSec != 0 {
		t.Errorf("expected TokensPerSec=0 on non-streamed HTTP response, got %+v", nonStreamStats)
	}
}

func TestDisplayDiagnosticsReport_And_StreamAssertions(t *testing.T) {
	cfg := &config.Config{
		URL:     "http://localhost:20128/v1/chat/completions",
		Extract: ".choices[0].delta.content",
		Diag:    true,
	}
	resp := &client.Response{
		StatusCode:     200,
		Status:         "200 OK",
		Headers:        http.Header{"Content-Type": {"text/event-stream"}},
		ConnectTime:    12 * time.Millisecond,
		HasConnectTime: true,
		TTFB:           84 * time.Millisecond,
		TTFE:           120 * time.Millisecond,
		HasTTFE:        true,
		TTFT:           428 * time.Millisecond,
		HasTTFT:        true,
		Duration:       3210 * time.Millisecond,
		Streamed:       true,
		StreamMode:     client.StreamModeSSE,
		EventCount:     142,
		StreamDiag: &client.StreamDiagnostics{
			EmptyEvents:   3,
			InvalidEvents: 0,
			TokenEvents:   138,
			LongestStall:  184 * time.Millisecond,
			Termination:   "[DONE]",
		},
	}
	usage := &UsageStats{HasInput: true, InputTokens: 128, HasOutput: true, OutputTokens: 247, TokensPerSec: 88.8}

	var buf bytes.Buffer
	DisplayDiagnosticsReport(&buf, cfg, resp, usage, nil, styles.New())
	out := buf.String()
	for _, want := range []string{
		"HTTLI · Stream Diagnostics",
		"localhost:20128/v1/chat/completions",
		"Protocol:", "SSE",
		"Connection", "12ms",
		"First byte", "84ms",
		"First event", "120ms",
		"First token", "428ms",
		"Total", "3.21s",
		"Events", "142",
		"Empty events", "3",
		"Invalid events", "0",
		"Extracted tokens", "138",
		"Longest stall", "184ms",
		"Termination", "[DONE]",
		"Input tokens", "128",
		"Output tokens", "247",
		"Generation", "88.8 tok/s",
		"Stream completed successfully",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in diagnostics report:\n%s", want, out)
		}
	}

	if err := EvaluateAssertionsWithUsage(resp, usage, []string{
		"status=200", "events>=100", "tokens>100", "empty_events<=5",
		"invalid_events==0", "longest_stall_ms<500", "termination==[DONE]",
		"input_tokens==128", "output_tokens>200", "connect_ms<50",
	}); err != nil {
		t.Fatalf("expected stream assertions to pass, got: %v", err)
	}
	if err := EvaluateAssertionsWithUsage(resp, usage, []string{"tokens>500"}); err == nil {
		t.Error("expected tokens>500 assertion to fail")
	}

	errResp := &client.Response{
		StatusCode: 400,
		Status:     "400 Bad Request",
		TTFB:       20 * time.Millisecond,
		Duration:   22 * time.Millisecond,
		Body:       []byte(`{"error":{"code":"model_terms_required","message":"accept terms"}}`),
	}
	var errBuf bytes.Buffer
	DisplayDiagnosticsReport(&errBuf, &config.Config{URL: "https://api.example.com/v1/chat"}, errResp, nil, nil, styles.New())
	if !strings.Contains(errBuf.String(), "model_terms_required") {
		t.Errorf("expected error body summary in --diag 4xx output:\n%s", errBuf.String())
	}

	hintResp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Duration:   120 * time.Millisecond,
		TTFB:       50 * time.Millisecond,
		TTFE:       60 * time.Millisecond,
		HasTTFE:    true,
		Streamed:   true,
		StreamMode: client.StreamModeSSE,
		EventCount: 5,
		StreamDiag: &client.StreamDiagnostics{
			TokenEvents:  0,
			AltDeltaHint: ".choices[0].delta.reasoning",
			Termination:  "[DONE]",
		},
	}
	var hintBuf bytes.Buffer
	DisplayDiagnosticsReport(&hintBuf, &config.Config{URL: "https://api.example.com/v1/chat", Extract: ".choices[0].delta.content", Diag: true}, hintResp, nil, nil, styles.New())
	if !strings.Contains(hintBuf.String(), ".choices[0].delta.reasoning") {
		t.Errorf("expected sibling field hint in --diag output:\n%s", hintBuf.String())
	}
}

func TestOpenAIResponsesUsage(t *testing.T) {
	ue, err := NewUsageExtractor("openai")
	if err != nil {
		t.Fatal(err)
	}
	ue.ObserveJSON([]byte(`{"type":"response.completed","response":{"usage":{
		"input_tokens":100,"output_tokens":42,
		"input_tokens_details":{"cached_tokens":30},
		"output_tokens_details":{"reasoning_tokens":12}
	}}}`))
	stats := ue.Finalize(nil)
	if stats == nil || stats.InputTokens != 100 || stats.OutputTokens != 42 || stats.CachedTokens != 30 || stats.ReasoningTokens != 12 {
		t.Fatalf("unexpected Responses usage: %+v", stats)
	}
}

func TestDiagnosticsEscapeUpstreamControls(t *testing.T) {
	resp := &client.Response{
		StatusCode: 200, Streamed: true, StreamMode: client.StreamModeSSE, EventCount: 1,
		StreamDiag: &client.StreamDiagnostics{
			FinishReason: "stop\nforged", ErrorEvents: 1,
			LastError: "bad\x1b[2J\rreset", UnframedBody: "raw\x07",
		},
	}
	var buf bytes.Buffer
	DisplayDiagnosticsReport(&buf, nil, resp, nil, nil, styles.New())
	out := buf.String()
	if strings.Contains(out, "\nforged") || strings.Contains(out, "\x1b[2J") || strings.ContainsAny(out, "\r\x07") || strings.Count(out, "bad") != 2 {
		t.Fatalf("unexpected diagnostic text: %q", out)
	}
}

func TestDiagnosticsAndAssertions_ErrorEventsAndTruncation(t *testing.T) {
	truncResp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Streamed:   true,
		StreamMode: client.StreamModeSSE,
		EventCount: 3,
		StreamDiag: &client.StreamDiagnostics{
			FinishReason: "length",
			Termination:  "[DONE]",
		},
	}
	var truncBuf bytes.Buffer
	DisplayDiagnosticsReport(&truncBuf, &config.Config{Diag: true}, truncResp, nil, nil, styles.New())
	truncOut := truncBuf.String()
	if strings.Contains(truncOut, "Stream completed successfully") {
		t.Fatalf("truncated stream must not report success:\n%s", truncOut)
	}
	if !strings.Contains(truncOut, "Finish reason") || !strings.Contains(truncOut, "Stream truncated (length)") {
		t.Fatalf("expected finish reason and truncation summary in:\n%s", truncOut)
	}

	// Assertions can fail on truncation via truncated / !truncated / finish_reason / stop_reason
	for _, expr := range []string{"!truncated", "truncated==false", "finish_reason!=length", "stop_reason==end_turn"} {
		if err := EvaluateAssertions(truncResp, []string{expr}); err == nil {
			t.Errorf("expected assertion %q to fail on truncated response", expr)
		}
	}
	if err := EvaluateAssertions(truncResp, []string{"truncated==true", "finish_reason==length"}); err != nil {
		t.Errorf("expected positive truncation assertion to pass: %v", err)
	}

	okStream := &client.Response{
		StatusCode: 200,
		Streamed:   true,
		StreamMode: client.StreamModeSSE,
		EventCount: 2,
		StreamDiag: &client.StreamDiagnostics{
			FinishReason: "end_turn",
			Termination:  "EOF",
		},
	}
	if err := EvaluateAssertions(okStream, []string{"!truncated", "truncated==false", "stop_reason==end_turn"}); err != nil {
		t.Errorf("expected non-truncated stop_reason assertion to pass: %v", err)
	}

	errResp := &client.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Streamed:   true,
		StreamMode: client.StreamModeSSE,
		EventCount: 2,
		StreamDiag: &client.StreamDiagnostics{
			ErrorEvents: 1,
			LastError:   "rate_limit",
			Termination: "error event",
		},
	}
	var errBuf bytes.Buffer
	DisplayDiagnosticsReport(&errBuf, &config.Config{Diag: true, Extract: ".choices[0].delta.content"}, errResp, nil, nil, styles.New())
	if !strings.Contains(errBuf.String(), "Stream failed with 1 error event(s): rate_limit") {
		t.Fatalf("expected explicit error result even with 0 tokens:\n%s", errBuf.String())
	}

	multiErr := EvaluateAssertionsWithUsage(&client.Response{
		StatusCode: 200,
		Body:       []byte(`{"a":1,"b":2}`),
	}, nil, []string{".a==9", "status==200", ".b==8"})
	if multiErr == nil || !strings.Contains(multiErr.Error(), ".a==9") || !strings.Contains(multiErr.Error(), ".b==8") {
		t.Fatalf("expected all assertion failures collected, got: %v", multiErr)
	}
}
