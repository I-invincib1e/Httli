package output

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/styles"
)

// UsageStats captures token counts extracted via explicit --usage rules.
type UsageStats struct {
	HasInput        bool    `json:"has_input,omitempty"`
	InputTokens     int64   `json:"input_tokens,omitempty"`
	HasOutput       bool    `json:"has_output,omitempty"`
	OutputTokens    int64   `json:"output_tokens,omitempty"`
	HasCached       bool    `json:"has_cached,omitempty"`
	CachedTokens    int64   `json:"cached_tokens,omitempty"`
	HasReasoning    bool    `json:"has_reasoning,omitempty"`
	ReasoningTokens int64   `json:"reasoning_tokens,omitempty"`
	TokensPerSec    float64 `json:"tokens_per_sec,omitempty"`
}

// UsageExtractor incrementally inspects JSON payloads using explicit config.UsageSpec paths.
type UsageExtractor struct {
	spec  *config.UsageSpec
	stats UsageStats
}

// NewUsageExtractor constructs an extractor for rawSpec (preset or explicit JSON paths).
func NewUsageExtractor(rawSpec string) (*UsageExtractor, error) {
	if strings.TrimSpace(rawSpec) == "" {
		return nil, nil
	}
	spec, err := config.ParseUsageSpec(rawSpec)
	if err != nil {
		return nil, err
	}
	if spec == nil {
		return nil, nil
	}
	return &UsageExtractor{spec: spec}, nil
}

// ObserveJSON inspects a JSON event or response body and updates matched input/output token counts.
func (ue *UsageExtractor) ObserveJSON(rawJSON []byte) {
	if ue == nil || ue.spec == nil || len(rawJSON) == 0 {
		return
	}
	for _, path := range ue.spec.InputPaths {
		if val, err := ExtractValue(rawJSON, path); err == nil && val != nil {
			if n, ok := toInt64(val); ok {
				ue.stats.HasInput = true
				ue.stats.InputTokens = n
				break
			}
		}
	}
	for _, path := range ue.spec.CachedPaths {
		if val, err := ExtractValue(rawJSON, path); err == nil && val != nil {
			if n, ok := toInt64(val); ok {
				ue.stats.HasCached = true
				ue.stats.CachedTokens = n
				break
			}
		}
	}
	for _, path := range ue.spec.ReasoningPaths {
		if val, err := ExtractValue(rawJSON, path); err == nil && val != nil {
			if n, ok := toInt64(val); ok {
				ue.stats.HasReasoning = true
				ue.stats.ReasoningTokens = n
				break
			}
		}
	}
	for _, path := range ue.spec.OutputPaths {
		if val, err := ExtractValue(rawJSON, path); err == nil && val != nil {
			if n, ok := toInt64(val); ok {
				ue.stats.HasOutput = true
				ue.stats.OutputTokens = n
				break
			}
		}
	}
}

// Finalize computes generation speed only when output tokens were extracted over measurable duration.
func (ue *UsageExtractor) Finalize(resp *client.Response) *UsageStats {
	if ue == nil {
		return nil
	}
	out := ue.stats
	if !out.HasInput && !out.HasOutput && !out.HasCached && !out.HasReasoning {
		return nil
	}
	if out.HasOutput && out.OutputTokens > 0 && resp != nil && (resp.Streamed || resp.HasTTFT || resp.HasTTFE) {
		decodeDur := resp.Duration
		if resp.HasTTFT && resp.Duration > resp.TTFT {
			decodeDur = resp.Duration - resp.TTFT
		} else if resp.HasTTFE && resp.Duration > resp.TTFE {
			decodeDur = resp.Duration - resp.TTFE
		}
		if decodeDur >= time.Millisecond {
			out.TokensPerSec = float64(out.OutputTokens) / decodeDur.Seconds()
		}
	}
	return &out
}

func toInt64(v interface{}) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int64:
		return x, true
	case int:
		return int64(x), true
	default:
		return 0, false
	}
}

// diagnosticText keeps upstream text on one terminal line without interpreting controls.
func diagnosticText(value string) string {
	if strings.IndexFunc(value, func(r rune) bool { return !strconv.IsPrint(r) }) == -1 {
		return value
	}
	quoted := strconv.Quote(value)
	return quoted[1 : len(quoted)-1]
}

// DisplayDiagnosticsReport prints a protocol-honest stream & router diagnostics card to w.
func DisplayDiagnosticsReport(w io.Writer, cfg *config.Config, resp *client.Response, usage *UsageStats, streamErr error, st *styles.Styles) {
	if resp == nil || (cfg != nil && cfg.Silent) {
		return
	}
	endpoint := ""
	if cfg != nil {
		endpoint = config.MaskURLForDisplay(cfg.URL)
	}
	if endpoint == "" && resp.StreamDiag != nil {
		endpoint = resp.StreamDiag.Endpoint
	}

	proto := diagnosticProtocolLabel(resp)

	fmt.Fprintln(w)
	fmt.Fprintln(w, st.Header.Render("HTTLI · Stream Diagnostics"))
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %-17s %s\n", st.Key.Render("Endpoint:"), st.Value.Render(endpoint))
	fmt.Fprintf(w, "  %-17s %s\n", st.Key.Render("Protocol:"), st.Value.Render(proto))
	fmt.Fprintf(w, "  %-17s %s\n", st.Key.Render("HTTP:"), renderStatusForWriter(w, resp.StatusCode, resp.Status))
	fmt.Fprintln(w)

	fmt.Fprintln(w, st.Key.Render("TIMING"))
	if resp.ReusedConn {
		fmt.Fprintf(w, "  %-17s %s\n", "Connection", "reused")
	} else if resp.HasConnectTime {
		fmt.Fprintf(w, "  %-17s %s\n", "Connection", resp.ConnectTime)
	}
	fmt.Fprintf(w, "  %-17s %s\n", "First byte", resp.TTFB)
	if resp.HasTTFE {
		fmt.Fprintf(w, "  %-17s %s\n", "First event", resp.TTFE)
	}
	if resp.HasTTFT {
		fmt.Fprintf(w, "  %-17s %s\n", "First token", resp.TTFT)
	}
	fmt.Fprintf(w, "  %-17s %s\n", "Total", resp.Duration)

	if resp.Streamed && resp.StreamDiag != nil {
		fmt.Fprintln(w)
		fmt.Fprintln(w, st.Key.Render("STREAM"))
		if resp.StreamMode == client.StreamModeSSE || resp.StreamMode == client.StreamModeNDJSON {
			fmt.Fprintf(w, "  %-17s %d\n", "Events", resp.EventCount)
			fmt.Fprintf(w, "  %-17s %d\n", "Empty events", resp.StreamDiag.EmptyEvents)
			fmt.Fprintf(w, "  %-17s %d\n", "Invalid events", resp.StreamDiag.InvalidEvents)
			if resp.StreamDiag.ErrorEvents > 0 {
				fmt.Fprintf(w, "  %-17s %d\n", "Error events", resp.StreamDiag.ErrorEvents)
			}
			if resp.StreamDiag.FinishReason != "" {
				fmt.Fprintf(w, "  %-17s %s\n", "Finish reason", diagnosticText(resp.StreamDiag.FinishReason))
			}
			if resp.StreamDiag.LastError != "" {
				fmt.Fprintf(w, "  %-17s %s\n", "Last error", diagnosticText(resp.StreamDiag.LastError))
			}
			if cfg != nil && cfg.Extract != "" {
				fmt.Fprintf(w, "  %-17s %d\n", "Extracted tokens", resp.StreamDiag.TokenEvents)
			}
		} else {
			fmt.Fprintf(w, "  %-17s %s\n", "Bytes", formatSize(int(resp.BytesRead)))
		}
		fmt.Fprintf(w, "  %-17s %s\n", "Longest stall", resp.StreamDiag.LongestStall)
		if resp.StreamDiag.GapP95 > 0 {
			fmt.Fprintf(w, "  %-17s p50 %s · p95 %s\n", "Event gaps", resp.StreamDiag.GapP50, resp.StreamDiag.GapP95)
		}
		fmt.Fprintf(w, "  %-17s %s\n", "Termination", resp.StreamDiag.Termination)

		if resp.StreamDiag.SawHTML && resp.StreamDiag.UnframedBody != "" {
			fmt.Fprintf(w, "  %-17s %s\n", "HTML Digest", diagnosticText(ExtractHTMLDigest(resp.StatusCode, []byte(resp.StreamDiag.UnframedBody))))
		} else if resp.StreamDiag.UnframedBody != "" {
			fmt.Fprintf(w, "  %-17s %s\n", "Raw Preview", diagnosticText(truncateUTF8(resp.StreamDiag.UnframedBody, 180)))
		}
	}

	if usage != nil && (usage.HasInput || usage.HasOutput || usage.HasCached || usage.HasReasoning) {
		fmt.Fprintln(w)
		fmt.Fprintln(w, st.Key.Render("USAGE"))
		if usage.HasInput {
			fmt.Fprintf(w, "  %-17s %d\n", "Input tokens", usage.InputTokens)
		}
		if usage.HasOutput {
			fmt.Fprintf(w, "  %-17s %d\n", "Output tokens", usage.OutputTokens)
		}
		if usage.HasCached {
			fmt.Fprintf(w, "  %-17s %d\n", "Cached tokens", usage.CachedTokens)
		}
		if usage.HasReasoning {
			fmt.Fprintf(w, "  %-17s %d\n", "Reasoning tokens", usage.ReasoningTokens)
		}
		if usage.TokensPerSec > 0 {
			fmt.Fprintf(w, "  %-17s %.1f tok/s\n", "Generation", usage.TokensPerSec)
		}
	}

	if !resp.Streamed && resp.StatusCode >= 400 && len(resp.Body) > 0 && !IsHTMLResponse(resp.Headers, resp.Body) {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "  %-17s %s\n", st.Key.Render("Response"), compactDiagnosticBody(resp.Body))
	}

	fmt.Fprintln(w)
	msg, level := diagnosticResult(cfg, resp, streamErr)
	switch level {
	case "err":
		fmt.Fprintf(w, "%s %s\n\n", st.Key.Render("Result:"), st.Error.Render(msg))
	case "warn":
		fmt.Fprintf(w, "%s %s\n\n", st.Key.Render("Result:"), st.Warning.Render(msg))
	default:
		fmt.Fprintf(w, "%s %s\n\n", st.Key.Render("Result:"), st.Success.Render(msg))
	}
}

func compactDiagnosticBody(body []byte) string {
	masked := config.MaskBodyForDisplay(strings.TrimSpace(string(body)), nil)
	compact := strings.TrimSpace(wsCollapseRe.ReplaceAllString(masked, " "))
	return truncateUTF8(compact, 360)
}

func diagnosticProtocolLabel(resp *client.Response) string {
	switch resp.StreamMode {
	case client.StreamModeSSE:
		return "SSE"
	case client.StreamModeNDJSON:
		return "NDJSON"
	case client.StreamModeRaw:
		return "Raw chunked"
	default:
		if len(resp.Body) > 0 && IsHTMLResponse(resp.Headers, resp.Body) {
			return "HTTP (HTML)"
		}
		return "HTTP"
	}
}

func diagnosticResult(cfg *config.Config, resp *client.Response, streamErr error) (string, string) {
	if streamErr != nil {
		return fmt.Sprintf("Failed: %v", streamErr), "err"
	}
	if resp.Interrupted {
		return "Interrupted before completion", "warn"
	}
	if resp.StatusCode >= 400 {
		if IsHTMLResponse(resp.Headers, resp.Body) {
			return ExtractHTMLDigest(resp.StatusCode, resp.Body), "err"
		}
		return fmt.Sprintf("HTTP %s", resp.Status), "err"
	}
	if !resp.Streamed && cfg != nil && (cfg.Stream || cfg.Extract != "") && IsHTMLResponse(resp.Headers, resp.Body) {
		return "HTML response received instead of expected API/stream payload", "warn"
	}
	if resp.Streamed && resp.StreamDiag != nil {
		if resp.StreamDiag.ErrorEvents > 0 {
			return fmt.Sprintf("Stream failed with %d error event(s): %s", resp.StreamDiag.ErrorEvents, diagnosticText(resp.StreamDiag.LastError)), "err"
		}
		if resp.StreamDiag.InvalidEvents > 0 {
			return fmt.Sprintf("Stream completed with %d invalid event(s)", resp.StreamDiag.InvalidEvents), "warn"
		}
		if client.IsTruncatedFinishReason(resp.StreamDiag.FinishReason) {
			return fmt.Sprintf("Stream truncated (%s)", diagnosticText(resp.StreamDiag.FinishReason)), "warn"
		}
		if cfg != nil && cfg.Extract != "" && resp.StreamDiag.TokenEvents == 0 {
			if resp.StreamDiag.AltDeltaHint != "" {
				return fmt.Sprintf("Stream ended with HTTP 200 but 0 extracted tokens (saw %s)", resp.StreamDiag.AltDeltaHint), "warn"
			}
			return "Stream ended with HTTP 200 but 0 extracted tokens", "warn"
		}
		if (resp.StreamMode == client.StreamModeSSE || resp.StreamMode == client.StreamModeNDJSON) && resp.EventCount == 0 {
			return "HTTP 200 stream ended with 0 framed events", "warn"
		}
		return "Stream completed successfully", "ok"
	}
	return "Request completed successfully", "ok"
}
