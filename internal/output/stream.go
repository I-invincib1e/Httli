package output

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/styles"
)

// StreamJSONEvent is one emitted record when streaming with --format json.
type StreamJSONEvent struct {
	Type      string      `json:"type"`
	Event     string      `json:"event,omitempty"`
	ID        string      `json:"id,omitempty"`
	ElapsedMs int64       `json:"elapsed_ms"`
	Data      interface{} `json:"data"`
}

// StreamJSONSummary is the final summary record emitted when streaming with --format json.
type StreamJSONSummary struct {
	Type           string      `json:"type"`
	OK             bool        `json:"ok"`
	Status         int         `json:"status"`
	StatusText     string      `json:"status_text"`
	Mode           string      `json:"mode"`
	DurationMs     int64       `json:"duration_ms"`
	ConnectMs      *int64      `json:"connect_ms,omitempty"`
	ReusedConn     bool        `json:"reused_conn,omitempty"`
	TTFBMs         int64       `json:"ttfb_ms"`
	TTFEMs         *int64      `json:"ttfe_ms,omitempty"`
	TTFTMs         *int64      `json:"ttft_ms,omitempty"`
	Events         int         `json:"events,omitempty"`
	EmptyEvents    int         `json:"empty_events,omitempty"`
	InvalidEvents  int         `json:"invalid_events,omitempty"`
	TokenEvents    int         `json:"token_events,omitempty"`
	AltDeltaHint   string      `json:"alt_delta_hint,omitempty"`
	LongestStallMs int64       `json:"longest_stall_ms,omitempty"`
	Termination    string      `json:"termination,omitempty"`
	Usage          *UsageStats `json:"usage,omitempty"`
	Bytes          int64       `json:"bytes"`
	Interrupted    bool        `json:"interrupted,omitempty"`
}

var altDeltaPaths = []string{
	".choices[0].delta.reasoning",
	".choices[0].delta.reasoning_content",
	".choices[0].delta.tool_calls",
	".delta.thinking",
	".delta.text",
	".message.content",
}

type streamTracker struct {
	extractPath    string
	usage          *UsageExtractor
	mode           client.StreamMode
	emptyExtracted int
	altDeltaHint   string
}

func newStreamTracker(cfg *config.Config) *streamTracker {
	var ue *UsageExtractor
	var extractPath string
	if cfg != nil {
		ue, _ = NewUsageExtractor(cfg.Usage)
		extractPath = cfg.Extract
	}
	return &streamTracker{
		extractPath: extractPath,
		usage:       ue,
	}
}

func (st *streamTracker) observeEvent(ev client.StreamEvent) (extracted string, isInline bool, hasValue bool, err error) {
	trimmed := bytes.TrimSpace(ev.Data)
	isDataJSON := len(trimmed) > 0 && string(trimmed) != "[DONE]"
	if st.usage != nil && isDataJSON && (st.mode == client.StreamModeSSE || st.mode == client.StreamModeNDJSON) {
		st.usage.ObserveJSON(trimmed)
	}
	if st.extractPath == "" || st.mode == client.StreamModeRaw || !isDataJSON {
		return "", false, false, nil
	}
	val, eErr := ExtractValue(trimmed, st.extractPath)
	if eErr != nil || val == nil {
		st.recordAltHint(trimmed)
		return "", false, false, nil
	}
	if s, ok := val.(string); ok {
		if s == "" {
			st.emptyExtracted++
			st.recordAltHint(trimmed)
			return "", false, false, nil
		}
		return s, true, true, nil
	}
	formatted, fErr := FormatExtractedValue(val)
	if fErr != nil {
		return "", false, false, fErr
	}
	return formatted, false, true, nil
}

func (st *streamTracker) recordAltHint(raw []byte) {
	if st.altDeltaHint != "" {
		return
	}
	for _, cand := range altDeltaPaths {
		if cand == st.extractPath {
			continue
		}
		val, err := ExtractValue(raw, cand)
		if err != nil || val == nil {
			continue
		}
		if s, ok := val.(string); ok && s == "" {
			continue
		}
		if arr, ok := val.([]interface{}); ok && len(arr) == 0 {
			continue
		}
		st.altDeltaHint = cand
		return
	}
}

func (st *streamTracker) finalize(resp *client.Response) *UsageStats {
	if st == nil || resp == nil {
		return nil
	}
	if resp.StreamDiag != nil {
		if st.emptyExtracted > 0 {
			resp.StreamDiag.EmptyEvents += st.emptyExtracted
		}
		if st.altDeltaHint != "" && resp.StreamDiag.AltDeltaHint == "" {
			resp.StreamDiag.AltDeltaHint = st.altDeltaHint
		}
	}
	if !resp.Streamed && st.usage != nil {
		st.usage.ObserveJSON(resp.Body)
	}
	if st.usage == nil {
		return nil
	}
	return st.usage.Finalize(resp)
}

// StreamCollector captures streamed events, extracted tokens, usage, and bounded wire bytes
// headlessly for batch runners (run-all) and response diffing (diff).
type StreamCollector struct {
	tracker       *streamTracker
	rawBuf        cappedBuffer
	extractedText strings.Builder
	events        []interface{}
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	remain := c.max - c.buf.Len()
	if remain > 0 {
		if len(p) <= remain {
			_, _ = c.buf.Write(p)
		} else {
			_, _ = c.buf.Write(p[:remain])
		}
	}
	return len(p), nil
}

// NewStreamCollector creates headless stream callbacks and state for batch/diff callers.
func NewStreamCollector(cfg *config.Config) (*StreamCollector, *client.StreamCallbacks) {
	sc := &StreamCollector{
		tracker: newStreamTracker(cfg),
		rawBuf:  cappedBuffer{max: 4 << 20},
	}
	cb := &client.StreamCallbacks{
		OnHeaders: func(statusCode int, status string, headers http.Header, mode client.StreamMode, ttfb time.Duration) (io.Writer, error) {
			sc.tracker.mode = mode
			if sc.tracker.extractPath != "" && mode == client.StreamModeRaw {
				ct := strings.TrimSpace(headers.Get("Content-Type"))
				if ct == "" {
					ct = "unknown"
				}
				return nil, fmt.Errorf("--extract requires SSE, NDJSON, or JSON responses (got unframed %s stream)", ct)
			}
			return &sc.rawBuf, nil
		},
		OnEvent: func(ev client.StreamEvent) (bool, error) {
			trimmed := bytes.TrimSpace(ev.Data)
			if len(trimmed) > 0 && string(trimmed) != "[DONE]" && (sc.tracker.mode == client.StreamModeSSE || sc.tracker.mode == client.StreamModeNDJSON) && len(sc.events) < 500 {
				var parsed interface{}
				if err := json.Unmarshal(trimmed, &parsed); err == nil {
					sc.events = append(sc.events, parsed)
				} else {
					sc.events = append(sc.events, string(trimmed))
				}
			}
			txt, isInline, hasVal, err := sc.tracker.observeEvent(ev)
			if err != nil {
				return false, err
			}
			if !hasVal {
				return false, nil
			}
			sc.extractedText.WriteString(txt)
			if !isInline {
				sc.extractedText.WriteByte('\n')
			}
			return true, nil
		},
	}
	return sc, cb
}

// ExtractedText returns tokens/values concatenated by --extract during streaming.
func (sc *StreamCollector) ExtractedText() string {
	if sc == nil {
		return ""
	}
	return sc.extractedText.String()
}

// Events returns parsed SSE/NDJSON event payloads collected during streaming.
func (sc *StreamCollector) Events() []interface{} {
	if sc == nil {
		return nil
	}
	return sc.events
}

// Finalize reconciles buffered bytes, diagnostics hints, and token usage onto resp.
func (sc *StreamCollector) Finalize(resp *client.Response) *UsageStats {
	if sc == nil || resp == nil {
		return nil
	}
	if resp.Streamed && len(resp.Body) == 0 && sc.rawBuf.buf.Len() > 0 {
		resp.Body = sc.rawBuf.buf.Bytes()
	}
	return sc.tracker.finalize(resp)
}

// ExecuteRequestCollected runs cfg with streaming support enabled headlessly and returns
// the response, collected stream metadata, extracted token usage, and any execution error.
func ExecuteRequestCollected(ctx context.Context, cfg *config.Config) (*client.Response, *StreamCollector, *UsageStats, error) {
	sc, cb := NewStreamCollector(cfg)
	resp, err := client.ExecuteRequestWithStream(ctx, cfg, cb)
	if err != nil {
		if aborted, ok := err.(*client.StreamAbortedError); ok && aborted.Resp != nil {
			usage := sc.Finalize(aborted.Resp)
			return aborted.Resp, sc, usage, err
		}
		return nil, sc, nil, err
	}
	return resp, sc, sc.Finalize(resp), nil
}

// StreamRenderer incrementally renders streamed HTTP responses and protocol-specific metrics.
type StreamRenderer struct {
	cfg                  *config.Config
	st                   *styles.Styles
	mode                 client.StreamMode
	respHeaders          http.Header
	outFile              *os.File
	tracker              *streamTracker
	printedInline        bool
	lastEndedWithNewline bool
	binaryNoticed        bool
}

// NewStreamRenderer creates a StreamRenderer for cfg and returns client.StreamCallbacks.
func NewStreamRenderer(cfg *config.Config, st *styles.Styles) (*StreamRenderer, *client.StreamCallbacks) {
	sr := &StreamRenderer{cfg: cfg, st: st, tracker: newStreamTracker(cfg)}
	cb := &client.StreamCallbacks{
		OnHeaders: sr.onHeaders,
		OnEvent:   sr.onEvent,
	}
	return sr, cb
}

// UsageStats computes final usage totals from observed JSON frames and resp timing.
func (sr *StreamRenderer) UsageStats(resp *client.Response) *UsageStats {
	if sr == nil || sr.tracker == nil {
		return nil
	}
	return sr.tracker.finalize(resp)
}

func (sr *StreamRenderer) onHeaders(statusCode int, status string, headers http.Header, mode client.StreamMode, ttfb time.Duration) (io.Writer, error) {
	sr.tracker.mode = mode
	return sr.handleHeaders(statusCode, status, headers, mode, ttfb.String())
}

func (sr *StreamRenderer) handleHeaders(statusCode int, status string, headers http.Header, mode client.StreamMode, ttfbStr string) (io.Writer, error) {
	sr.mode = mode
	sr.respHeaders = headers

	if sr.cfg.Extract != "" && mode == client.StreamModeRaw {
		ct := strings.TrimSpace(headers.Get("Content-Type"))
		if ct == "" {
			ct = "unknown"
		}
		return nil, fmt.Errorf("--extract requires SSE, NDJSON, or JSON responses (got unframed %s stream)", ct)
	}

	var sinks []io.Writer
	if sr.cfg.OutputFile != "" {
		f, err := os.Create(sr.cfg.OutputFile)
		if err != nil {
			return nil, fmt.Errorf("error saving file: %w", err)
		}
		sr.outFile = f
		sinks = append(sinks, f)
	}

	if sr.cfg.Silent {
		return multiSink(sinks), nil
	}

	if sr.cfg.Raw && sr.cfg.Extract == "" {
		sinks = append(sinks, os.Stdout)
		return multiSink(sinks), nil
	}

	if sr.cfg.StatusOnly {
		fmt.Printf("%s\n", renderStatus(statusCode, fmt.Sprintf("%d", statusCode)))
		return multiSink(sinks), nil
	}

	if sr.cfg.Extract != "" || sr.cfg.Format == "json" || sr.cfg.Quiet || (sr.cfg.Diag && !sr.cfg.Verbose) {
		return multiSink(sinks), nil
	}

	// Pretty mode header
	fmt.Println(sr.st.Header.Render("RESPONSE"))
	fmt.Println()
	fmt.Printf("%s %s\n", renderStatus(statusCode, "Status:"), renderStatus(statusCode, status))
	if sr.cfg.Verbose {
		fmt.Printf("%s %s\n", sr.st.Key.Render("TTFB:"), sr.st.Value.Render(ttfbStr))
	}
	if sr.cfg.OutputFile != "" {
		fmt.Printf("%s %s\n", sr.st.Success.Render("Response saved to:"), sr.cfg.OutputFile)
	}
	fmt.Println()

	if len(headers) > 0 && sr.cfg.Verbose {
		printMaskedHeaders(headers, sr.st)
	}

	fmt.Println(sr.st.Key.Render("Body:"))
	return multiSink(sinks), nil
}

func multiSink(sinks []io.Writer) io.Writer {
	switch len(sinks) {
	case 0:
		return nil
	case 1:
		return sinks[0]
	default:
		return io.MultiWriter(sinks...)
	}
}

func (sr *StreamRenderer) onEvent(ev client.StreamEvent) (bool, error) {
	if sr.cfg.Silent || sr.cfg.StatusOnly || (sr.cfg.Raw && sr.cfg.Extract == "") {
		_, _, hasVal, err := sr.tracker.observeEvent(ev)
		return hasVal, err
	}

	if sr.cfg.Extract != "" {
		txt, isInline, hasVal, err := sr.tracker.observeEvent(ev)
		if err != nil {
			return false, err
		}
		if !hasVal {
			return false, nil
		}
		if isInline {
			_, _ = os.Stdout.WriteString(txt)
			sr.printedInline = true
			sr.lastEndedWithNewline = txt[len(txt)-1] == '\n'
			return true, nil
		}
		fmt.Println(txt)
		return true, nil
	}

	_, _, _, _ = sr.tracker.observeEvent(ev)

	if sr.cfg.Diag && !sr.cfg.Verbose && sr.cfg.Format != "json" {
		return false, nil
	}

	if sr.cfg.Format == "json" {
		rec := StreamJSONEvent{
			Type:      "event",
			Event:     ev.Event,
			ID:        ev.ID,
			ElapsedMs: ev.At.Milliseconds(),
		}
		if sr.mode == client.StreamModeRaw {
			rec.Type = "chunk"
			rec.Data = string(ev.Data)
		} else {
			var parsed interface{}
			if err := json.Unmarshal(ev.Data, &parsed); err == nil {
				rec.Data = parsed
			} else {
				rec.Data = string(ev.Data)
			}
		}
		line, err := marshalCompactJSON(rec)
		if err != nil {
			return false, err
		}
		fmt.Println(string(line))
		return false, nil
	}

	if sr.cfg.Quiet {
		if sr.mode == client.StreamModeRaw {
			if sr.binaryNoticed {
				return false, nil
			}
			if isBinaryResponse(sr.respHeaders, ev.Data) {
				sr.binaryNoticed = true
				fmt.Fprintf(os.Stderr, "[binary stream omitted — use -o <file> to save or --raw to write bytes]\n")
				return false, nil
			}
			_, _ = os.Stdout.Write(ev.Data)
			return false, nil
		}
		trimmed := bytes.TrimSpace(ev.Data)
		if len(trimmed) == 0 || string(trimmed) == "[DONE]" {
			return false, nil
		}
		fmt.Println(FormatJSON(string(trimmed)))
		return false, nil
	}

	// Default pretty mode
	switch sr.mode {
	case client.StreamModeSSE:
		trimmed := bytes.TrimSpace(ev.Data)
		if string(trimmed) == "[DONE]" {
			fmt.Println(sr.st.Warning.Render("[DONE]"))
			return false, nil
		}
		if ev.Event != "" && ev.Event != "message" {
			fmt.Printf("%s %s\n", sr.st.Key.Render("event:"), sr.st.Method.Render(ev.Event))
		}
		if len(trimmed) > 0 {
			fmt.Println(sr.st.Body.Render(FormatJSON(string(ev.Data))))
		}
	case client.StreamModeNDJSON:
		fmt.Println(sr.st.Body.Render(FormatJSON(string(ev.Data))))
	default:
		if sr.binaryNoticed {
			return false, nil
		}
		if isBinaryResponse(sr.respHeaders, ev.Data) {
			sr.binaryNoticed = true
			fmt.Println("  [binary stream omitted — use -o <file> to save or --raw to write bytes]")
			return false, nil
		}
		if len(ev.Data) > 0 {
			_, _ = os.Stdout.Write(ev.Data)
			sr.printedInline = true
			sr.lastEndedWithNewline = ev.Data[len(ev.Data)-1] == '\n'
		}
	}
	return false, nil
}

// Close flushes an unterminated inline line and closes any open output file on stream abort.
func (sr *StreamRenderer) Close() {
	if sr.outFile != nil {
		_ = sr.outFile.Close()
		sr.outFile = nil
	}
	if sr.printedInline && !sr.lastEndedWithNewline {
		fmt.Println()
		sr.lastEndedWithNewline = true
	}
}

// FinishAborted finalizes output cleanly when a stream aborts (idle timeout, disguised HTML, or network drop).
func (sr *StreamRenderer) FinishAborted(resp *client.Response, streamErr error) {
	sr.Close()
	if resp == nil || sr.cfg.Silent {
		return
	}
	usageStats := sr.UsageStats(resp)
	if sr.cfg.Format == "json" {
		summary := sr.buildJSONSummary(resp, usageStats)
		if line, err := marshalCompactJSON(summary); err == nil {
			fmt.Println(string(line))
		}
		return
	}
	if sr.cfg.Diag || (resp.StreamDiag != nil && resp.StreamDiag.SawHTML) {
		targetW := os.Stderr
		if sr.cfg.Diag && sr.cfg.Extract == "" {
			targetW = os.Stdout
		}
		DisplayDiagnosticsReport(targetW, sr.cfg, resp, usageStats, streamErr, sr.st)
	}
}

func (sr *StreamRenderer) buildJSONSummary(resp *client.Response, usageStats *UsageStats) StreamJSONSummary {
	summary := StreamJSONSummary{
		Type:        "summary",
		OK:          resp.StatusCode < 400 && (resp.StreamDiag == nil || (!resp.StreamDiag.SawHTML && resp.StreamDiag.InvalidEvents == 0)),
		Status:      resp.StatusCode,
		StatusText:  resp.Status,
		Mode:        string(resp.StreamMode),
		DurationMs:  resp.Duration.Milliseconds(),
		TTFBMs:      resp.TTFB.Milliseconds(),
		Events:      resp.EventCount,
		Usage:       usageStats,
		Bytes:       resp.BytesRead,
		Interrupted: resp.Interrupted,
	}
	if resp.HasConnectTime {
		v := resp.ConnectTime.Milliseconds()
		summary.ConnectMs = &v
	}
	if resp.ReusedConn {
		summary.ReusedConn = true
	}
	if resp.StreamDiag != nil && (sr.cfg.Diag || resp.StreamDiag.InvalidEvents > 0 || resp.StreamDiag.LongestStall > 0 || resp.StreamDiag.Termination != "") {
		summary.EmptyEvents = resp.StreamDiag.EmptyEvents
		summary.InvalidEvents = resp.StreamDiag.InvalidEvents
		summary.TokenEvents = resp.StreamDiag.TokenEvents
		summary.AltDeltaHint = resp.StreamDiag.AltDeltaHint
		summary.LongestStallMs = resp.StreamDiag.LongestStall.Milliseconds()
		summary.Termination = resp.StreamDiag.Termination
	}
	if resp.HasTTFE {
		v := resp.TTFE.Milliseconds()
		summary.TTFEMs = &v
	}
	if resp.HasTTFT {
		v := resp.TTFT.Milliseconds()
		summary.TTFTMs = &v
	}
	return summary
}

// Finish closes any output file and prints protocol-specific stream timing metrics.
func (sr *StreamRenderer) Finish(resp *client.Response) error {
	if sr.outFile != nil {
		if err := sr.outFile.Close(); err != nil {
			return fmt.Errorf("error closing output file: %w", err)
		}
		sr.outFile = nil
	}

	usageStats := sr.UsageStats(resp)

	if sr.cfg.Silent || sr.cfg.StatusOnly || (sr.cfg.Raw && sr.cfg.Extract == "") {
		return nil
	}

	if sr.cfg.Format == "json" {
		summary := sr.buildJSONSummary(resp, usageStats)
		line, err := marshalCompactJSON(summary)
		if err != nil {
			return err
		}
		fmt.Println(string(line))
		return nil
	}

	if sr.cfg.Extract != "" {
		if sr.printedInline && !sr.lastEndedWithNewline {
			fmt.Println()
		}
		if sr.cfg.Diag {
			DisplayDiagnosticsReport(os.Stderr, sr.cfg, resp, usageStats, nil, sr.st)
		} else {
			fmt.Fprintln(os.Stderr, FormatStreamMetrics(resp))
		}
		return nil
	}

	if sr.cfg.Diag {
		if sr.printedInline && !sr.lastEndedWithNewline {
			fmt.Println()
		}
		DisplayDiagnosticsReport(os.Stdout, sr.cfg, resp, usageStats, nil, sr.st)
		return nil
	}

	if sr.cfg.Quiet {
		return nil
	}

	if sr.printedInline && !sr.lastEndedWithNewline {
		fmt.Println()
	}
	fmt.Println()
	fmt.Println(sr.st.Key.Render(FormatStreamMetrics(resp)))
	fmt.Println()
	return nil
}

// FormatStreamMetrics renders strictly the timing metrics that apply to resp's protocol/extraction.
func FormatStreamMetrics(resp *client.Response) string {
	parts := []string{
		fmt.Sprintf("Time: %s", resp.Duration),
		fmt.Sprintf("TTFB: %s", resp.TTFB),
	}
	if resp.HasTTFE {
		parts = append(parts, fmt.Sprintf("TTFE: %s", resp.TTFE))
	}
	if resp.HasTTFT {
		parts = append(parts, fmt.Sprintf("TTFT: %s", resp.TTFT))
	}
	if resp.StreamMode == client.StreamModeSSE || resp.StreamMode == client.StreamModeNDJSON {
		parts = append(parts, fmt.Sprintf("Events: %d", resp.EventCount))
	}
	parts = append(parts, fmt.Sprintf("Size: %s", formatSize(int(resp.BytesRead))))
	if resp.Interrupted {
		parts = append(parts, "interrupted")
	}
	return strings.Join(parts, " | ")
}

func marshalCompactJSON(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
}
