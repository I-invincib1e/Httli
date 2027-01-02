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
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/styles"
	"github.com/I-invincib1e/httli/internal/workspace"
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
	ErrorEvents    int         `json:"error_events,omitempty"`
	FinishReason   string      `json:"finish_reason,omitempty"`
	Truncated      bool        `json:"truncated,omitempty"`
	LastError      string      `json:"last_error,omitempty"`
	GapP50Ms       int64       `json:"gap_p50_ms,omitempty"`
	GapP95Ms       int64       `json:"gap_p95_ms,omitempty"`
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
		return "", false, false, nil //nolint:nilerr // extraction miss is not a stream error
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

// StreamUsageTracker tracks per-event usage counters and token extraction across custom stream callbacks.
type StreamUsageTracker struct {
	inner *streamTracker
}

// NewStreamUsageTracker creates a tracker for cfg's --extract / --usage settings.
func NewStreamUsageTracker(cfg *config.Config) *StreamUsageTracker {
	return &StreamUsageTracker{inner: newStreamTracker(cfg)}
}

// Observe inspects one streamed event and reports whether an extracted token was emitted.
func (t *StreamUsageTracker) Observe(ev client.StreamEvent) bool {
	if t == nil || t.inner == nil {
		return false
	}
	_, _, hasVal, _ := t.inner.observeEvent(ev)
	return hasVal
}

// Finalize computes final usage totals using resp timing metrics.
func (t *StreamUsageTracker) Finalize(resp *client.Response) *UsageStats {
	if t == nil || t.inner == nil {
		return nil
	}
	return t.inner.finalize(resp)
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
			if sc.extractedText.Len() < defaultStreamBodyCap {
				rem := defaultStreamBodyCap - sc.extractedText.Len()
				if len(txt) > rem {
					txt = txt[:rem]
				}
				sc.extractedText.WriteString(txt)
				if !isInline && sc.extractedText.Len() < defaultStreamBodyCap {
					sc.extractedText.WriteByte('\n')
				}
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
	return ExecuteRequestCollectedWithOptions(ctx, cfg, client.ExecutionOptions{})
}

// ExecuteRequestCollectedWithOptions runs cfg with injected execution options and streaming collector enabled.
func ExecuteRequestCollectedWithOptions(ctx context.Context, cfg *config.Config, opts client.ExecutionOptions) (*client.Response, *StreamCollector, *UsageStats, error) {
	sc, cb := NewStreamCollector(cfg)
	opts.StreamCallbacks = cb
	resp, err := client.ExecuteRequestWithOptions(ctx, cfg, opts)
	if err != nil {
		if aborted, ok := err.(*client.StreamAbortedError); ok && aborted.Resp != nil {
			usage := sc.Finalize(aborted.Resp)
			return aborted.Resp, sc, usage, err
		}
		return nil, sc, nil, err
	}
	return resp, sc, sc.Finalize(resp), nil
}

const defaultStreamBodyCap = 4 << 20

// StreamRenderer incrementally renders streamed HTTP responses and protocol-specific metrics.
type StreamRenderer struct {
	cfg                  *config.Config
	st                   *styles.Styles
	sinks                Sinks
	mode                 client.StreamMode
	respHeaders          http.Header
	outFile              *os.File
	tracker              *streamTracker
	bodyBuf              cappedBuffer
	streamRawOut         *redact.StreamWriter
	streamTextOut        *redact.StreamWriter
	printedInline        bool
	lastEndedWithNewline bool
	binaryNoticed        bool
}

// NewStreamRenderer creates a StreamRenderer writing to OS stdout/stderr and returns client.StreamCallbacks.
func NewStreamRenderer(cfg *config.Config, st *styles.Styles) (*StreamRenderer, *client.StreamCallbacks) {
	return NewStreamRendererTo(cfg, st, DefaultSinks())
}

// NewStreamRendererTo creates a StreamRenderer writing to sinks and returns client.StreamCallbacks.
func NewStreamRendererTo(cfg *config.Config, st *styles.Styles, sinks Sinks) (*StreamRenderer, *client.StreamCallbacks) {
	sr := &StreamRenderer{
		cfg:     cfg,
		st:      st,
		sinks:   sinks,
		tracker: newStreamTracker(cfg),
		bodyBuf: cappedBuffer{max: defaultStreamBodyCap},
	}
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
		f, err := os.OpenFile(sr.cfg.OutputFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, workspace.FilePerm)
		if err != nil {
			return nil, fmt.Errorf("error saving file: %w", err)
		}
		sr.outFile = f
		sinks = append(sinks, f)
	}

	outW := sr.sinks.out()

	if sr.cfg.Silent {
		return multiSink(sinks), nil
	}

	if sr.cfg.Raw && sr.cfg.Extract == "" {
		sinks = append(sinks, sr.rawStreamWriter())
		return multiSink(sinks), nil
	}

	if sr.cfg.StatusOnly {
		fmt.Fprintf(outW, "%s\n", renderStatusForWriter(outW, statusCode, fmt.Sprintf("%d", statusCode)))
		return multiSink(sinks), nil
	}

	if sr.cfg.Extract != "" || sr.cfg.Format == "json" || sr.cfg.Quiet || (sr.cfg.Diag && !sr.cfg.Verbose) {
		return multiSink(sinks), nil
	}

	// Pretty mode header
	fmt.Fprintln(outW, sr.st.Header.Render("RESPONSE"))
	fmt.Fprintln(outW)
	fmt.Fprintf(outW, "%s %s\n", renderStatusForWriter(outW, statusCode, "Status:"), renderStatusForWriter(outW, statusCode, status))
	if sr.cfg.Verbose {
		fmt.Fprintf(outW, "%s %s\n", sr.st.Key.Render("TTFB:"), sr.st.Value.Render(ttfbStr))
	}
	if sr.cfg.OutputFile != "" {
		fmt.Fprintf(outW, "%s %s\n", sr.st.Success.Render("Response saved to:"), sr.cfg.OutputFile)
	}
	fmt.Fprintln(outW)

	if len(headers) > 0 && sr.cfg.Verbose {
		printMaskedHeadersTo(outW, headers, sr.st, sr.sinks.Scrubber)
	}

	fmt.Fprintln(outW, sr.st.Key.Render("Body:"))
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

func (sr *StreamRenderer) rawDst() io.Writer {
	if sr.sinks.Stdout != nil {
		return sr.sinks.Stdout
	}
	return os.Stdout
}

func (sr *StreamRenderer) rawStreamWriter() io.Writer {
	if rs, ok := sr.sinks.Scrubber.(*redact.Scrubber); ok && rs != nil {
		if sr.streamRawOut == nil {
			sr.streamRawOut = rs.WrapStreamWriter(sr.rawDst())
		}
		return sr.streamRawOut
	}
	return sr.sinks.out()
}

func (sr *StreamRenderer) textStreamWriter() io.Writer {
	if rs, ok := sr.sinks.Scrubber.(*redact.Scrubber); ok && rs != nil {
		if sr.streamTextOut == nil {
			sr.streamTextOut = rs.WrapStreamWriter(sr.rawDst())
		}
		return sr.streamTextOut
	}
	return sr.sinks.out()
}

func (sr *StreamRenderer) flushStreamWriters() error {
	var firstErr error
	if sr.streamRawOut != nil {
		if err := sr.streamRawOut.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		sr.streamRawOut = nil
	}
	if sr.streamTextOut != nil {
		if err := sr.streamTextOut.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		sr.streamTextOut = nil
	}
	return firstErr
}

func (sr *StreamRenderer) recordBodyEvent(ev client.StreamEvent) {
	if sr.mode == client.StreamModeRaw {
		if len(ev.Data) > 0 {
			_, _ = sr.bodyBuf.Write(ev.Data)
		}
		return
	}
	trimmed := bytes.TrimSpace(ev.Data)
	if len(trimmed) == 0 || string(trimmed) == "[DONE]" {
		return
	}
	if sr.bodyBuf.buf.Len() > 0 {
		_, _ = sr.bodyBuf.Write([]byte{'\n'})
	}
	_, _ = sr.bodyBuf.Write(trimmed)
}

func (sr *StreamRenderer) populateResponseBody(resp *client.Response) {
	if resp == nil || !resp.Streamed || len(resp.Body) > 0 || sr.bodyBuf.buf.Len() == 0 {
		return
	}
	resp.Body = append([]byte(nil), sr.bodyBuf.buf.Bytes()...)
}

func (sr *StreamRenderer) onEvent(ev client.StreamEvent) (bool, error) {
	sr.recordBodyEvent(ev)

	if sr.cfg.Silent || sr.cfg.StatusOnly || (sr.cfg.Raw && sr.cfg.Extract == "") {
		_, _, hasVal, err := sr.tracker.observeEvent(ev)
		return hasVal, err
	}

	outW := sr.sinks.out()
	errW := sr.sinks.errOut()

	if sr.cfg.Extract != "" {
		txt, isInline, hasVal, err := sr.tracker.observeEvent(ev)
		if err != nil {
			return false, err
		}
		if !hasVal {
			return false, nil
		}
		textW := sr.textStreamWriter()
		if isInline {
			_, _ = io.WriteString(textW, txt)
			sr.printedInline = true
			sr.lastEndedWithNewline = txt[len(txt)-1] == '\n'
			return true, nil
		}
		fmt.Fprintln(textW, txt)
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
		fmt.Fprintln(outW, string(line))
		return false, nil
	}

	if sr.cfg.Quiet {
		if sr.mode == client.StreamModeRaw {
			if sr.binaryNoticed {
				return false, nil
			}
			if isBinaryResponse(sr.respHeaders, ev.Data) {
				sr.binaryNoticed = true
				fmt.Fprintf(errW, "[binary stream omitted — use -o <file> to save or --raw to write bytes]\n")
				return false, nil
			}
			_, _ = sr.textStreamWriter().Write(ev.Data)
			return false, nil
		}
		trimmed := bytes.TrimSpace(ev.Data)
		if len(trimmed) == 0 || string(trimmed) == "[DONE]" {
			return false, nil
		}
		fmt.Fprintln(outW, FormatJSON(string(trimmed)))
		return false, nil
	}

	// Default pretty mode
	switch sr.mode {
	case client.StreamModeSSE:
		trimmed := bytes.TrimSpace(ev.Data)
		if string(trimmed) == "[DONE]" {
			fmt.Fprintln(outW, sr.st.Warning.Render("[DONE]"))
			return false, nil
		}
		if ev.Event != "" && ev.Event != "message" {
			fmt.Fprintf(outW, "%s %s\n", sr.st.Key.Render("event:"), sr.st.Method.Render(ev.Event))
		}
		if len(trimmed) > 0 {
			fmt.Fprintln(outW, sr.st.Body.Render(FormatJSON(string(ev.Data))))
		}
	case client.StreamModeNDJSON:
		fmt.Fprintln(outW, sr.st.Body.Render(FormatJSON(string(ev.Data))))
	default:
		if sr.binaryNoticed {
			return false, nil
		}
		if isBinaryResponse(sr.respHeaders, ev.Data) {
			sr.binaryNoticed = true
			fmt.Fprintln(outW, "  [binary stream omitted — use -o <file> to save or --raw to write bytes]")
			return false, nil
		}
		if len(ev.Data) > 0 {
			_, _ = sr.textStreamWriter().Write(ev.Data)
			sr.printedInline = true
			sr.lastEndedWithNewline = ev.Data[len(ev.Data)-1] == '\n'
		}
	}
	return false, nil
}

// Close flushes buffered stream scrubbers, an unterminated inline line, and closes any open output file on stream abort.
func (sr *StreamRenderer) Close() {
	_ = sr.flushStreamWriters()
	if sr.outFile != nil {
		_ = sr.outFile.Close()
		sr.outFile = nil
	}
	if sr.printedInline && !sr.lastEndedWithNewline {
		fmt.Fprintln(sr.sinks.out())
		sr.lastEndedWithNewline = true
	}
}

// FinishAborted finalizes output cleanly when a stream aborts (idle timeout, disguised HTML, or network drop).
func (sr *StreamRenderer) FinishAborted(resp *client.Response, streamErr error) {
	sr.populateResponseBody(resp)
	sr.Close()
	if resp == nil || sr.cfg.Silent {
		return
	}
	usageStats := sr.UsageStats(resp)
	if sr.cfg.Format == "json" {
		summary := sr.buildJSONSummary(resp, usageStats)
		if line, err := marshalCompactJSON(summary); err == nil {
			fmt.Fprintln(sr.sinks.out(), string(line))
		}
		return
	}
	if sr.cfg.Diag || (resp.StreamDiag != nil && resp.StreamDiag.SawHTML) {
		targetW := sr.sinks.errOut()
		if sr.cfg.Diag && sr.cfg.Extract == "" {
			targetW = sr.sinks.out()
		}
		DisplayDiagnosticsReport(targetW, sr.cfg, resp, usageStats, streamErr, sr.st)
	}
}

func (sr *StreamRenderer) buildJSONSummary(resp *client.Response, usageStats *UsageStats) StreamJSONSummary {
	summary := StreamJSONSummary{
		Type:        "summary",
		OK:          resp.StatusCode < 400 && (resp.StreamDiag == nil || (!resp.StreamDiag.SawHTML && resp.StreamDiag.InvalidEvents == 0 && resp.StreamDiag.ErrorEvents == 0)),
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
	if resp.StreamDiag != nil && (sr.cfg.Diag || resp.StreamDiag.InvalidEvents > 0 || resp.StreamDiag.ErrorEvents > 0 || resp.StreamDiag.FinishReason != "" || resp.StreamDiag.LongestStall > 0 || resp.StreamDiag.Termination != "") {
		summary.EmptyEvents = resp.StreamDiag.EmptyEvents
		summary.InvalidEvents = resp.StreamDiag.InvalidEvents
		summary.ErrorEvents = resp.StreamDiag.ErrorEvents
		summary.FinishReason = resp.StreamDiag.FinishReason
		summary.Truncated = client.IsTruncatedFinishReason(resp.StreamDiag.FinishReason)
		summary.LastError = resp.StreamDiag.LastError
		summary.GapP50Ms = resp.StreamDiag.GapP50.Milliseconds()
		summary.GapP95Ms = resp.StreamDiag.GapP95.Milliseconds()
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

// Finish closes any output file, flushes stream scrubbers, populates bounded resp.Body,
// and prints protocol-specific stream timing metrics.
func (sr *StreamRenderer) Finish(resp *client.Response) error {
	sr.populateResponseBody(resp)

	if sr.outFile != nil {
		if err := sr.outFile.Close(); err != nil {
			_ = sr.flushStreamWriters()
			return fmt.Errorf("error closing output file: %w", err)
		}
		sr.outFile = nil
	}
	if err := sr.flushStreamWriters(); err != nil {
		return err
	}

	usageStats := sr.UsageStats(resp)
	outW := sr.sinks.out()
	errW := sr.sinks.errOut()

	if sr.cfg.Silent || sr.cfg.StatusOnly || (sr.cfg.Raw && sr.cfg.Extract == "") {
		return nil
	}

	if sr.cfg.Format == "json" {
		summary := sr.buildJSONSummary(resp, usageStats)
		line, err := marshalCompactJSON(summary)
		if err != nil {
			return err
		}
		fmt.Fprintln(outW, string(line))
		return nil
	}

	if sr.cfg.Extract != "" {
		if sr.printedInline && !sr.lastEndedWithNewline {
			fmt.Fprintln(outW)
		}
		if sr.cfg.Diag {
			DisplayDiagnosticsReport(errW, sr.cfg, resp, usageStats, nil, sr.st)
		} else {
			fmt.Fprintln(errW, FormatStreamMetrics(resp))
		}
		return nil
	}

	if sr.cfg.Diag {
		if sr.printedInline && !sr.lastEndedWithNewline {
			fmt.Fprintln(outW)
		}
		DisplayDiagnosticsReport(outW, sr.cfg, resp, usageStats, nil, sr.st)
		return nil
	}

	if sr.cfg.Quiet {
		return nil
	}

	if sr.printedInline && !sr.lastEndedWithNewline {
		fmt.Fprintln(outW)
	}
	fmt.Fprintln(outW)
	fmt.Fprintln(outW, sr.st.Key.Render(FormatStreamMetrics(resp)))
	fmt.Fprintln(outW)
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
