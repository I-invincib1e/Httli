package client

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
)

// StreamMode identifies the wire framing detected or requested for a streamed response.
type StreamMode string

const (
	StreamModeNone   StreamMode = ""
	StreamModeSSE    StreamMode = "sse"
	StreamModeNDJSON StreamMode = "ndjson"
	StreamModeRaw    StreamMode = "raw"
)

// StreamDiagnostics captures stream health, stall gaps, termination mode, and protocol anomalies.
type StreamDiagnostics struct {
	Endpoint      string        `json:"endpoint,omitempty"`
	EmptyEvents   int           `json:"empty_events"`
	InvalidEvents int           `json:"invalid_events"`
	TokenEvents   int           `json:"token_events"`
	ErrorEvents   int           `json:"error_events"`
	FinishReason  string        `json:"finish_reason,omitempty"`
	LastError     string        `json:"last_error,omitempty"`
	GapP50        time.Duration `json:"gap_p50,omitempty"`
	GapP95        time.Duration `json:"gap_p95,omitempty"`
	gaps          []time.Duration
	AltDeltaHint  string        `json:"alt_delta_hint,omitempty"`
	SawDone       bool          `json:"saw_done,omitempty"`
	SawHTML       bool          `json:"saw_html,omitempty"`
	UnframedBody  string        `json:"unframed_body,omitempty"`
	LongestStall  time.Duration `json:"longest_stall"`
	Termination   string        `json:"termination"`
}

// StreamAbortedError preserves partial Response & StreamDiagnostics telemetry when a stream stalls,
// hits disguised HTML, or drops mid-transfer.
type StreamAbortedError struct {
	Resp *Response
	Err  error
}

func (e *StreamAbortedError) Error() string {
	return fmt.Sprintf("error streaming response: %v", e.Err)
}

func (e *StreamAbortedError) Unwrap() error {
	return e.Err
}

// StreamEvent represents one parsed SSE event, NDJSON record, or raw chunk.
type StreamEvent struct {
	Event string
	ID    string
	Data  []byte
	At    time.Duration
}

// StreamCallbacks receives lifecycle hooks when a response is streamed incrementally.
type StreamCallbacks struct {
	// OnHeaders is called as soon as streaming response headers arrive.
	// If it returns a non-nil io.Writer, decoded stream bytes are also written to it.
	OnHeaders func(statusCode int, status string, headers http.Header, mode StreamMode, ttfb time.Duration) (rawSink io.Writer, err error)
	// OnEvent is called for each SSE event, NDJSON line, or raw chunk.
	// Returning emittedToken=true records TTFT on the first non-empty token.
	OnEvent func(ev StreamEvent) (emittedToken bool, err error)
}

func detectStreamMode(headers http.Header, forceStream bool) StreamMode {
	ct := strings.ToLower(headers.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return StreamModeSSE
	}
	if !forceStream {
		return StreamModeNone
	}
	if strings.Contains(ct, "application/x-ndjson") ||
		strings.Contains(ct, "application/jsonl") ||
		strings.Contains(ct, "application/ndjson") ||
		strings.Contains(ct, "application/json-seq") {
		return StreamModeNDJSON
	}
	if isBufferedNonStreamContentType(ct) {
		// Bounded single JSON / HTML payloads stay buffered so --extract / --format json / HTML digest work cleanly.
		return StreamModeNone
	}
	return StreamModeRaw
}

func isBufferedNonStreamContentType(rawCT string) bool {
	mediaType := normalizedMediaType(rawCT)
	if mediaType == "" {
		return false
	}
	return isJSONMediaType(rawCT) ||
		mediaType == "text/html" ||
		mediaType == "application/xhtml+xml"
}

type byteCounter struct {
	n int64
}

func (bc *byteCounter) Write(p []byte) (int, error) {
	bc.n += int64(len(p))
	return len(p), nil
}

type idleTimeoutReader struct {
	inner    io.Reader
	timeout  time.Duration
	onFire   context.CancelFunc
	timedOut *atomic.Bool
	mu       sync.Mutex
	timer    *time.Timer
	stopped  bool
}

func newIdleTimeoutReader(r io.Reader, timeout time.Duration, cancel context.CancelFunc, timedOut *atomic.Bool) *idleTimeoutReader {
	ir := &idleTimeoutReader{
		inner:    r,
		timeout:  timeout,
		onFire:   cancel,
		timedOut: timedOut,
	}
	ir.timer = time.AfterFunc(timeout, func() {
		ir.mu.Lock()
		stopped := ir.stopped
		ir.mu.Unlock()
		if stopped {
			return
		}
		timedOut.Store(true)
		cancel()
	})
	return ir
}

func (ir *idleTimeoutReader) reset() {
	ir.mu.Lock()
	defer ir.mu.Unlock()
	if !ir.stopped && ir.timer != nil {
		ir.timer.Reset(ir.timeout)
	}
}

func (ir *idleTimeoutReader) stop() {
	ir.mu.Lock()
	defer ir.mu.Unlock()
	ir.stopped = true
	if ir.timer != nil {
		ir.timer.Stop()
	}
}

func (ir *idleTimeoutReader) Read(p []byte) (int, error) {
	n, err := ir.inner.Read(p)
	if n > 0 {
		ir.reset()
	}
	return n, err
}

func streamResponseBody(
	ctx context.Context,
	cancel context.CancelFunc,
	resp *http.Response,
	mode StreamMode,
	totalTimeout time.Duration,
	idleTimeout time.Duration,
	targetURL string,
	start time.Time,
	ttfb time.Duration,
	hasConn bool,
	connDur time.Duration,
	reusedConn bool,
	cb *StreamCallbacks,
	scrubber domain.SecretScrubber,
) (*Response, error) {
	defer func() {
		_ = resp.Body.Close()
	}()

	var rawSink io.Writer
	if cb != nil && cb.OnHeaders != nil {
		var err error
		rawSink, err = cb.OnHeaders(resp.StatusCode, resp.Status, resp.Header, mode, ttfb)
		if err != nil {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("error streaming response: %w", config.SanitizeError(err))
		}
	}

	var idleTimedOut atomic.Bool
	var bodyReader io.Reader = resp.Body
	var idleReader *idleTimeoutReader
	if idleTimeout > 0 && cancel != nil {
		idleReader = newIdleTimeoutReader(resp.Body, idleTimeout, cancel, &idleTimedOut)
		defer idleReader.stop()
		bodyReader = idleReader
	}

	stopBodyWatcher := closeBodyOnContextDone(ctx, resp.Body)
	defer stopBodyWatcher()

	var reader io.Reader = bodyReader
	if !resp.Uncompressed && strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
		gzReader, err := gzip.NewReader(bodyReader)
		if err == nil {
			defer gzReader.Close()
			reader = gzReader
		}
	}

	counter := &byteCounter{}
	var teeWriters []io.Writer
	teeWriters = append(teeWriters, counter)
	if rawSink != nil {
		teeWriters = append(teeWriters, rawSink)
	}
	streamReader := io.TeeReader(reader, io.MultiWriter(teeWriters...))

	diag := &StreamDiagnostics{
		Endpoint: config.MaskURLForDisplay(targetURL),
	}
	result := &Response{
		StatusCode:     resp.StatusCode,
		Status:         resp.Status,
		Headers:        resp.Header,
		ConnectTime:    connDur,
		HasConnectTime: hasConn,
		ReusedConn:     reusedConn,
		TTFB:           ttfb,
		Streamed:       true,
		StreamMode:     mode,
		StreamDiag:     diag,
	}

	prevActivityAt := ttfb
	emit := func(ev StreamEvent) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if gap := ev.At - prevActivityAt; gap >= 0 {
			if gap > diag.LongestStall {
				diag.LongestStall = gap
			}
			if len(diag.gaps) < 100000 {
				diag.gaps = append(diag.gaps, gap)
			}
		}
		prevActivityAt = ev.At

		if !result.HasTTFE && (mode == StreamModeSSE || mode == StreamModeNDJSON) {
			result.HasTTFE = true
			result.TTFE = ev.At
		}
		if mode == StreamModeSSE || mode == StreamModeNDJSON {
			result.EventCount++
			trimmed := bytes.TrimSpace(ev.Data)
			isDone := string(trimmed) == "[DONE]"
			expectsJSON := mode == StreamModeNDJSON || bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("["))
			switch {
			case len(trimmed) == 0:
				diag.EmptyEvents++
			case isDone:
				diag.SawDone = true
			case expectsJSON && !json.Valid(trimmed):
				diag.InvalidEvents++
			}
			// An explicit SSE error is authoritative even without a JSON object.
			if ev.Event == "error" || (expectsJSON && !isDone && len(trimmed) > 0) {
				observeStreamSemantics(diag, ev.Event, trimmed)
			}
		}

		if cb != nil && cb.OnEvent != nil {
			emittedToken, err := cb.OnEvent(ev)
			if emittedToken {
				diag.TokenEvents++
				if !result.HasTTFT {
					result.HasTTFT = true
					result.TTFT = ev.At
				}
			}
			if err != nil {
				return err
			}
		}
		return nil
	}

	var (
		streamErr error
		unframed  string
	)
	switch mode {
	case StreamModeSSE:
		unframed, streamErr = readSSEStream(ctx, streamReader, start, emit)
	case StreamModeNDJSON:
		streamErr = readNDJSONStream(ctx, streamReader, start, emit)
	default:
		streamErr = readRawStream(ctx, streamReader, start, emit)
	}

	stopBodyWatcher()
	_ = resp.Body.Close()
	if idleReader != nil {
		idleReader.stop()
	}
	result.Duration = time.Since(start)
	result.BytesRead = counter.n
	// Scrub complete values before truncation, including on aborted streams.
	if scrubber != nil {
		diag.LastError = scrubber.ScrubString(diag.LastError)
		diag.FinishReason = scrubber.ScrubString(diag.FinishReason)
	}
	diag.LastError = capStreamError(diag.LastError)
	if tailGap := result.Duration - prevActivityAt; tailGap > diag.LongestStall {
		diag.LongestStall = tailGap
	}

	if streamErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			if totalTimeout > 0 {
				diag.Termination = fmt.Sprintf("request timeout (%s)", totalTimeout)
				return nil, &StreamAbortedError{
					Resp: result,
					Err:  fmt.Errorf("request timeout after %s: %w", totalTimeout, ctx.Err()),
				}
			}
			diag.Termination = "request timeout"
			return nil, &StreamAbortedError{
				Resp: result,
				Err:  fmt.Errorf("request timeout: %w", ctx.Err()),
			}
		}

		if idleTimedOut.Load() {
			diag.Termination = fmt.Sprintf("idle stall timeout (%s)", idleTimeout)
			return nil, &StreamAbortedError{
				Resp: result,
				Err:  fmt.Errorf("stream stalled: no data received within %s", idleTimeout),
			}
		}

		if ctx.Err() != nil {
			result.Interrupted = true
			diag.Termination = "interrupted (SIGINT)"
			return result, nil
		}

		diag.Termination = fmt.Sprintf("aborted (%v)", config.SanitizeError(streamErr))
		return nil, &StreamAbortedError{
			Resp: result,
			Err:  config.SanitizeError(streamErr),
		}
	}

	// Detect HTML or unframed error responses masquerading under HTTP 200 text/event-stream
	if mode == StreamModeSSE && result.EventCount == 0 && strings.TrimSpace(unframed) != "" {
		diag.UnframedBody = strings.TrimSpace(unframed)
		diag.InvalidEvents++
		lowerUnframed := strings.ToLower(diag.UnframedBody)
		if strings.Contains(lowerUnframed, "<html") || strings.Contains(lowerUnframed, "<!doctype html") {
			diag.SawHTML = true
			diag.Termination = "HTML response (not SSE)"
			return nil, &StreamAbortedError{
				Resp: result,
				Err:  fmt.Errorf("server returned HTML instead of SSE events"),
			}
		}
		diag.Termination = "unframed response (not SSE)"
		return nil, &StreamAbortedError{
			Resp: result,
			Err:  fmt.Errorf("server returned non-SSE payload on text/event-stream response"),
		}
	}

	diag.GapP50, diag.GapP95 = gapPercentiles(diag.gaps)
	diag.gaps = nil
	switch {
	case diag.ErrorEvents > 0:
		diag.Termination = "error event"
	case diag.SawDone:
		diag.Termination = "[DONE]"
	case mode == StreamModeRaw:
		diag.Termination = "EOF"
	case result.EventCount == 0:
		diag.Termination = "EOF (0 events)"
	default:
		diag.Termination = "EOF"
	}

	return result, nil
}

func readSSEStream(ctx context.Context, r io.Reader, start time.Time, emit func(StreamEvent) error) (string, error) {
	br := bufio.NewReaderSize(r, 16*1024)
	var (
		eventName   string
		eventID     string
		dataBuf     bytes.Buffer
		hasData     bool
		unframedBuf bytes.Buffer
	)

	flush := func() error {
		if !hasData && eventName == "" {
			return nil
		}
		evType := eventName
		if evType == "" {
			evType = "message"
		}
		ev := StreamEvent{
			Event: evType,
			ID:    eventID,
			Data:  append([]byte(nil), dataBuf.Bytes()...),
			At:    time.Since(start),
		}
		eventName = ""
		dataBuf.Reset()
		hasData = false
		return emit(ev)
	}

	for {
		if err := ctx.Err(); err != nil {
			return unframedBuf.String(), err
		}
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if fErr := flush(); fErr != nil {
					return unframedBuf.String(), fErr
				}
			} else if strings.HasPrefix(line, ":") {
				// SSE comment / keep-alive heartbeat: ignore so TTFE is not triggered prematurely.
			} else {
				field := line
				val := ""
				hasColon := false
				if colon := strings.IndexByte(line, ':'); colon != -1 {
					hasColon = true
					field = line[:colon]
					val = line[colon+1:]
					val = strings.TrimPrefix(val, " ")
				}
				switch {
				case hasColon && field == "event":
					eventName = val
				case hasColon && field == "data":
					if hasData {
						dataBuf.WriteByte('\n')
					}
					dataBuf.WriteString(val)
					hasData = true
				case hasColon && field == "id":
					if !strings.ContainsRune(val, '\x00') {
						eventID = val
					}
				case hasColon && field == "retry":
					// Known SSE reconnect directive; ignore safely
				default:
					if unframedBuf.Len() < 4096 {
						if unframedBuf.Len() > 0 {
							unframedBuf.WriteByte('\n')
						}
						unframedBuf.WriteString(line)
					}
				}
			}
		}

		if err != nil {
			if err == io.EOF {
				return unframedBuf.String(), flush()
			}
			return unframedBuf.String(), err
		}
	}
}

func readNDJSONStream(ctx context.Context, r io.Reader, start time.Time, emit func(StreamEvent) error) error {
	br := bufio.NewReaderSize(r, 16*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace([]byte(line))
			if len(trimmed) > 0 {
				if eErr := emit(StreamEvent{
					Data: append([]byte(nil), trimmed...),
					At:   time.Since(start),
				}); eErr != nil {
					return eErr
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func readRawStream(ctx context.Context, r io.Reader, start time.Time, emit func(StreamEvent) error) error {
	buf := make([]byte, 4096)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := r.Read(buf)
		if n > 0 {
			if eErr := emit(StreamEvent{
				Data: append([]byte(nil), buf[:n]...),
				At:   time.Since(start),
			}); eErr != nil {
				return eErr
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// observeStreamSemantics extracts finish/stop reason and mid-stream error
// frames from one JSON stream event (OpenAI, Anthropic, Gemini shapes).
func observeStreamSemantics(diag *StreamDiagnostics, eventName string, data []byte) {
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		if eventName == "error" {
			diag.ErrorEvents++
			diag.LastError = "error event"
			if len(data) > 0 && string(data) != "[DONE]" {
				diag.LastError = string(data)
			}
		}
		return
	}
	if fr := finishReasonOf(root); fr != "" {
		diag.FinishReason = fr
	}
	if msg, isErr := streamErrorOf(eventName, root); isErr {
		diag.ErrorEvents++
		diag.LastError = msg
	}
}

// IsTruncatedFinishReason reports whether finish_reason or stop_reason indicates output truncation.
func IsTruncatedFinishReason(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "length", "max_tokens", "max_output_tokens", "model_context_window_exceeded", "token_limit":
		return true
	default:
		return false
	}
}

func finishReasonOf(root map[string]interface{}) string {
	for _, key := range []string{"finish_reason", "stop_reason", "finishReason"} {
		if v, ok := root[key].(string); ok && v != "" {
			return v
		}
	}
	if inc, ok := root["incomplete_details"].(map[string]interface{}); ok {
		if r, ok := inc["reason"].(string); ok && r != "" {
			return r
		}
	}
	for _, key := range []string{"choices", "candidates"} {
		if arr, ok := root[key].([]interface{}); ok {
			for _, item := range arr {
				if m, ok := item.(map[string]interface{}); ok {
					if fr := finishReasonOf(m); fr != "" {
						return fr
					}
				}
			}
		}
	}
	for _, nested := range []string{"delta", "response"} {
		if sub, ok := root[nested].(map[string]interface{}); ok {
			if fr := finishReasonOf(sub); fr != "" {
				return fr
			}
		}
	}
	return ""
}

func streamErrorOf(eventName string, root map[string]interface{}) (string, bool) {
	typ, _ := root["type"].(string)
	explicit := eventName == "error" || typ == "error"
	value := root["error"]
	if !explicit && !hasStreamErrorValue(value) {
		return "", false
	}
	if msg := errorMessage(value); strings.TrimSpace(msg) != "" {
		return msg, true
	}
	if explicit {
		return "error event", true
	}
	return "error frame", true
}

// Some APIs include an empty error field on successful frames.
func hasStreamErrorValue(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case float64:
		return v != 0
	case string:
		return strings.TrimSpace(v) != ""
	case map[string]any:
		return len(v) > 0
	case []any:
		return len(v) > 0
	default:
		return false
	}
}

func errorMessage(v interface{}) string {
	switch e := v.(type) {
	case string:
		return e
	case map[string]interface{}:
		for _, key := range []string{"message", "type", "code"} {
			if s, ok := e[key].(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// capStreamError bounds and scrubs an upstream error message for diagnostics.
func capStreamError(msg string) string {
	msg = strings.TrimSpace(config.MaskBodyForDisplay(msg, nil))
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	return msg
}

func gapPercentiles(gaps []time.Duration) (p50, p95 time.Duration) {
	if len(gaps) == 0 {
		return 0, 0
	}
	sorted := append([]time.Duration(nil), gaps...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	pick := func(q float64) time.Duration {
		idx := int(q * float64(len(sorted)-1))
		return sorted[idx]
	}
	return pick(0.50), pick(0.95)
}
