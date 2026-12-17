package client

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

// StreamMode identifies the wire framing detected or requested for a streamed response.
type StreamMode string

const (
	StreamModeNone   StreamMode = ""
	StreamModeSSE    StreamMode = "sse"
	StreamModeNDJSON StreamMode = "ndjson"
	StreamModeRaw    StreamMode = "raw"
)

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
	if isSingleJSONContentType(ct) {
		// Bounded single JSON payloads (e.g. non-stream fallbacks) stay buffered so --extract / --format json work cleanly.
		return StreamModeNone
	}
	return StreamModeRaw
}

func isSingleJSONContentType(rawCT string) bool {
	if strings.TrimSpace(rawCT) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(rawCT)
	if err != nil {
		mediaType = strings.TrimSpace(strings.Split(rawCT, ";")[0])
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

type byteCounter struct {
	n int64
}

func (bc *byteCounter) Write(p []byte) (int, error) {
	bc.n += int64(len(p))
	return len(p), nil
}

func streamResponseBody(
	ctx context.Context,
	resp *http.Response,
	mode StreamMode,
	start time.Time,
	ttfb time.Duration,
	cb *StreamCallbacks,
) (*Response, error) {
	var rawSink io.Writer
	if cb != nil && cb.OnHeaders != nil {
		var err error
		rawSink, err = cb.OnHeaders(resp.StatusCode, resp.Status, resp.Header, mode, ttfb)
		if err != nil {
			_ = resp.Body.Close()
			return nil, err
		}
	}

	var reader io.Reader = resp.Body
	if !resp.Uncompressed && strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
		gzReader, err := gzip.NewReader(resp.Body)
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

	result := &Response{
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		Headers:    resp.Header,
		TTFB:       ttfb,
		Streamed:   true,
		StreamMode: mode,
	}

	emit := func(ev StreamEvent) error {
		if !result.HasTTFE && (mode == StreamModeSSE || mode == StreamModeNDJSON) {
			result.HasTTFE = true
			result.TTFE = ev.At
		}
		if mode == StreamModeSSE || mode == StreamModeNDJSON {
			result.EventCount++
		}
		if cb != nil && cb.OnEvent != nil {
			emittedToken, err := cb.OnEvent(ev)
			if emittedToken && !result.HasTTFT {
				result.HasTTFT = true
				result.TTFT = ev.At
			}
			if err != nil {
				return err
			}
		}
		return nil
	}

	var streamErr error
	switch mode {
	case StreamModeSSE:
		streamErr = readSSEStream(streamReader, start, emit)
	case StreamModeNDJSON:
		streamErr = readNDJSONStream(streamReader, start, emit)
	default:
		streamErr = readRawStream(streamReader, start, emit)
	}

	_ = resp.Body.Close()
	result.Duration = time.Since(start)
	result.BytesRead = counter.n

	if ctx.Err() != nil {
		result.Interrupted = true
		return result, nil
	}
	if streamErr != nil {
		return nil, streamErr
	}
	return result, nil
}

func readSSEStream(r io.Reader, start time.Time, emit func(StreamEvent) error) error {
	br := bufio.NewReaderSize(r, 16*1024)
	var (
		eventName string
		eventID   string
		dataBuf   bytes.Buffer
		hasData   bool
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
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if fErr := flush(); fErr != nil {
					return fErr
				}
			} else if strings.HasPrefix(line, ":") {
				// SSE comment / keep-alive heartbeat: ignore so TTFE is not triggered prematurely.
			} else {
				field := line
				val := ""
				if colon := strings.IndexByte(line, ':'); colon != -1 {
					field = line[:colon]
					val = line[colon+1:]
					if strings.HasPrefix(val, " ") {
						val = val[1:]
					}
				}
				switch field {
				case "event":
					eventName = val
				case "data":
					if hasData {
						dataBuf.WriteByte('\n')
					}
					dataBuf.WriteString(val)
					hasData = true
				case "id":
					if !strings.ContainsRune(val, '\x00') {
						eventID = val
					}
				}
			}
		}

		if err != nil {
			if err == io.EOF {
				return flush()
			}
			return err
		}
	}
}

func readNDJSONStream(r io.Reader, start time.Time, emit func(StreamEvent) error) error {
	br := bufio.NewReaderSize(r, 16*1024)
	for {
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

func readRawStream(r io.Reader, start time.Time, emit func(StreamEvent) error) error {
	buf := make([]byte, 4096)
	for {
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
