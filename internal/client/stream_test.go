package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExecuteRequestWithStream_SSE_DistinctTTFB_TTFE_TTFT(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)

		// 1. Heartbeat comment right away (triggers TTFB, must NOT trigger TTFE or TTFT)
		_, _ = w.Write([]byte(": keep-alive\n\n"))
		if flusher != nil {
			flusher.Flush()
		}

		// 2. First real SSE event (metadata-only, no content token -> triggers TTFE only)
		time.Sleep(60 * time.Millisecond)
		_, _ = w.Write([]byte("event: message_start\ndata: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n"))
		if flusher != nil {
			flusher.Flush()
		}

		// 3. First token event (triggers TTFT)
		time.Sleep(60 * time.Millisecond)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n"))
		if flusher != nil {
			flusher.Flush()
		}

		// 4. Second token + [DONE]
		time.Sleep(30 * time.Millisecond)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\" world\"}}]}\n\ndata: [DONE]\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	var events []StreamEvent
	cb := &StreamCallbacks{
		OnEvent: func(ev StreamEvent) (bool, error) {
			events = append(events, ev)
			return strings.Contains(string(ev.Data), `"content"`), nil
		},
	}

	resp, err := ExecuteRequestWithStream(context.Background(), cfg, cb)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.Streamed || resp.StreamMode != StreamModeSSE {
		t.Fatalf("expected Streamed=true StreamMode=sse, got %v %v", resp.Streamed, resp.StreamMode)
	}
	if !resp.HasTTFE || !resp.HasTTFT {
		t.Fatalf("expected HasTTFE=true and HasTTFT=true, got HasTTFE=%v HasTTFT=%v", resp.HasTTFE, resp.HasTTFT)
	}
	if resp.EventCount != 4 {
		t.Errorf("expected 4 SSE events (comment ignored), got %d", resp.EventCount)
	}
	if resp.TTFB >= resp.TTFE {
		t.Errorf("expected TTFB (%v) < TTFE (%v)", resp.TTFB, resp.TTFE)
	}
	if resp.TTFE >= resp.TTFT {
		t.Errorf("expected TTFE (%v) < TTFT (%v)", resp.TTFE, resp.TTFT)
	}
	if resp.TTFT > resp.Duration {
		t.Errorf("expected TTFT (%v) <= Duration (%v)", resp.TTFT, resp.Duration)
	}
}

func TestExecuteRequestWithStream_SSE_WithoutTokenExtraction_HasNoTTFT(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"status\":\"ok\"}\n\n"))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cb := &StreamCallbacks{
		OnEvent: func(ev StreamEvent) (bool, error) {
			return false, nil
		},
	}

	resp, err := ExecuteRequestWithStream(context.Background(), cfg, cb)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.HasTTFE {
		t.Error("expected HasTTFE=true for SSE stream")
	}
	if resp.HasTTFT || resp.TTFT != 0 {
		t.Errorf("expected HasTTFT=false when no tokens extracted, got HasTTFT=%v TTFT=%v", resp.HasTTFT, resp.TTFT)
	}
}

func TestExecuteRequestWithStream_RawStream_HasTTFBOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("chunk-one "))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(20 * time.Millisecond)
		_, _ = w.Write([]byte("chunk-two"))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Stream = true
	var got strings.Builder
	cb := &StreamCallbacks{
		OnEvent: func(ev StreamEvent) (bool, error) {
			got.Write(ev.Data)
			return false, nil
		},
	}

	resp, err := ExecuteRequestWithStream(context.Background(), cfg, cb)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StreamMode != StreamModeRaw {
		t.Errorf("expected StreamModeRaw, got %v", resp.StreamMode)
	}
	if resp.HasTTFE || resp.HasTTFT {
		t.Errorf("raw unframed stream must not claim TTFE (%v) or TTFT (%v)", resp.HasTTFE, resp.HasTTFT)
	}
	if got.String() != "chunk-one chunk-two" {
		t.Errorf("got streamed body %q", got.String())
	}
}

func TestExecuteRequestWithStream_NDJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte("{\"n\":1}\n\n{\"n\":2}\n"))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Stream = true
	cb := &StreamCallbacks{}

	resp, err := ExecuteRequestWithStream(context.Background(), cfg, cb)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StreamMode != StreamModeNDJSON {
		t.Errorf("expected StreamModeNDJSON, got %v", resp.StreamMode)
	}
	if !resp.HasTTFE || resp.EventCount != 2 {
		t.Errorf("expected HasTTFE=true and EventCount=2, got %v %d", resp.HasTTFE, resp.EventCount)
	}
}

func TestExecuteRequestWithStream_401FallsBackToBuffered(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"invalid api key"}`))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Stream = true
	cb := &StreamCallbacks{}

	resp, err := ExecuteRequestWithStream(context.Background(), cfg, cb)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Streamed {
		t.Fatal("expected HTTP 401 error response not to enter stream mode")
	}
	if resp.StatusCode != 401 || string(resp.Body) != `{"error":"invalid api key"}` {
		t.Errorf("unexpected error response: %d %q", resp.StatusCode, resp.Body)
	}
}

func TestExecuteRequestWithStream_ActiveStreamNotAbortedByHeaderTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(80 * time.Millisecond)
		_, _ = w.Write([]byte("data: {\"ok\":1}\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(80 * time.Millisecond)
		_, _ = w.Write([]byte("data: {\"ok\":2}\n\n"))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Stream = true
	cfg.Timeout = 100 * time.Millisecond // shorter than total 160ms stream, longer than header TTFB

	resp, err := ExecuteRequestWithStream(context.Background(), cfg, &StreamCallbacks{})
	if err != nil {
		t.Fatalf("active stream unexpectedly failed: %v", err)
	}
	if resp.EventCount != 2 {
		t.Errorf("expected both events despite total stream duration exceeding ResponseHeaderTimeout, got %d", resp.EventCount)
	}
}

func TestExecuteRequestWithStream_SingleJSONStaysBuffered(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"buffered"}}]}`))
	}))
	defer srv.Close()

	cfg := makeConfig(srv.URL)
	cfg.Stream = true

	resp, err := ExecuteRequestWithStream(context.Background(), cfg, &StreamCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Streamed {
		t.Fatal("expected single application/json response to stay buffered")
	}
	if !strings.Contains(string(resp.Body), `"buffered"`) {
		t.Errorf("unexpected body: %q", resp.Body)
	}
}

func TestExecuteRequestWithStream_IdleTimeoutStallAndHTMLDisguise(t *testing.T) {
	// 1. Stalled stream aborts on --idle-timeout while preserving partial diagnostics
	stalledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("data: {\"delta\":\"first\"}\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(600 * time.Millisecond)
	}))
	defer stalledSrv.Close()

	cfg := makeConfig(stalledSrv.URL)
	cfg.Stream = true
	cfg.IdleTimeout = 100 * time.Millisecond

	_, err := ExecuteRequestWithStream(context.Background(), cfg, &StreamCallbacks{})
	if err == nil {
		t.Fatal("expected idle timeout error on stalled stream")
	}
	var aborted *StreamAbortedError
	if !errors.As(err, &aborted) || aborted.Resp == nil || aborted.Resp.StreamDiag == nil {
		t.Fatalf("expected StreamAbortedError with partial diagnostics, got: %T %v", err, err)
	}
	if aborted.Resp.EventCount != 1 || !strings.Contains(aborted.Resp.StreamDiag.Termination, "idle stall timeout") {
		t.Errorf("unexpected stall diagnostics: events=%d term=%q", aborted.Resp.EventCount, aborted.Resp.StreamDiag.Termination)
	}

	// 2. HTML error page masquerading behind HTTP 200 text/event-stream
	htmlSSESrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<!doctype html><html><head><title>502 Bad Gateway</title></head><body>origin down</body></html>"))
	}))
	defer htmlSSESrv.Close()

	htmlCfg := makeConfig(htmlSSESrv.URL)
	_, err = ExecuteRequestWithStream(context.Background(), htmlCfg, &StreamCallbacks{})
	if err == nil {
		t.Fatal("expected error for HTML disguised under text/event-stream")
	}
	aborted = nil
	if !errors.As(err, &aborted) || aborted.Resp == nil || aborted.Resp.StreamDiag == nil || !aborted.Resp.StreamDiag.SawHTML {
		t.Fatalf("expected SawHTML=true in StreamAbortedError, got %+v", err)
	}
}
