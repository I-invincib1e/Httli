package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
)

// Response holds the HTTP response data and protocol-specific timing metrics.
type Response struct {
	StatusCode     int
	Status         string
	Headers        http.Header
	Body           []byte
	Duration       time.Duration
	ConnectTime    time.Duration
	HasConnectTime bool
	ReusedConn     bool
	TTFB           time.Duration
	TTFE           time.Duration
	HasTTFE        bool
	TTFT           time.Duration
	HasTTFT        bool
	Streamed       bool
	StreamMode     StreamMode
	EventCount     int
	BytesRead      int64
	Interrupted    bool
	StreamDiag     *StreamDiagnostics
}

// buildHeaders clones cfg.Headers and adds authentication headers without mutating cfg.Headers.
func buildHeaders(cfg *config.Config) (map[string]string, error) {
	headers := make(map[string]string, len(cfg.Headers)+1)
	for k, v := range cfg.Headers {
		headers[k] = v
	}

	if cfg.BearerToken != "" {
		headers["Authorization"] = "Bearer " + cfg.BearerToken
	} else if cfg.BasicAuth != "" {
		parts := strings.SplitN(cfg.BasicAuth, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("basic auth format should be 'user:pass'")
		}
		auth := base64.StdEncoding.EncodeToString([]byte(cfg.BasicAuth))
		headers["Authorization"] = "Basic " + auth
	}
	return headers, nil
}

const (
	// maxBackoffDelay caps exponential backoff at 30 seconds
	maxBackoffDelay = 30 * time.Second
	// maxRetryAfter caps server Retry-After sleeps at 60 seconds
	maxRetryAfter = 60 * time.Second
)

// normalizeRuntimeURL adds http:// if the user passed host:port/path without a URL scheme.
func normalizeRuntimeURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.Contains(trimmed, "://") || strings.HasPrefix(trimmed, "{{") {
		return rawURL
	}
	return "http://" + trimmed
}

// ExecuteRequest executes an HTTP request based on the provided config (buffered).
// On 5xx responses, the body is always read. After exhausting retries on 5xx,
// the last response is returned (not an error), so callers can inspect the body.
func ExecuteRequest(cfg *config.Config) (*Response, error) {
	return ExecuteRequestWithStream(context.Background(), cfg, nil)
}

// ExecuteRequestWithStream executes an HTTP request and streams incrementally when cb != nil
// and either cfg.Stream is enabled or the server responds with text/event-stream (status < 400).
func ExecuteRequestWithStream(ctx context.Context, cfg *config.Config, cb *StreamCallbacks) (*Response, error) {
	targetURL := normalizeRuntimeURL(cfg.URL)
	if err := config.CheckRequestPolicy(cfg, targetURL); err != nil {
		return nil, err
	}

	reqHeaders, err := buildHeaders(cfg)
	if err != nil {
		return nil, err
	}

	var transport http.RoundTripper
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := dt.Clone()
		if cfg.Timeout > 0 {
			tr.ResponseHeaderTimeout = cfg.Timeout
		}
		transport = tr
	}
	httpClient := &http.Client{Transport: transport}
	allowedHosts := config.EffectiveAllowedHosts(cfg)
	if !cfg.FollowRedirects {
		httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else if allowedHosts != "" {
		httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return config.CheckHostAllowed(req.URL.Host, allowedHosts)
		}
	}

	// JSON validation
	isJsonContent := false
	for k, v := range reqHeaders {
		if strings.ToLower(k) == "content-type" && strings.Contains(strings.ToLower(v), "application/json") {
			isJsonContent = true
			break
		}
	}

	trimmedBody := strings.TrimSpace(cfg.Body)
	if trimmedBody != "" && (isJsonContent || strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[")) {
		if !json.Valid([]byte(trimmedBody)) {
			return nil, fmt.Errorf("invalid JSON body provided")
		}
	}

	retries := cfg.Retry
	if retries < 0 {
		retries = 0
	}
	baseDelay := time.Duration(cfg.RetryDelay) * time.Second

	var lastResp *Response
	var lastErr error

	for i := 0; i <= retries; i++ {
		var bodyReader io.Reader
		if cfg.Body != "" {
			bodyReader = strings.NewReader(cfg.Body)
		}

		attemptCtx, cancelAttempt := context.WithCancel(ctx)
		req, err := http.NewRequestWithContext(attemptCtx, cfg.Method, targetURL, bodyReader)
		if err != nil {
			cancelAttempt()
			return nil, fmt.Errorf("error creating request: %w", config.SanitizeError(err))
		}

		for k, v := range reqHeaders {
			req.Header.Set(k, v)
		}

		if cfg.Body != "" && req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}

		var ttfbNs atomic.Int64
		ttfbNs.Store(-1)
		var getConnNs atomic.Int64
		getConnNs.Store(-1)
		var connNs atomic.Int64
		connNs.Store(-1)
		var reusedConn atomic.Bool
		var start time.Time

		trace := &httptrace.ClientTrace{
			GetConn: func(hostPort string) {
				getConnNs.CompareAndSwap(-1, time.Since(start).Nanoseconds())
			},
			GotConn: func(info httptrace.GotConnInfo) {
				if info.Reused {
					reusedConn.Store(true)
					return
				}
				if gc := getConnNs.Load(); gc >= 0 && connNs.Load() < 0 {
					elapsed := time.Since(start).Nanoseconds() - gc
					if elapsed < 0 {
						elapsed = 0
					}
					connNs.CompareAndSwap(-1, elapsed)
				}
			},
			GotFirstResponseByte: func() {
				ttfbNs.CompareAndSwap(-1, time.Since(start).Nanoseconds())
			},
		}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

		start = time.Now()
		resp, err := httpClient.Do(req)
		headersAt := time.Since(start)

		if err != nil {
			cancelAttempt()
			// Network error — sanitize URL credentials before logging or returning
			lastErr = config.SanitizeError(err)
			if ctx.Err() != nil {
				return nil, lastErr
			}
			if i < retries {
				delay := calcDelay(baseDelay, i, cfg.RetryBackoff)
				if cfg.Verbose {
					fmt.Fprintf(os.Stderr, "  ↻ Retry %d/%d in %s (network error: %v)\n", i+1, retries, delay, lastErr)
				}
				if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
					return nil, config.SanitizeError(sleepErr)
				}
			}
			continue
		}

		ttfb := headersAt
		if ns := ttfbNs.Load(); ns >= 0 {
			ttfb = time.Duration(ns)
		}
		hasConn := false
		var connDur time.Duration
		if ns := connNs.Load(); ns >= 0 {
			hasConn = true
			connDur = time.Duration(ns)
		}
		isReused := reusedConn.Load()

		if cb != nil && resp.StatusCode < 400 {
			if mode := detectStreamMode(resp.Header, cfg.Stream); mode != StreamModeNone {
				streamResp, streamErr := streamResponseBody(attemptCtx, cancelAttempt, resp, mode, cfg.IdleTimeout, targetURL, start, ttfb, hasConn, connDur, isReused, cb)
				cancelAttempt()
				if streamResp != nil && streamResp.TTFB > streamResp.Duration {
					streamResp.TTFB = streamResp.Duration
				}
				if streamErr != nil {
					return nil, streamErr
				}
				return streamResp, nil
			}
		}

		// Buffered read: enforce remaining request timeout over the full body transfer.
		var bodyTimer *time.Timer
		if cfg.Timeout > 0 {
			remaining := cfg.Timeout - headersAt
			if remaining <= 0 {
				cancelAttempt()
			} else {
				bodyTimer = time.AfterFunc(remaining, cancelAttempt)
			}
		}

		// Always read the full body (even on 5xx) before measuring total duration
		bodyBytes, errRead := io.ReadAll(resp.Body)
		resp.Body.Close() // immediate close, not deferred in loop
		if bodyTimer != nil {
			bodyTimer.Stop()
		}
		cancelAttempt()
		duration := time.Since(start)

		if errRead != nil {
			return nil, fmt.Errorf("error reading response body: %w", config.SanitizeError(errRead))
		}

		if len(bodyBytes) > 0 && !resp.Uncompressed && strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
			if gzReader, gzErr := gzip.NewReader(bytes.NewReader(bodyBytes)); gzErr == nil {
				if decoded, readErr := io.ReadAll(gzReader); readErr == nil {
					bodyBytes = decoded
				}
				_ = gzReader.Close()
			}
		}

		if ttfb > duration {
			ttfb = duration
		}

		thisResp := &Response{
			StatusCode:     resp.StatusCode,
			Status:         resp.Status,
			Headers:        resp.Header,
			Body:           bodyBytes,
			Duration:       duration,
			ConnectTime:    connDur,
			HasConnectTime: hasConn,
			ReusedConn:     isReused,
			TTFB:           ttfb,
			BytesRead:      int64(len(bodyBytes)),
		}

		shouldRetry := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		if !shouldRetry {
			return thisResp, nil
		}

		// Retryable status (5xx or 429): save as lastResp and retry if attempts remain
		lastResp = thisResp
		lastErr = nil // we have a real response, not a network error

		if i < retries {
			delay := calcDelay(baseDelay, i, cfg.RetryBackoff)
			source := fmt.Sprintf("HTTP %d", resp.StatusCode)
			if resp.StatusCode == http.StatusTooManyRequests {
				if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
					delay = ra
					source = "HTTP 429 Retry-After"
				}
			}
			if cfg.Verbose {
				fmt.Fprintf(os.Stderr, "  ↻ Retry %d/%d in %s (%s)\n", i+1, retries, delay, source)
			}
			if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
				return nil, config.SanitizeError(sleepErr)
			}
		}
	}

	// Exhausted retries
	if lastResp != nil {
		// Return the actual 5xx response so callers can inspect body/status
		return lastResp, nil
	}

	// Pure network failure (no response ever received)
	return nil, fmt.Errorf("request failed after %d retries: %v", retries, lastErr)
}

// calcDelay calculates the delay for a given retry attempt.
// With backoff enabled: delay * 2^attempt, capped at maxBackoffDelay.
// Without backoff: fixed delay.
func calcDelay(baseDelay time.Duration, attempt int, backoff bool) time.Duration {
	if !backoff {
		return baseDelay
	}
	delay := baseDelay
	for i := 0; i < attempt; i++ {
		delay *= 2
		if delay > maxBackoffDelay {
			return maxBackoffDelay
		}
	}
	return delay
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// parseRetryAfter parses HTTP Retry-After header values (delay-seconds or HTTP-date).
func parseRetryAfter(headerVal string, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(headerVal)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		return d, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		return d, true
	}
	return 0, false
}
