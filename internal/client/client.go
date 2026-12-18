package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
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
	return executeRequestWithTransport(ctx, cfg, cb, http.DefaultTransport)
}

func executeRequestWithTransport(ctx context.Context, cfg *config.Config, cb *StreamCallbacks, baseTransport http.RoundTripper) (*Response, error) {
	targetURL := normalizeRuntimeURL(cfg.URL)
	if err := config.CheckRequestPolicy(cfg, targetURL); err != nil {
		return nil, err
	}

	reqHeaders, err := buildHeaders(cfg)
	if err != nil {
		return nil, err
	}

	transport := baseTransport
	if transport == nil {
		transport = http.DefaultTransport
	}
	if dt, ok := transport.(*http.Transport); ok {
		tr := dt.Clone()
		if cfg.Timeout > 0 {
			tr.ResponseHeaderTimeout = cfg.Timeout
		}
		if err := applyTLSConfig(tr, cfg); err != nil {
			return nil, err
		}
		transport = tr
	} else if cfg.Insecure || strings.TrimSpace(cfg.CACert) != "" {
		return nil, fmt.Errorf("custom TLS settings (-k/--insecure, --cacert) require an *http.Transport")
	}
	allowedHosts := config.EffectiveAllowedHosts(cfg)
	httpClient := &http.Client{
		Transport:     transport,
		CheckRedirect: buildCheckRedirect(cfg, allowedHosts),
	}

	// Validate JSON according to effective Content-Type while allowing non-JSON text payloads
	// starting with '{' or '['.
	contentType := ""
	hasExplicitContentType := false
	for k, v := range reqHeaders {
		if strings.EqualFold(strings.TrimSpace(k), "content-type") {
			contentType = v
			hasExplicitContentType = strings.TrimSpace(v) != ""
			break
		}
	}

	trimmedBody := strings.TrimSpace(cfg.Body)
	shouldValidateJSON := false
	if trimmedBody != "" {
		if hasExplicitContentType {
			shouldValidateJSON = isJSONMediaType(contentType)
		} else if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
			shouldValidateJSON = true
		}
	}
	if shouldValidateJSON && !json.Valid([]byte(trimmedBody)) {
		return nil, fmt.Errorf("invalid JSON body provided")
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

		var attemptCtx context.Context
		var cancelAttempt context.CancelFunc
		if cfg.Timeout > 0 {
			attemptCtx, cancelAttempt = context.WithTimeout(ctx, cfg.Timeout)
		} else {
			attemptCtx, cancelAttempt = context.WithCancel(ctx)
		}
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
			// Network or policy error — sanitize URL credentials before logging or returning
			lastErr = config.SanitizeError(err)
			var policyErr *config.PolicyError
			if errors.As(err, &policyErr) {
				return nil, lastErr
			}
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
				streamResp, streamErr := streamResponseBody(attemptCtx, cancelAttempt, resp, mode, cfg.Timeout, cfg.IdleTimeout, targetURL, start, ttfb, hasConn, connDur, isReused, cb)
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

		// Buffered read: enforce attemptCtx request timeout over the full body transfer.
		stopBodyWatcher := closeBodyOnContextDone(attemptCtx, resp.Body)
		bodyBytes, errRead := io.ReadAll(resp.Body)
		stopBodyWatcher()
		resp.Body.Close() // immediate close, not deferred in loop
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
	if retries == 0 {
		return nil, lastErr
	}
	if retries == 1 {
		return nil, fmt.Errorf("request failed after 1 retry: %v", lastErr)
	}
	return nil, fmt.Errorf("request failed after %d retries: %v", retries, lastErr)
}

func normalizedMediaType(rawCT string) string {
	if strings.TrimSpace(rawCT) == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(rawCT)
	if err != nil {
		mediaType = strings.TrimSpace(strings.Split(rawCT, ";")[0])
	}
	return strings.ToLower(strings.TrimSpace(mediaType))
}

func isJSONMediaType(rawCT string) bool {
	mt := normalizedMediaType(rawCT)
	return mt == "application/json" || mt == "text/json" || strings.HasSuffix(mt, "+json")
}

func closeBodyOnContextDone(ctx context.Context, body io.Closer) func() {
	done := make(chan struct{})
	finished := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(finished)
		select {
		case <-ctx.Done():
			_ = body.Close()
		case <-done:
		}
	}()
	return func() {
		once.Do(func() {
			close(done)
		})
		<-finished
	}
}

func buildCheckRedirect(cfg *config.Config, allowedHosts string) func(req *http.Request, via []*http.Request) error {
	if !cfg.FollowRedirects {
		return func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if allowedHosts != "" {
			if err := config.CheckHostAllowed(req.URL.Host, allowedHosts); err != nil {
				return err
			}
		}
		if shouldStripRedirectCredentials(via, req) {
			for k := range req.Header {
				if config.IsSensitiveHeader(k) {
					delete(req.Header, k)
				}
			}
		}
		return nil
	}
}

func canonicalOrigin(u *url.URL) (scheme, host, port string) {
	if u == nil {
		return "", "", ""
	}
	scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	port = u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme, host, port
}

func isSameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	sa, ha, pa := canonicalOrigin(a)
	sb, hb, pb := canonicalOrigin(b)
	return sa != "" && ha != "" && sa == sb && ha == hb && pa == pb
}

func isSchemeDowngrade(prev, next *url.URL) bool {
	if prev == nil || next == nil {
		return true
	}
	return strings.EqualFold(prev.Scheme, "https") && strings.EqualFold(next.Scheme, "http")
}

func shouldStripRedirectCredentials(via []*http.Request, next *http.Request) bool {
	if len(via) == 0 || next == nil || next.URL == nil {
		return true
	}
	origin := via[0].URL
	if !isSameOrigin(origin, next.URL) {
		return true
	}
	prev := origin
	for _, hop := range via[1:] {
		if hop == nil || hop.URL == nil {
			return true
		}
		if !isSameOrigin(origin, hop.URL) || isSchemeDowngrade(prev, hop.URL) {
			return true
		}
		prev = hop.URL
	}
	return isSchemeDowngrade(prev, next.URL)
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

// applyTLSConfig configures custom CA certificates and/or insecure TLS verification on tr.
func applyTLSConfig(tr *http.Transport, cfg *config.Config) error {
	caPath := strings.TrimSpace(cfg.CACert)
	if !cfg.Insecure && caPath == "" {
		return nil
	}
	var tlsCfg *tls.Config
	if tr.TLSClientConfig != nil {
		tlsCfg = tr.TLSClientConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return fmt.Errorf("failed to read --cacert file %q: %w", caPath, err)
		}
		var pool *x509.CertPool
		if tlsCfg.RootCAs != nil {
			pool = tlsCfg.RootCAs.Clone()
		} else {
			pool, err = x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("--cacert file %q contains no valid PEM certificates", caPath)
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.Insecure {
		tlsCfg.InsecureSkipVerify = true
	}
	tr.TLSClientConfig = tlsCfg
	return nil
}
