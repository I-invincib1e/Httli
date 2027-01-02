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
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
)

// Response holds the HTTP response data and protocol-specific timing metrics.
type Response struct {
	StatusCode     int
	Status         string
	Headers        http.Header
	Body           []byte
	Truncated      bool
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

// ExecutionOptions configures transport pooling, SSRF dial guard, secret scrubbing, redirects, and timeouts.
type ExecutionOptions struct {
	Policy                domain.SecurityPolicy
	HasPolicy             bool
	Pool                  *TransportPool
	Transport             http.RoundTripper
	TLS                   *domain.TLSProfile
	ProxyURL              string
	Resolve               map[string]string
	StreamCallbacks       *StreamCallbacks
	Scrubber              domain.SecretScrubber
	SecretValues          []string
	CookieJar             http.CookieJar
	MaxBodyBytes          int64
	AllowedHosts          string
	Stderr                io.Writer
	OnCrossOriginRedirect func(from, to *url.URL)
}

var defaultPool = NewTransportPool()

// DefaultTransportPool returns the process-wide shared TransportPool used when callers omit Pool.
func DefaultTransportPool() *TransportPool {
	return defaultPool
}

func defaultCLIPolicy() domain.SecurityPolicy {
	return domain.SecurityPolicy{
		Mode:                    domain.ModeCLI,
		Role:                    domain.RoleOwner,
		AllowPrivilegedMutators: true,
		AllowLocalFiles:         true,
		AllowProcessEnv:         true,
		AllowInsecureTLS:        true,
		SSRFMode:                domain.SSRFModeOff,
	}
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
	return ExecuteRequestWithOptions(ctx, cfg, ExecutionOptions{StreamCallbacks: cb})
}

// ExecuteRequestWithOptions executes an HTTP request backed by TransportPool + netguard,
// hardened redirects, secret scrubbing, and bounded body reads.
func ExecuteRequestWithOptions(ctx context.Context, cfg *config.Config, opts ExecutionOptions) (*Response, error) {
	if cfg == nil {
		return nil, fmt.Errorf("request config is required")
	}
	if !opts.HasPolicy {
		opts.Policy = defaultCLIPolicy()
		opts.HasPolicy = true
	}
	if opts.Pool == nil {
		opts.Pool = defaultPool
	}
	return executeRequestWithOptions(ctx, cfg, opts)
}

func executeRequestWithTransport(ctx context.Context, cfg *config.Config, cb *StreamCallbacks, baseTransport http.RoundTripper) (*Response, error) {
	return ExecuteRequestWithOptions(ctx, cfg, ExecutionOptions{
		StreamCallbacks: cb,
		Transport:       baseTransport,
	})
}

func executeRequestWithOptions(ctx context.Context, cfg *config.Config, opts ExecutionOptions) (*Response, error) {
	rawURL := cfg.URL
	if len(cfg.Query) > 0 {
		var qErr error
		rawURL, qErr = config.AppendQueryParams(rawURL, cfg.Query, false)
		if qErr != nil {
			return nil, scrubClientErr(qErr, opts.Scrubber)
		}
	}
	targetURL := normalizeRuntimeURL(rawURL)
	policy := opts.Policy
	allowedHostLists := effectiveExecutionAllowedHostsList(cfg, opts)
	allowedHosts := ""
	if len(allowedHostLists) > 0 {
		allowedHosts = allowedHostLists[0]
	}
	if err := checkExecutionPolicy(cfg, policy, allowedHostLists, targetURL); err != nil {
		return nil, scrubClientErr(err, opts.Scrubber)
	}

	reqHeaders, err := buildHeaders(cfg)
	if err != nil {
		return nil, scrubClientErr(err, opts.Scrubber)
	}

	errW := opts.Stderr
	if errW == nil {
		errW = os.Stderr
	}
	if opts.Scrubber != nil {
		errW = opts.Scrubber.WrapWriter(errW)
	}

	transport := opts.Transport
	if transport != nil {
		if dt, ok := transport.(*http.Transport); ok {
			if cfg.Timeout > 0 || cfg.Insecure || strings.TrimSpace(cfg.CACert) != "" {
				tr := dt.Clone()
				if cfg.Timeout > 0 {
					tr.ResponseHeaderTimeout = cfg.Timeout
				}
				if err := applyTLSConfig(tr, cfg); err != nil {
					return nil, scrubClientErr(err, opts.Scrubber)
				}
				transport = tr
			}
		} else if cfg.Insecure || strings.TrimSpace(cfg.CACert) != "" {
			return nil, fmt.Errorf("custom TLS settings (-k/--insecure, --cacert) require an *http.Transport")
		}
	} else {
		tlsProfile := mergeTLSProfile(opts.TLS, cfg)
		tr, trErr := opts.Pool.Get(TransportOptions{
			Policy:   policy,
			TLS:      tlsProfile,
			ProxyURL: opts.ProxyURL,
			Resolve:  opts.Resolve,
		})
		if trErr != nil {
			trErr = formatCACertErr(trErr, cfg.CACert)
			return nil, scrubClientErr(trErr, opts.Scrubber)
		}
		transport = tr
	}

	secretVals := collectClientSecrets(cfg, opts.SecretValues)
	redirectFn := NewCheckRedirect(RedirectPolicy{
		FollowRedirects:       cfg.FollowRedirects,
		MaxRedirects:          10,
		AllowedHosts:          allowedHosts,
		AllowedHostLists:      allowedHostLists,
		Role:                  policy.Role,
		Policy:                &policy,
		Scrubber:              opts.Scrubber,
		SecretValues:          secretVals,
		OnCrossOriginRedirect: opts.OnCrossOriginRedirect,
	})
	httpClient := &http.Client{
		Transport:     transport,
		CheckRedirect: redirectFn,
		Jar:           opts.CookieJar,
	}

	cb := opts.StreamCallbacks
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 && policy.MaxBufferedBodyBytes > 0 {
		maxBody = policy.MaxBufferedBodyBytes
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
	if retries > 0 && !config.IsIdempotentMethod(cfg.Method) && !cfg.RetryUnsafe {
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
			// Network or policy error — sanitize URL credentials and secrets before logging or returning
			lastErr = scrubClientErr(err, opts.Scrubber)
			var policyErr *config.PolicyError
			var domPolicyErr *domain.PolicyError
			if errors.As(err, &policyErr) || errors.As(err, &domPolicyErr) {
				return nil, lastErr
			}
			if ctx.Err() != nil {
				return nil, lastErr
			}
			if i < retries {
				delay := calcDelay(baseDelay, i, cfg.RetryBackoff)
				if cfg.Verbose {
					fmt.Fprintf(errW, "  ↻ Retry %d/%d in %s (network error: %v)\n", i+1, retries, delay, lastErr)
				}
				if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
					return nil, scrubClientErr(sleepErr, opts.Scrubber)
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
				scrubber := opts.Scrubber
				if scrubber == nil {
					scrubber = redact.NewScrubber(nil, redact.WithStaticSecrets(secretVals...))
				}
				streamResp, streamErr := streamResponseBody(attemptCtx, cancelAttempt, resp, mode, cfg.Timeout, cfg.IdleTimeout, targetURL, start, ttfb, hasConn, connDur, isReused, cb, scrubber)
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

		// Buffered read: enforce attemptCtx request timeout and optional MaxBodyBytes cap.
		stopBodyWatcher := closeBodyOnContextDone(attemptCtx, resp.Body)
		var respBodyReader io.Reader = resp.Body
		isGzip := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip")
		if maxBody > 0 && !isGzip {
			respBodyReader = io.LimitReader(resp.Body, maxBody+1)
		} else if maxBody > 0 && isGzip {
			// Guard wire read against unbounded compressed bombs while decoding below.
			wireLimit := maxBody*8 + 64*1024
			if wireLimit < maxBody+1 {
				wireLimit = maxBody + 1
			}
			respBodyReader = io.LimitReader(resp.Body, wireLimit)
		}
		bodyBytes, errRead := io.ReadAll(respBodyReader)
		stopBodyWatcher()
		resp.Body.Close() // immediate close, not deferred in loop
		cancelAttempt()
		duration := time.Since(start)

		if errRead != nil {
			return nil, fmt.Errorf("error reading response body: %w", scrubClientErr(errRead, opts.Scrubber))
		}

		if len(bodyBytes) > 0 && !resp.Uncompressed && isGzip {
			if gzReader, gzErr := gzip.NewReader(bytes.NewReader(bodyBytes)); gzErr == nil {
				var gzSrc io.Reader = gzReader
				if maxBody > 0 {
					gzSrc = io.LimitReader(gzReader, maxBody+1)
				}
				if decoded, readErr := io.ReadAll(gzSrc); readErr == nil {
					bodyBytes = decoded
				}
				_ = gzReader.Close()
			}
		}

		truncated := false
		if maxBody > 0 && int64(len(bodyBytes)) > maxBody {
			bodyBytes = bodyBytes[:maxBody]
			truncated = true
		}

		if ttfb > duration {
			ttfb = duration
		}

		thisResp := &Response{
			StatusCode:     resp.StatusCode,
			Status:         resp.Status,
			Headers:        resp.Header,
			Body:           bodyBytes,
			Truncated:      truncated,
			Duration:       duration,
			ConnectTime:    connDur,
			HasConnectTime: hasConn,
			ReusedConn:     isReused,
			TTFB:           ttfb,
			BytesRead:      int64(len(bodyBytes)),
		}

		shouldRetry := retries > 0 && (resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests)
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
				fmt.Fprintf(errW, "  ↻ Retry %d/%d in %s (%s)\n", i+1, retries, delay, source)
			}
			if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
				return nil, scrubClientErr(sleepErr, opts.Scrubber)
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

func scrubClientErr(err error, scrubber domain.SecretScrubber) error {
	if err == nil {
		return nil
	}
	san := config.SanitizeError(err)
	if scrubber != nil {
		return scrubber.ScrubError(san)
	}
	return san
}

func mergeTLSProfile(base *domain.TLSProfile, cfg *config.Config) *domain.TLSProfile {
	var out domain.TLSProfile
	hasAny := false
	if base != nil {
		out = *base
		if len(base.CACertPEM) > 0 {
			out.CACertPEM = append([]byte(nil), base.CACertPEM...)
		}
		hasAny = true
	}
	if cfg != nil {
		if strings.TrimSpace(cfg.CACert) != "" {
			out.CACert = strings.TrimSpace(cfg.CACert)
			hasAny = true
		}
		if cfg.Insecure {
			out.Insecure = true
			hasAny = true
		}
	}
	if !hasAny {
		return nil
	}
	return &out
}

func formatCACertErr(err error, caPath string) error {
	if err == nil || strings.TrimSpace(caPath) == "" {
		return err
	}
	msg := err.Error()
	if strings.Contains(msg, "failed to read CA cert") {
		return fmt.Errorf("failed to read --cacert %w", err)
	}
	if strings.Contains(msg, "contains no valid PEM certificates") {
		return fmt.Errorf("--cacert file %q contains no valid PEM certificates", caPath)
	}
	return err
}

func effectiveExecutionAllowedHostsList(cfg *config.Config, opts ExecutionOptions) []string {
	var lists []string
	if v := strings.TrimSpace(opts.Policy.AllowedHosts); v != "" {
		lists = append(lists, v)
	}
	if v := strings.TrimSpace(opts.AllowedHosts); v != "" {
		lists = append(lists, v)
	}
	if cfg != nil && strings.TrimSpace(cfg.AllowedHosts) != "" {
		lists = append(lists, strings.TrimSpace(cfg.AllowedHosts))
	}
	if len(lists) == 0 && opts.Policy.AllowLocalFiles && opts.Policy.AllowProcessEnv {
		if envList := config.EffectiveAllowedHosts(cfg); envList != "" {
			lists = append(lists, envList)
		}
	}
	return lists
}

func checkExecutionPolicy(cfg *config.Config, policy domain.SecurityPolicy, allowedHostLists []string, targetURL string) error {
	if (policy.ReadOnly || (cfg != nil && cfg.ReadOnly)) && !config.IsReadOnlyMethod(cfg.Method) {
		return &domain.PolicyError{
			Code: "read_only_blocked",
			Err:  fmt.Errorf("blocked by --read-only: method %s is not permitted (allowed: GET, HEAD, OPTIONS)", cfg.Method),
		}
	}
	if strings.TrimSpace(policy.AllowedHosts) != "" {
		if err := checkTargetAllowedByList(targetURL, policy.AllowedHosts); err != nil {
			return err
		}
	}
	for _, list := range allowedHostLists {
		if strings.TrimSpace(list) != "" {
			if err := checkTargetAllowedByList(targetURL, list); err != nil {
				return err
			}
		}
	}
	if cfg != nil && strings.TrimSpace(cfg.AllowedHosts) != "" {
		if err := checkTargetAllowedByList(targetURL, cfg.AllowedHosts); err != nil {
			return err
		}
	}
	return nil
}

func checkTargetAllowedByList(targetURL, allowlist string) error {
	normalized := strings.TrimSpace(targetURL)
	if normalized != "" && !strings.Contains(normalized, "://") {
		normalized = "http://" + normalized
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Host == "" {
		return &domain.PolicyError{
			Code: "host_not_allowed",
			Err:  fmt.Errorf("blocked by host allowlist: unable to determine target host from URL"),
		}
	}
	if err := config.CheckHostAllowed(u.Host, allowlist); err != nil {
		return &domain.PolicyError{
			Code: "host_not_allowed",
			Err:  err,
		}
	}
	return nil
}

func collectClientSecrets(cfg *config.Config, extra []string) []string {
	out := make([]string, 0, len(extra)+2)
	out = append(out, extra...)
	if cfg != nil {
		if cfg.BearerToken != "" {
			out = append(out, cfg.BearerToken)
		}
		if cfg.BasicAuth != "" {
			out = append(out, cfg.BasicAuth)
		}
	}
	return out
}
