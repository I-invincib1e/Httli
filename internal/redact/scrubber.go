package redact

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
)

// DefaultMask is the replacement token inserted for redacted credentials.
const DefaultMask = "[REDACTED]"

// SecretProvider supplies currently active plaintext secret values for exact-substring redaction.
type SecretProvider interface {
	SecretValues() []string
}

// SecretProviderFunc adapts a plain function to SecretProvider.
type SecretProviderFunc func() []string

// SecretValues returns the active secret values produced by the function.
func (f SecretProviderFunc) SecretValues() []string {
	if f == nil {
		return nil
	}
	return f()
}

type versionedSecretProvider interface {
	SecretProvider
	SecretVersion() uint64
}

// Option configures a Scrubber instance.
type Option func(*Scrubber)

// WithStaticSecrets configures fixed secret values to always scrub in addition to any dynamic SecretProvider.
func WithStaticSecrets(secrets ...string) Option {
	return func(s *Scrubber) {
		for _, sec := range secrets {
			if strings.TrimSpace(sec) != "" {
				s.staticSecrets = append(s.staticSecrets, sec)
			}
		}
	}
}

// WithMask overrides the default replacement string ("[REDACTED]").
func WithMask(mask string) Option {
	return func(s *Scrubber) {
		if mask != "" {
			s.mask = mask
		}
	}
}

// WithHeuristic enables or disables pattern-based heuristic redaction alongside exact secret matching.
func WithHeuristic(enabled bool) Option {
	return func(s *Scrubber) {
		s.heuristic = enabled
	}
}

// Scrubber implements domain.SecretScrubber using both exact secret variant matching
// (plaintext, URL-encoded, and Base64-encoded, longest-first) and heuristic credential rules.
type Scrubber struct {
	mu            sync.RWMutex
	provider      SecretProvider
	staticSecrets []string
	mask          string
	heuristic     bool

	cachedVersion        uint64
	hasVersion           bool
	cachedSecrets        []string
	cachedVariants       []string
	cachedProperPrefixes map[string]struct{}
	cachedReplacer       *strings.Replacer
}

var _ domain.SecretScrubber = (*Scrubber)(nil)

var (
	urlInTextRe      = regexp.MustCompile(`(?i)\bhttps?://[^\s"'` + "`" + `<>)\]\\]+`)
	headerLineRe     = regexp.MustCompile(`(?m)^([ \t]*(?:[<>][ \t]*)?([A-Za-z0-9-]+)[ \t]*:[ \t]*)([^\r\n]+?)([ \t]*\r?)$`)
	authSchemeRe     = regexp.MustCompile(`(?i)\b(Bearer|Basic)([ \t]+)([^\s"'` + "`" + `,;<>\\]+)`)
	jsonStringKVRe   = regexp.MustCompile(`"([A-Za-z0-9_.-]+)"([ \t]*:[ \t]*)"((?:\\.|[^"\\])*)"`)
	jsonStringArrRe  = regexp.MustCompile(`"([A-Za-z0-9_.-]+)"([ \t]*:[ \t]*)\[([^\[\]]*)\]`)
	jsonStrElemRe    = regexp.MustCompile(`"((?:\\.|[^"\\])*)"`)
	inlineParamKVRe  = regexp.MustCompile(`(^|[?&\s;,])([A-Za-z0-9_.-]+)=([^\s&"'` + "`" + `;<>\\]+)`)
)

// NewScrubber constructs a secret scrubber backed by an optional dynamic SecretProvider.
func NewScrubber(provider SecretProvider, opts ...Option) *Scrubber {
	s := &Scrubber{
		provider:  provider,
		mask:      DefaultMask,
		heuristic: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Mask returns the active redaction marker string.
func (s *Scrubber) Mask() string {
	if s == nil || s.mask == "" {
		return DefaultMask
	}
	return s.mask
}

// IsSensitiveHeader reports whether name is a credential-bearing HTTP header.
// Explicitly includes x-amz-signature in addition to config.IsSensitiveHeader.
func IsSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "x-amz-signature", "x-amz-credential":
		return true
	}
	return config.IsSensitiveHeader(name)
}

// IsSensitiveParam reports whether a query/form parameter name typically holds a secret.
// Explicitly includes x-amz-signature in addition to config.IsSensitiveParam.
func IsSensitiveParam(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "x-amz-signature" {
		return true
	}
	return config.IsSensitiveParam(name)
}

// IsSensitiveJSONKey reports whether a JSON key typically carries a credential or sensitive header.
func IsSensitiveJSONKey(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "x-amz-signature", "x_amz_signature",
		"x-amz-security-token", "x_amz_security_token",
		"x-amz-credential", "x_amz_credential",
		"aws_secret_access_key", "secret_access_key",
		"signature", "sig",
		"cookie", "cookie2", "set-cookie",
		"proxy-authorization", "x-auth-token",
		"x-signature", "stripe-signature",
		"x-hub-signature", "x-hub-signature-256":
		return true
	}
	if config.IsSensitiveJSONKey(name) {
		return true
	}
	return IsSensitiveHeader(name)
}

// ScrubString removes exact secret substrings (and their URL/Base64 variants) and heuristic credentials from str.
func (s *Scrubber) ScrubString(str string) string {
	if s == nil || str == "" {
		return str
	}

	out := str
	if replacer, _ := s.exactReplacer(); replacer != nil {
		out = replacer.Replace(out)
	}
	if s.heuristic {
		out = s.scrubHeuristics(out)
	}
	return out
}

// ScrubBytes returns a scrubbed copy of b without mutating the input slice.
func (s *Scrubber) ScrubBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	if len(b) == 0 || s == nil {
		cp := make([]byte, len(b))
		copy(cp, b)
		return cp
	}
	return []byte(s.ScrubString(string(b)))
}

// ScrubError redacts credentials from err while preserving *domain.PolicyError, *url.Error,
// and errors.Is / errors.As behavior on wrapped errors without exposing raw secret text.
func (s *Scrubber) ScrubError(err error) error {
	if err == nil || s == nil {
		return err
	}
	scrubbed, _ := s.scrubErrorChanged(err)
	return scrubbed
}

func (s *Scrubber) scrubErrorChanged(err error) (error, bool) {
	if err == nil || s == nil {
		return err, false
	}

	if directPolicy, ok := err.(*domain.PolicyError); ok && directPolicy != nil {
		inner, changed := s.scrubErrorChanged(directPolicy.Err)
		if !changed {
			return err, false
		}
		return &domain.PolicyError{
			Code: directPolicy.Code,
			Err:  inner,
		}, true
	}

	if directURL, ok := err.(*url.Error); ok && directURL != nil {
		cp := *directURL
		cp.Op = s.ScrubString(cp.Op)
		cp.URL = s.scrubURLString(s.ScrubString(cp.URL))
		inner, innerChanged := s.scrubErrorChanged(cp.Err)
		cp.Err = inner
		if cp.Op == directURL.Op && cp.URL == directURL.URL && !innerChanged {
			return err, false
		}
		return &cp, true
	}

	var policyErr *domain.PolicyError
	_ = errors.As(err, &policyErr)

	var urlErr *url.Error
	_ = errors.As(err, &urlErr)

	origMsg := err.Error()
	scrubbedMsg := s.ScrubString(origMsg)

	var scrubbedPolicy *domain.PolicyError
	policyChanged := false
	if policyErr != nil {
		inner, ch := s.scrubErrorChanged(policyErr.Err)
		if ch {
			policyChanged = true
			scrubbedPolicy = &domain.PolicyError{
				Code: policyErr.Code,
				Err:  inner,
			}
		} else {
			scrubbedPolicy = policyErr
		}
	}

	var scrubbedURL *url.Error
	urlChanged := false
	if urlErr != nil {
		cp := *urlErr
		cp.Op = s.ScrubString(cp.Op)
		cp.URL = s.scrubURLString(s.ScrubString(cp.URL))
		inner, ch := s.scrubErrorChanged(cp.Err)
		cp.Err = inner
		if cp.Op != urlErr.Op || cp.URL != urlErr.URL || ch {
			urlChanged = true
			scrubbedURL = &cp
		} else {
			scrubbedURL = urlErr
		}
	}

	if scrubbedMsg == origMsg && !policyChanged && !urlChanged {
		return err, false
	}

	return &scrubbedError{
		msg:       scrubbedMsg,
		orig:      err,
		policyErr: scrubbedPolicy,
		urlErr:    scrubbedURL,
	}, true
}

type scrubbedError struct {
	msg       string
	orig      error
	policyErr *domain.PolicyError
	urlErr    *url.Error
}

func (e *scrubbedError) Error() string {
	return e.msg
}

func (e *scrubbedError) Is(target error) bool {
	if target == nil {
		return false
	}
	return errors.Is(e.orig, target)
}

func (e *scrubbedError) As(target interface{}) bool {
	switch t := target.(type) {
	case **domain.PolicyError:
		if e.policyErr != nil {
			*t = e.policyErr
			return true
		}
	case **url.Error:
		if e.urlErr != nil {
			*t = e.urlErr
			return true
		}
	}
	return false
}

// ScrubHeaderValue scrubs a single HTTP header value while preserving auth schemes and cookie attributes.
func (s *Scrubber) ScrubHeaderValue(name, value string) string {
	if s == nil || strings.TrimSpace(value) == "" {
		return value
	}
	mask := s.Mask()
	val := value
	if replacer, _ := s.exactReplacer(); replacer != nil {
		val = replacer.Replace(val)
	}
	if !s.heuristic || !IsSensitiveHeader(name) || isAlreadySafe(val, mask) {
		return val
	}

	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization":
		fields := strings.Fields(val)
		if len(fields) >= 2 {
			rest := strings.Join(fields[1:], " ")
			if isAlreadySafe(rest, mask) {
				return val
			}
			return fields[0] + " " + mask
		}
		return mask
	case "cookie", "cookie2":
		return scrubCookiePairs(val, false, mask)
	case "set-cookie":
		return scrubCookiePairs(val, true, mask)
	default:
		return mask
	}
}

// ScrubHeaders returns a scrubbed copy of an HTTP header map.
func (s *Scrubber) ScrubHeaders(headers map[string][]string) map[string][]string {
	if headers == nil {
		return nil
	}
	out := make(map[string][]string, len(headers))
	for k, vals := range headers {
		cp := make([]string, len(vals))
		for i, v := range vals {
			cp[i] = s.ScrubHeaderValue(k, v)
		}
		out[k] = cp
	}
	return out
}

// WrapWriter wraps w so every Write call is scrubbed before bytes reach w.
// Implements Unwrap() io.Writer so TTY checks remain functional on wrapped terminals.
func (s *Scrubber) WrapWriter(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	if s == nil {
		return w
	}
	if existing, ok := w.(*scrubWriter); ok && existing.scrubber == s {
		return w
	}
	return &scrubWriter{
		scrubber: s,
		dst:      w,
	}
}

// WrapStreamWriter returns an io.WriteCloser that holds back only the longest trailing
// suffix of pending bytes that matches a proper prefix of an active secret variant,
// flushing all non-matching bytes immediately. Callers must call Close() or Flush() at
// end-of-stream to emit any remaining trailing bytes through ScrubBytes.
func (s *Scrubber) WrapStreamWriter(w io.Writer) *StreamWriter {
	if w == nil {
		w = io.Discard
	}
	return &StreamWriter{
		scrubber: s,
		dst:      w,
	}
}

type scrubWriter struct {
	mu       sync.Mutex
	scrubber *Scrubber
	dst      io.Writer
}

func (w *scrubWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	scrubbed := w.scrubber.ScrubBytes(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := writeAll(w.dst, scrubbed); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *scrubWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if flusher, ok := w.dst.(interface{ Flush() error }); ok {
		return flusher.Flush()
	}
	return nil
}

func (w *scrubWriter) Unwrap() io.Writer {
	return w.dst
}

// StreamWriter scrubs streaming writes across chunk boundaries using a tail overlap window.
type StreamWriter struct {
	mu       sync.Mutex
	scrubber *Scrubber
	dst      io.Writer
	pending  []byte
	closed   bool
}

func (w *StreamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	w.pending = append(w.pending, p...)

	if w.scrubber == nil {
		out := append([]byte(nil), w.pending...)
		w.pending = w.pending[:0]
		if err := writeAll(w.dst, out); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	replacer, variants, properPrefixes := w.scrubber.exactReplacerWithPrefixes()
	if len(variants) == 0 {
		out := w.scrubber.ScrubBytes(w.pending)
		w.pending = w.pending[:0]
		if err := writeAll(w.dst, out); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	flushStr, heldStr := replaceExactWithTailHold(string(w.pending), replacer, variants, properPrefixes, w.scrubber.Mask())
	if flushStr != "" && w.scrubber.heuristic {
		flushStr = w.scrubber.scrubHeuristics(flushStr)
	}
	if flushStr != "" {
		if err := writeAll(w.dst, []byte(flushStr)); err != nil {
			return 0, err
		}
	}
	w.pending = append(w.pending[:0], heldStr...)
	return len(p), nil
}

// Flush scrubs and writes any buffered trailing bytes to the underlying writer.
func (w *StreamWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.flushLocked(); err != nil {
		return err
	}
	if flusher, ok := w.dst.(interface{ Flush() error }); ok {
		return flusher.Flush()
	}
	return nil
}

// Close flushes all remaining buffered bytes through the scrubber.
func (w *StreamWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	return w.flushLocked()
}

func (w *StreamWriter) flushLocked() error {
	if len(w.pending) == 0 {
		return nil
	}
	out := w.pending
	if w.scrubber != nil {
		out = w.scrubber.ScrubBytes(w.pending)
	}
	w.pending = w.pending[:0]
	return writeAll(w.dst, out)
}

func (w *StreamWriter) Unwrap() io.Writer {
	return w.dst
}

func writeAll(dst io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := dst.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (s *Scrubber) exactReplacer() (*strings.Replacer, []string) {
	r, v, _ := s.exactReplacerWithPrefixes()
	return r, v
}

func (s *Scrubber) exactReplacerWithPrefixes() (*strings.Replacer, []string, map[string]struct{}) {
	secrets, ver, hasVer := s.collectSecrets()

	s.mu.RLock()
	if hasVer && s.hasVersion && s.cachedVersion == ver {
		r, v, p := s.cachedReplacer, s.cachedVariants, s.cachedProperPrefixes
		s.mu.RUnlock()
		return r, v, p
	}
	if !hasVer && !s.hasVersion && slicesEqual(s.cachedSecrets, secrets) && (len(secrets) == 0 || s.cachedReplacer != nil) {
		r, v, p := s.cachedReplacer, s.cachedVariants, s.cachedProperPrefixes
		s.mu.RUnlock()
		return r, v, p
	}
	s.mu.RUnlock()

	variants := expandSecretVariants(secrets)
	properPrefixes := computeProperPrefixes(variants)
	var replacer *strings.Replacer
	if len(variants) > 0 {
		mask := s.Mask()
		pairs := make([]string, 0, len(variants)*2)
		for _, v := range variants {
			pairs = append(pairs, v, mask)
		}
		replacer = strings.NewReplacer(pairs...)
	}

	s.mu.Lock()
	s.cachedVersion = ver
	s.hasVersion = hasVer
	s.cachedSecrets = append([]string(nil), secrets...)
	s.cachedVariants = variants
	s.cachedProperPrefixes = properPrefixes
	s.cachedReplacer = replacer
	s.mu.Unlock()

	return replacer, variants, properPrefixes
}

func computeProperPrefixes(variants []string) map[string]struct{} {
	if len(variants) < 2 {
		return nil
	}
	var prefixes map[string]struct{}
	for i, v := range variants {
		for j := 0; j < i; j++ {
			if len(variants[j]) > len(v) && strings.HasPrefix(variants[j], v) {
				if prefixes == nil {
					prefixes = make(map[string]struct{})
				}
				prefixes[v] = struct{}{}
				break
			}
		}
	}
	return prefixes
}

func replaceExactWithTailHold(s string, replacer *strings.Replacer, variants []string, properPrefixes map[string]struct{}, mask string) (string, string) {
	if s == "" || len(variants) == 0 || replacer == nil {
		return s, ""
	}

	hasTrailingProper := false
	for p := range properPrefixes {
		if strings.HasSuffix(s, p) {
			hasTrailingProper = true
			break
		}
	}

	var (
		post        string
		lastMaskEnd int
		heldTail    string
	)

	if !hasTrailingProper {
		post = replacer.Replace(s)
		if post != s {
			if idx := strings.LastIndex(post, mask); idx >= 0 {
				lastMaskEnd = idx + len(mask)
			}
		}
	} else {
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); {
			matched := ""
			for _, v := range variants {
				if len(v) <= len(s)-i && strings.HasPrefix(s[i:], v) {
					matched = v
					break
				}
			}
			if matched == "" {
				b.WriteByte(s[i])
				i++
				continue
			}
			if i+len(matched) == len(s) {
				if _, isPrefix := properPrefixes[matched]; isPrefix {
					heldTail = s[i:]
					break
				}
			}
			b.WriteString(mask)
			lastMaskEnd = b.Len()
			i += len(matched)
		}
		post = b.String()
	}

	if heldTail != "" {
		return post, heldTail
	}

	tail := post[lastMaskEnd:]
	holdLen := longestProperPrefixSuffix(tail, variants)
	if holdLen == 0 {
		return post, ""
	}
	split := len(post) - holdLen
	return post[:split], post[split:]
}

func longestProperPrefixSuffix(s string, variants []string) int {
	if len(s) == 0 || len(variants) == 0 || len(variants[0]) <= 1 {
		return 0
	}
	maxCheck := len(variants[0]) - 1
	if len(s) < maxCheck {
		maxCheck = len(s)
	}
	for l := maxCheck; l >= 1; l-- {
		suf := s[len(s)-l:]
		for _, v := range variants {
			if len(v) <= l {
				break
			}
			if strings.HasPrefix(v, suf) {
				return l
			}
		}
	}
	return 0
}

func (s *Scrubber) collectSecrets() ([]string, uint64, bool) {
	var ver uint64
	var hasVer bool
	var raw []string

	if len(s.staticSecrets) > 0 {
		raw = append(raw, s.staticSecrets...)
	}
	if s.provider != nil {
		if vp, ok := s.provider.(versionedSecretProvider); ok {
			hasVer = true
			ver = vp.SecretVersion()
		}
		raw = append(raw, s.provider.SecretValues()...)
	}

	if len(raw) == 0 {
		return nil, ver, hasVer
	}

	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if item == "" || strings.TrimSpace(item) == "" {
			continue
		}
		if _, exists := seen[item]; exists {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out, ver, hasVer
}

func expandSecretVariants(secrets []string) []string {
	if len(secrets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(secrets)*6)
	variants := make([]string, 0, len(secrets)*6)

	add := func(v string) {
		if v == "" || strings.TrimSpace(v) == "" {
			return
		}
		if _, exists := seen[v]; exists {
			return
		}
		seen[v] = struct{}{}
		variants = append(variants, v)
	}

	for _, sec := range secrets {
		if sec == "" || strings.TrimSpace(sec) == "" {
			continue
		}
		b := []byte(sec)
		add(sec)
		add(url.QueryEscape(sec))
		add(url.PathEscape(sec))
		add(base64.StdEncoding.EncodeToString(b))
		add(base64.RawStdEncoding.EncodeToString(b))
		add(base64.URLEncoding.EncodeToString(b))
		add(base64.RawURLEncoding.EncodeToString(b))
	}

	sort.Slice(variants, func(i, j int) bool {
		if len(variants[i]) != len(variants[j]) {
			return len(variants[i]) > len(variants[j])
		}
		return variants[i] < variants[j]
	})
	return variants
}

func (s *Scrubber) scrubHeuristics(input string) string {
	mask := s.Mask()
	out := input

	// 1. Scrub HTTP(S) URLs (userinfo and sensitive query params including x-amz-signature).
	out = urlInTextRe.ReplaceAllStringFunc(out, func(raw string) string {
		trimmed := strings.TrimRight(raw, ".,;")
		suffix := raw[len(trimmed):]
		return s.scrubURLString(trimmed) + suffix
	})

	// 2. Scrub sensitive HTTP header lines (e.g. Authorization, Cookie, Set-Cookie, X-Amz-Signature).
	out = headerLineRe.ReplaceAllStringFunc(out, func(line string) string {
		m := headerLineRe.FindStringSubmatch(line)
		if len(m) != 5 {
			return line
		}
		prefix, name, val, trailing := m[1], m[2], m[3], m[4]
		if !IsSensitiveHeader(name) || isAlreadySafe(val, mask) {
			return line
		}
		maskedVal := s.ScrubHeaderValue(name, val)
		if maskedVal == val {
			return line
		}
		return prefix + maskedVal + trailing
	})

	// 3. Scrub inline Bearer/Basic scheme tokens.
	out = authSchemeRe.ReplaceAllStringFunc(out, func(match string) string {
		m := authSchemeRe.FindStringSubmatch(match)
		if len(m) != 4 {
			return match
		}
		scheme, space, tok := m[1], m[2], m[3]
		if isAlreadySafe(tok, mask) {
			return match
		}
		return scheme + space + mask
	})

	// 4. Scrub JSON string values for sensitive keys.
	out = jsonStringKVRe.ReplaceAllStringFunc(out, func(match string) string {
		m := jsonStringKVRe.FindStringSubmatch(match)
		if len(m) != 4 {
			return match
		}
		key, sep, val := m[1], m[2], m[3]
		if !IsSensitiveJSONKey(key) || val == "" || isAlreadySafe(val, mask) || isMaskedAuthScheme(val, mask) {
			return match
		}
		if strings.EqualFold(key, "cookie") || strings.EqualFold(key, "cookie2") || strings.EqualFold(key, "set-cookie") {
			masked := scrubCookiePairs(val, strings.EqualFold(key, "set-cookie"), mask)
			return `"` + key + `"` + sep + `"` + masked + `"`
		}
		return `"` + key + `"` + sep + `"` + mask + `"`
	})

	// 5. Scrub JSON string arrays for sensitive keys (e.g. serialized HTTP Headers map[string][]string).
	out = jsonStringArrRe.ReplaceAllStringFunc(out, func(match string) string {
		m := jsonStringArrRe.FindStringSubmatch(match)
		if len(m) != 4 {
			return match
		}
		key, sep, inner := m[1], m[2], m[3]
		if !IsSensitiveJSONKey(key) {
			return match
		}
		scrubbedInner := jsonStrElemRe.ReplaceAllStringFunc(inner, func(elem string) string {
			em := jsonStrElemRe.FindStringSubmatch(elem)
			if len(em) != 2 {
				return elem
			}
			val := em[1]
			if val == "" || isAlreadySafe(val, mask) || isMaskedAuthScheme(val, mask) {
				return elem
			}
			if IsSensitiveHeader(key) {
				return `"` + s.ScrubHeaderValue(key, val) + `"`
			}
			return `"` + mask + `"`
		})
		return `"` + key + `"` + sep + `[` + scrubbedInner + `]`
	})

	// 6. Scrub standalone query/form sensitive key=value pairs.
	out = inlineParamKVRe.ReplaceAllStringFunc(out, func(match string) string {
		m := inlineParamKVRe.FindStringSubmatch(match)
		if len(m) != 4 {
			return match
		}
		lead, key, val := m[1], m[2], m[3]
		decKey := key
		if u, err := url.QueryUnescape(key); err == nil {
			decKey = u
		}
		if !IsSensitiveParam(decKey) {
			return match
		}
		decVal := val
		if u, err := url.QueryUnescape(val); err == nil {
			decVal = u
		}
		if decVal == "" || isAlreadySafe(decVal, mask) {
			return match
		}
		return lead + key + "=" + mask
	})

	return out
}

func (s *Scrubber) scrubURLString(rawURL string) string {
	if strings.TrimSpace(rawURL) == "" {
		return rawURL
	}
	mask := s.Mask()
	p := splitURLParts(rawURL)
	changed := false

	if p.userinfo != "" && !isAlreadySafe(p.userinfo, mask) {
		if strings.Contains(p.userinfo, ":") {
			u, pw, _ := strings.Cut(p.userinfo, ":")
			newU, newPW := u, pw
			if strings.TrimSpace(u) != "" && !isAlreadySafe(u, mask) {
				newU = mask
			}
			if strings.TrimSpace(pw) != "" && !isAlreadySafe(pw, mask) {
				newPW = mask
			}
			if newU != u || newPW != pw {
				p.userinfo = newU + ":" + newPW
				changed = true
			}
		} else {
			p.userinfo = mask
			changed = true
		}
	}

	if p.rawQuery != "" {
		pairs := strings.Split(p.rawQuery, "&")
		queryChanged := false
		for i, pair := range pairs {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) != 2 || kv[1] == "" {
				continue
			}
			key := kv[0]
			if dec, err := url.QueryUnescape(key); err == nil {
				key = dec
			}
			if !IsSensitiveParam(key) {
				continue
			}
			val := kv[1]
			if dec, err := url.QueryUnescape(val); err == nil {
				val = dec
			}
			if !isAlreadySafe(val, mask) {
				pairs[i] = kv[0] + "=" + mask
				queryChanged = true
			}
		}
		if queryChanged {
			p.rawQuery = strings.Join(pairs, "&")
			changed = true
		}
	}

	if !changed {
		return rawURL
	}
	return p.rebuild()
}

func scrubCookiePairs(value string, setCookie bool, mask string) string {
	parts := strings.Split(value, ";")
	for i, part := range parts {
		if setCookie && i > 0 {
			break
		}
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		leadSpace := part[:len(part)-len(strings.TrimLeft(part, " \t"))]
		kv := strings.SplitN(trimmed, "=", 2)
		if len(kv) != 2 {
			if !isAlreadySafe(trimmed, mask) {
				parts[i] = leadSpace + mask
			}
			continue
		}
		val := strings.TrimSpace(kv[1])
		if val != "" && !isAlreadySafe(val, mask) {
			parts[i] = leadSpace + strings.TrimSpace(kv[0]) + "=" + mask
		}
	}
	return strings.Join(parts, ";")
}

func isAlreadySafe(val, mask string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || trimmed == mask || trimmed == "***" || trimmed == "REDACTED" {
		return true
	}
	return config.IsPlaceholderOnly(trimmed)
}

func isMaskedAuthScheme(val, mask string) bool {
	fields := strings.Fields(val)
	if len(fields) == 2 && (strings.EqualFold(fields[0], "bearer") || strings.EqualFold(fields[0], "basic")) {
		return isAlreadySafe(fields[1], mask)
	}
	return false
}

type urlParts struct {
	scheme    string
	userinfo  string
	host      string
	path      string
	rawQuery  string
	fragment  string
	hasScheme bool
}

func splitURLParts(rawURL string) urlParts {
	var p urlParts
	rest := rawURL
	if idx := strings.Index(rest, "://"); idx != -1 {
		p.scheme = rest[:idx+3]
		p.hasScheme = true
		rest = rest[idx+3:]
	}
	if fragIdx := strings.Index(rest, "#"); fragIdx != -1 {
		p.fragment = rest[fragIdx:]
		rest = rest[:fragIdx]
	}
	if qIdx := strings.Index(rest, "?"); qIdx != -1 {
		p.rawQuery = rest[qIdx+1:]
		rest = rest[:qIdx]
	}
	authority := rest
	if slashIdx := strings.Index(rest, "/"); slashIdx != -1 {
		authority = rest[:slashIdx]
		p.path = rest[slashIdx:]
	}
	if p.hasScheme {
		if atIdx := strings.LastIndex(authority, "@"); atIdx != -1 {
			p.userinfo = authority[:atIdx]
			p.host = authority[atIdx+1:]
		} else {
			p.host = authority
		}
	} else {
		p.path = authority + p.path
	}
	return p
}

func (p urlParts) rebuild() string {
	var b strings.Builder
	b.Grow(len(p.scheme) + len(p.userinfo) + len(p.host) + len(p.path) + len(p.rawQuery) + len(p.fragment) + 2)
	b.WriteString(p.scheme)
	if p.userinfo != "" {
		b.WriteString(p.userinfo)
		b.WriteByte('@')
	}
	b.WriteString(p.host)
	b.WriteString(p.path)
	if p.rawQuery != "" {
		b.WriteByte('?')
		b.WriteString(p.rawQuery)
	}
	b.WriteString(p.fragment)
	return b.String()
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ScrubReader reads all bytes from r and returns a scrubbed byte slice.
func (s *Scrubber) ScrubReader(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, s.ScrubError(err)
	}
	return s.ScrubBytes(data), nil
}

// ScrubJSONBytes is an alias that scrubs JSON payloads while preserving valid structure when possible.
func (s *Scrubber) ScrubJSONBytes(b []byte) []byte {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return s.ScrubBytes(b)
	}
	return s.ScrubBytes(b)
}
