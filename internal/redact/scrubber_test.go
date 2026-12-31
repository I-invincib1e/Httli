package redact

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/I-invincib1e/httli/internal/domain"
)

type dynamicProvider struct {
	mu      sync.RWMutex
	secrets []string
	ver     uint64
}

func (p *dynamicProvider) Set(vals ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.secrets = append([]string(nil), vals...)
	p.ver++
}

func (p *dynamicProvider) SecretValues() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]string(nil), p.secrets...)
}

func (p *dynamicProvider) SecretVersion() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.ver
}

// uncomparableErr tests that ScrubError never panics when comparing interface errors holding slices.
type uncomparableErr struct {
	tags []string
	msg  string
}

func (e uncomparableErr) Error() string { return e.msg }

func TestScrubber_ExactAndEncodedVariantsLongestFirst(t *testing.T) {
	// Secret containing spaces, slash, plus, equals, and bytes producing '+' and '/' in base64
	// so QueryEscape, PathEscape, StdEncoding, RawStdEncoding, URLEncoding, RawURLEncoding all differ.
	secretLong := "ab?>/a+b=c d_v2!"
	secretShort := "ab?>/a+b=c d"

	provider := &dynamicProvider{}
	provider.Set(secretShort, secretLong)
	scrubber := NewScrubber(provider)

	qLong := url.QueryEscape(secretLong)
	pLong := url.PathEscape(secretLong)
	b64Std := base64.StdEncoding.EncodeToString([]byte(secretLong))
	b64RawStd := base64.RawStdEncoding.EncodeToString([]byte(secretLong))
	b64URL := base64.URLEncoding.EncodeToString([]byte(secretLong))
	b64RawURL := base64.RawURLEncoding.EncodeToString([]byte(secretLong))

	// Sanity check that our test secret actually exercises distinct encodings.
	if qLong == pLong {
		t.Fatalf("expected QueryEscape (%q) != PathEscape (%q)", qLong, pLong)
	}
	if b64Std == b64RawStd || b64Std == b64URL || b64URL == b64RawURL {
		t.Fatalf("expected distinct base64 encodings: std=%q rawStd=%q url=%q rawUrl=%q",
			b64Std, b64RawStd, b64URL, b64RawURL)
	}

	payload := fmt.Sprintf(
		`{"raw":%q,"short":%q,"q":%q,"p":%q,"std":%q,"rawStd":%q,"url":%q,"rawUrl":%q,"keep":"ok"}`,
		secretLong, secretShort, qLong, pLong, b64Std, b64RawStd, b64URL, b64RawURL,
	)

	got := scrubber.ScrubString(payload)
	want := `{"raw":"[REDACTED]","short":"[REDACTED]","q":"[REDACTED]","p":"[REDACTED]","std":"[REDACTED]","rawStd":"[REDACTED]","url":"[REDACTED]","rawUrl":"[REDACTED]","keep":"ok"}`
	if got != want {
		t.Fatalf("ScrubString mismatch:\ngot:  %s\nwant: %s", got, want)
	}

	// Ensure longest-first did not leave trailing "=" or "_v2".
	if strings.Contains(got, "_v2") || strings.Contains(got, "[REDACTED]=") {
		t.Fatalf("partial match leaked suffix/padding in %q", got)
	}

	// Test dynamic provider update (e.g. newly captured secret).
	newSecret := "captured_runtime_token_999"
	provider.Set(secretLong, newSecret)
	got2 := scrubber.ScrubString("token=" + newSecret + " b64=" + base64.RawStdEncoding.EncodeToString([]byte(newSecret)))
	if strings.Contains(got2, newSecret) || strings.Contains(got2, base64.RawStdEncoding.EncodeToString([]byte(newSecret))) {
		t.Fatalf("dynamic secret update was not scrubbed: %q", got2)
	}
}

func TestScrubber_HeuristicJSONHeadersURLsAndXAmzSignature(t *testing.T) {
	scrubber := NewScrubber(nil)

	// 1. JSON body with x-amz-signature, nested credentials, header map arrays, and placeholders
	jsonBody := `{
  "data": {
    "x-amz-signature": "9a8b7c6d5e4f3a2b1c",
    "password": "hunter2_literal",
    "placeholder_pw": "{{DB_PASS}}",
    "url": "https://user:pass@s3.example.com/obj?X-Amz-Signature=sig_in_url&X-Amz-Credential=cred123&page=1"
  },
  "headers": {
    "X-Amz-Signature": ["arr_sig_123"],
    "Authorization": ["Bearer live_bearer_tok"],
    "Set-Cookie": ["sid=secret_cookie; Path=/; HttpOnly"],
    "Content-Type": ["application/json"]
  }
}`
	scrubbedBytes := scrubber.ScrubBytes([]byte(jsonBody))
	scrubbed := string(scrubbedBytes)

	for _, leaked := range []string{
		"9a8b7c6d5e4f3a2b1c",
		"hunter2_literal",
		"user:pass",
		"sig_in_url",
		"cred123",
		"arr_sig_123",
		"live_bearer_tok",
		"secret_cookie",
	} {
		if strings.Contains(scrubbed, leaked) {
			t.Errorf("expected %q to be scrubbed from JSON, got:\n%s", leaked, scrubbed)
		}
	}

	for _, kept := range []string{
		"{{DB_PASS}}",
		"page=1",
		"Path=/; HttpOnly",
		"application/json",
	} {
		if !strings.Contains(scrubbed, kept) {
			t.Errorf("expected %q to be preserved in JSON, got:\n%s", kept, scrubbed)
		}
	}

	// Verify input slice was not mutated.
	if strings.Contains(jsonBody, "[REDACTED]") {
		t.Fatal("input mutated")
	}

	// 2. HTTP trace headers including X-Amz-Signature
	trace := strings.Join([]string{
		"> GET /bucket/file HTTP/1.1",
		"> Host: s3.amazonaws.com",
		"> X-Amz-Signature: deadbeefcafebabe001122",
		"> Authorization: Bearer my_secret_jwt",
		"> Cookie: session=abc; csrf=def",
		"> X-API-Key: {{API_KEY}}",
	}, "\n")
	scrubbedTrace := scrubber.ScrubString(trace)
	for _, leaked := range []string{"deadbeefcafebabe001122", "my_secret_jwt", "abc", "def"} {
		if strings.Contains(scrubbedTrace, leaked) {
			t.Errorf("expected %q scrubbed from HTTP trace, got:\n%s", leaked, scrubbedTrace)
		}
	}
	if !strings.Contains(scrubbedTrace, "X-Amz-Signature: [REDACTED]") {
		t.Errorf("expected X-Amz-Signature redacted in trace:\n%s", scrubbedTrace)
	}
	if !strings.Contains(scrubbedTrace, "Authorization: Bearer [REDACTED]") {
		t.Errorf("expected Bearer scheme preserved with redacted token:\n%s", scrubbedTrace)
	}
	if !strings.Contains(scrubbedTrace, "X-API-Key: {{API_KEY}}") {
		t.Errorf("expected placeholder preserved:\n%s", scrubbedTrace)
	}

	// 3. Idempotency
	if again := scrubber.ScrubString(scrubbed); again != scrubbed {
		t.Fatalf("ScrubString not idempotent:\nfirst:  %s\nsecond: %s", scrubbed, again)
	}
}

func TestScrubber_WrapWriterAndStreamWriter(t *testing.T) {
	secret := "super_secret_token/with+chars=1"
	provider := SecretProviderFunc(func() []string { return []string{secret} })
	scrubber := NewScrubber(provider)

	// WrapWriter (immediate io.Writer without Close)
	var buf bytes.Buffer
	w := scrubber.WrapWriter(&buf)
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	payload := fmt.Sprintf(`{"secret":%q,"b64":%q,"x-amz-signature":"sig999","cats":"cats"}`, secret, b64)
	n, err := io.WriteString(w, payload)
	if err != nil {
		t.Fatalf("WrapWriter Write failed: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("WrapWriter returned n=%d, want %d", n, len(payload))
	}
	out := buf.String()
	if strings.Contains(out, secret) || strings.Contains(out, b64) || strings.Contains(out, "sig999") {
		t.Fatalf("WrapWriter leaked secret: %s", out)
	}
	if !strings.Contains(out, `"cats":"cats"`) {
		t.Fatalf("WrapWriter dropped or altered normal output: %s", out)
	}

	// StreamWriter (cross-chunk split secrets)
	var streamBuf bytes.Buffer
	sw := scrubber.WrapStreamWriter(&streamBuf)
	chunked := "prefix_" + secret + "_middle_" + url.QueryEscape(secret) + "_end"
	// Write 3 bytes at a time to split both plaintext and URL-encoded secrets across multiple Writes.
	for i := 0; i < len(chunked); i += 3 {
		end := i + 3
		if end > len(chunked) {
			end = len(chunked)
		}
		if _, err := sw.Write([]byte(chunked[i:end])); err != nil {
			t.Fatalf("StreamWriter.Write error: %v", err)
		}
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("StreamWriter.Close error: %v", err)
	}
	streamOut := streamBuf.String()
	if strings.Contains(streamOut, secret) || strings.Contains(streamOut, url.QueryEscape(secret)) {
		t.Fatalf("StreamWriter leaked split secret: %q", streamOut)
	}
	if streamOut != "prefix_[REDACTED]_middle_[REDACTED]_end" {
		t.Fatalf("unexpected StreamWriter output: %q", streamOut)
	}
}

func TestStreamWriter_ImmediateFlushAndDynamicProvider(t *testing.T) {
	provider := &dynamicProvider{}
	provider.Set("sk_live_very_long_secret_token_xyz")
	scrubber := NewScrubber(provider)

	var dst bytes.Buffer
	sw := scrubber.WrapStreamWriter(&dst)

	// Non-matching short chunks must flush immediately without waiting for len(longestVariant)-1 bytes.
	if _, err := io.WriteString(sw, "Hello"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if got := dst.String(); got != "Hello" {
		t.Fatalf("expected immediate flush of non-prefix chunk \"Hello\", got %q", got)
	}
	if _, err := io.WriteString(sw, " world!\n"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if got := dst.String(); got != "Hello world!\n" {
		t.Fatalf("expected immediate flush of \"Hello world!\\n\", got %q", got)
	}

	// Partial prefix holds ONLY the proper prefix while flushing preceding safe text immediately.
	if _, err := io.WriteString(sw, "token=sk_live_"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if got := dst.String(); got != "Hello world!\ntoken=" {
		t.Fatalf("expected safe prefix flushed and proper secret prefix held, got %q", got)
	}
	if _, err := io.WriteString(sw, "very_long_secret_token_xyz!"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if got := dst.String(); got != "Hello world!\ntoken=[REDACTED]!" {
		t.Fatalf("expected completed secret redacted immediately, got %q", got)
	}

	// Dynamic SecretProvider update mid-stream picks up newly added secret cleanly.
	provider.Set("sk_live_very_long_secret_token_xyz", "dyn_tok_987654")
	if _, err := io.WriteString(sw, " next=dyn_tok_"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if got := dst.String(); got != "Hello world!\ntoken=[REDACTED]! next=" {
		t.Fatalf("expected dynamic secret prefix held, got %q", got)
	}
	if _, err := io.WriteString(sw, "987654 ok"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if got := dst.String(); got != "Hello world!\ntoken=[REDACTED]! next=[REDACTED] ok" {
		t.Fatalf("unexpected final dynamic stream output: %q", got)
	}

	// Prefix-overlap secrets ("sec" and "secret_123") hold "sec" until disambiguated.
	overlapScrubber := NewScrubber(nil, WithStaticSecrets("sec", "secret_123"))
	var overlapBuf bytes.Buffer
	osw := overlapScrubber.WrapStreamWriter(&overlapBuf)
	_, _ = io.WriteString(osw, "x=sec")
	if overlapBuf.String() != "x=" {
		t.Fatalf("expected \"sec\" held when proper prefix of \"secret_123\", got %q", overlapBuf.String())
	}
	_, _ = io.WriteString(osw, "ret_123!")
	_ = osw.Close()
	if overlapBuf.String() != "x=[REDACTED]!" {
		t.Fatalf("expected full longer overlap redacted, got %q", overlapBuf.String())
	}
}

func TestScrubber_ScrubError(t *testing.T) {
	secret := "sk_live_very_secret_value"
	scrubber := NewScrubber(nil, WithStaticSecrets(secret))

	// nil error
	if got := scrubber.ScrubError(nil); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}

	// *url.Error
	uErr := &url.Error{
		Op:  "Get",
		URL: "https://user:pw@api.example.com/v1?x-amz-signature=sig_123&k=" + url.QueryEscape(secret),
		Err: fmt.Errorf("dial failed with %s: %w", secret, context.DeadlineExceeded),
	}
	scrubbedUErr := scrubber.ScrubError(uErr)
	msg := scrubbedUErr.Error()
	for _, leaked := range []string{"user", "pw", "sig_123", secret, url.QueryEscape(secret)} {
		if strings.Contains(msg, leaked) {
			t.Fatalf("ScrubError leaked %q in %q", leaked, msg)
		}
	}
	var gotURLErr *url.Error
	if !errors.As(scrubbedUErr, &gotURLErr) {
		t.Fatal("expected errors.As(*url.Error) to succeed")
	}
	if !errors.Is(scrubbedUErr, context.DeadlineExceeded) {
		t.Fatal("expected errors.Is(context.DeadlineExceeded) to succeed")
	}

	// Wrapped *domain.PolicyError
	pErr := fmt.Errorf("runtime check: %w", &domain.PolicyError{
		Code: "TEST_CODE",
		Err:  errors.New("bad header with " + secret),
	})
	scrubbedPErr := scrubber.ScrubError(pErr)
	if strings.Contains(scrubbedPErr.Error(), secret) {
		t.Fatalf("ScrubError leaked secret in PolicyError: %q", scrubbedPErr.Error())
	}
	var gotPolicy *domain.PolicyError
	if !errors.As(scrubbedPErr, &gotPolicy) || gotPolicy.Code != "TEST_CODE" {
		t.Fatalf("expected PolicyError code preserved, got %#v", gotPolicy)
	}

	// Uncomparable custom error struct must not panic
	wrappedUncomp := fmt.Errorf("outer: %w", uncomparableErr{tags: []string{"a"}, msg: "clean error"})
	if got := scrubber.ScrubError(wrappedUncomp); got.Error() != "outer: clean error" {
		t.Fatalf("unexpected result for uncomparable error: %v", got)
	}
	wrappedUncompSecret := fmt.Errorf("outer: %w", uncomparableErr{tags: []string{"a"}, msg: "leaked " + secret})
	if got := scrubber.ScrubError(wrappedUncompSecret); strings.Contains(got.Error(), secret) {
		t.Fatalf("expected secret scrubbed from uncomparable error: %v", got)
	}
}

func TestScrubber_ConcurrentDynamicReadsAndUpdates(t *testing.T) {
	provider := &dynamicProvider{}
	provider.Set("initial_secret_123")
	scrubber := NewScrubber(provider)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if j%10 == 0 {
					provider.Set("initial_secret_123", fmt.Sprintf("rot_%d_%d", id, j))
				}
				out := scrubber.ScrubString("token=initial_secret_123 Authorization: Bearer abc")
				if strings.Contains(out, "initial_secret_123") || strings.Contains(out, "abc") {
					t.Errorf("concurrent scrub leaked secret: %q", out)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}
