package redact

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"

	"github.com/I-invincib1e/httli/internal/domain"
)

// SecretString wraps sensitive credential text so fmt formatting (%v, %+v, %#v),
// JSON marshaling, and text marshaling always emit "[REDACTED]" instead of leaking plaintext.
// Callers must explicitly invoke Expose() to retrieve the underlying secret.
type SecretString struct {
	value string
}

// NewSecretString constructs a SecretString holding v.
func NewSecretString(v string) SecretString {
	return SecretString{value: v}
}

// Expose returns the underlying secret value. Use only at verified sink boundaries.
func (s SecretString) Expose() string {
	return s.value
}

// IsEmpty reports whether the wrapped secret is empty.
func (s SecretString) IsEmpty() bool {
	return s.value == ""
}

// Len returns the byte length of the wrapped secret.
func (s SecretString) Len() int {
	return len(s.value)
}

// Equal performs a constant-time comparison against other.
func (s SecretString) Equal(other SecretString) bool {
	if len(s.value) != len(other.value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.value), []byte(other.value)) == 1
}

// String implements fmt.Stringer without revealing plaintext.
func (s SecretString) String() string {
	if s.value == "" {
		return ""
	}
	return DefaultMask
}

// GoString implements fmt.GoStringer without revealing plaintext.
func (s SecretString) GoString() string {
	if s.value == "" {
		return "redact.SecretString{}"
	}
	return fmt.Sprintf("redact.SecretString(%q)", DefaultMask)
}

// MarshalText implements encoding.TextMarshaler without revealing plaintext.
func (s SecretString) MarshalText() ([]byte, error) {
	if s.value == "" {
		return nil, nil
	}
	return []byte(DefaultMask), nil
}

// UnmarshalText populates SecretString from plain text bytes.
func (s *SecretString) UnmarshalText(text []byte) error {
	s.value = string(text)
	return nil
}

// MarshalJSON implements json.Marshaler without revealing plaintext.
func (s SecretString) MarshalJSON() ([]byte, error) {
	if s.value == "" {
		return json.Marshal("")
	}
	return json.Marshal(DefaultMask)
}

// UnmarshalJSON decodes a JSON string (or null) into SecretString.
func (s *SecretString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		s.value = ""
		return nil
	}
	var plain string
	if err := json.Unmarshal(trimmed, &plain); err != nil {
		return err
	}
	s.value = plain
	return nil
}

// Scrubbed wraps a value whose sensitive fields have passed through a domain.SecretScrubber
// boundary. Keeping the inner field unexported enforces boundary sanitization via Scrub* constructors.
type Scrubbed[T any] struct {
	val T
}

// Value returns the wrapped scrubbed payload.
func (s Scrubbed[T]) Value() T {
	return s.val
}

// MarshalJSON serializes the scrubbed payload directly.
func (s Scrubbed[T]) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.val)
}

// ScrubRunResult scrubs status, headers, and body in res and wraps it in Scrubbed.
func ScrubRunResult(res *domain.RunResult, scrubber domain.SecretScrubber) Scrubbed[*domain.RunResult] {
	if res == nil {
		return Scrubbed[*domain.RunResult]{}
	}
	cp := *res
	if len(res.Body) > 0 {
		cp.Body = append([]byte(nil), res.Body...)
		if scrubber != nil {
			cp.Body = scrubber.ScrubBytes(cp.Body)
		}
	}
	if scrubber != nil {
		cp.Status = scrubber.ScrubString(cp.Status)
	}
	if res.Headers != nil {
		hdrs := make(map[string][]string, len(res.Headers))
		for k, vals := range res.Headers {
			copied := make([]string, len(vals))
			for i, v := range vals {
				if scrubber != nil {
					v = scrubber.ScrubString(v)
				}
				copied[i] = v
			}
			hdrs[k] = copied
		}
		cp.Headers = hdrs
	}
	return Scrubbed[*domain.RunResult]{val: &cp}
}

// ScrubStreamChunk scrubs event metadata, bytes, error text, and nested summary in chunk.
func ScrubStreamChunk(chunk domain.StreamChunk, scrubber domain.SecretScrubber) Scrubbed[domain.StreamChunk] {
	out := chunk
	if len(chunk.Data) > 0 {
		out.Data = append([]byte(nil), chunk.Data...)
		if scrubber != nil {
			out.Data = scrubber.ScrubBytes(out.Data)
		}
	}
	if scrubber != nil {
		out.Event = scrubber.ScrubString(out.Event)
		out.ID = scrubber.ScrubString(out.ID)
		out.Err = scrubber.ScrubString(out.Err)
	}
	if chunk.Summary != nil {
		out.Summary = ScrubRunResult(chunk.Summary, scrubber).Value()
	}
	return Scrubbed[domain.StreamChunk]{val: out}
}

// ScrubAuditEvent scrubs identifiers and summary metadata on ev.
func ScrubAuditEvent(ev domain.AuditEvent, scrubber domain.SecretScrubber) Scrubbed[domain.AuditEvent] {
	out := ev
	if scrubber != nil {
		out.TargetID = scrubber.ScrubString(out.TargetID)
		out.Action = scrubber.ScrubString(out.Action)
		out.Outcome = scrubber.ScrubString(out.Outcome)
		if ev.Summary != nil {
			cp := make(map[string]string, len(ev.Summary))
			for k, v := range ev.Summary {
				cp[k] = scrubber.ScrubString(v)
			}
			out.Summary = cp
		}
	}
	return Scrubbed[domain.AuditEvent]{val: out}
}

// ScrubMaskedEnvVar scrubs non-secret display values and wraps the result in Scrubbed.
func ScrubMaskedEnvVar(v domain.EnvVarRecord, scrubber domain.SecretScrubber) Scrubbed[domain.MaskedEnvVar] {
	maskedVal := "***"
	if !v.IsSecret {
		maskedVal = v.PlainValue
		if scrubber != nil {
			maskedVal = scrubber.ScrubString(maskedVal)
		}
	}
	return Scrubbed[domain.MaskedEnvVar]{val: domain.MaskedEnvVar{
		Key:       v.Key,
		EnvName:   v.EnvName,
		Scope:     v.Scope,
		IsSecret:  v.IsSecret,
		AdminOnly: v.AdminOnly,
		Masked:    maskedVal,
		Version:   v.Version,
		UpdatedBy: v.UpdatedBy,
		UpdatedAt: v.UpdatedAt,
	}}
}

// ScrubJSONPayload marshals v to JSON and passes the encoded JSON bytes through scrubber.
func ScrubJSONPayload[T any](v T, scrubber domain.SecretScrubber) (Scrubbed[json.RawMessage], error) {
	data, err := json.Marshal(v)
	if err != nil {
		return Scrubbed[json.RawMessage]{}, err
	}
	if scrubber != nil {
		data = scrubber.ScrubBytes(data)
	}
	if len(data) == 0 {
		data = []byte("null")
	}
	return Scrubbed[json.RawMessage]{val: json.RawMessage(data)}, nil
}

// ScrubMCPPayload scrubs an MCP tool response payload before emission.
func ScrubMCPPayload[T any](v T, scrubber domain.SecretScrubber) (Scrubbed[json.RawMessage], error) {
	return ScrubJSONPayload(v, scrubber)
}
