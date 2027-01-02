package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var validVarNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// PolicyError indicates a request was blocked by a configured safety policy
// (--read-only or host allowlist) rather than a transient network error.
type PolicyError struct {
	Err error
}

func (e *PolicyError) Error() string { return e.Err.Error() }
func (e *PolicyError) Unwrap() error { return e.Err }

// IsReadOnlyMethod reports whether method is safe for --read-only execution.
func IsReadOnlyMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", "GET", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

// IsIdempotentMethod reports whether method is safe or idempotent per RFC 9110
// and therefore eligible for automatic retries by default.
func IsIdempotentMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", "GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE":
		return true
	default:
		return false
	}
}

// EffectiveAllowedHosts returns the active comma-separated host allowlist from cfg or HTTLI_ALLOWED_HOSTS.
func EffectiveAllowedHosts(cfg *Config) string {
	if cfg != nil && strings.TrimSpace(cfg.AllowedHosts) != "" {
		return strings.TrimSpace(cfg.AllowedHosts)
	}
	return strings.TrimSpace(os.Getenv("HTTLI_ALLOWED_HOSTS"))
}

// CheckRequestPolicy validates --read-only method rules and HTTLI_ALLOWED_HOSTS / --allow-hosts restrictions.
func CheckRequestPolicy(cfg *Config, targetURL string) error {
	if cfg == nil {
		return nil
	}
	if cfg.ReadOnly && !IsReadOnlyMethod(cfg.Method) {
		return &PolicyError{Err: fmt.Errorf("blocked by --read-only: method %s is not permitted (allowed: GET, HEAD, OPTIONS)", cfg.Method)}
	}

	allowed := EffectiveAllowedHosts(cfg)
	if allowed == "" {
		return nil
	}

	normalized := targetURL
	if trimmed := strings.TrimSpace(normalized); trimmed != "" && !strings.Contains(trimmed, "://") {
		normalized = "http://" + trimmed
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Host == "" {
		return &PolicyError{Err: fmt.Errorf("blocked by host allowlist: unable to determine target host from URL")}
	}
	return CheckHostAllowed(u.Host, allowed)
}

// CheckHostAllowed verifies host (host or host:port) against a comma-separated allowlist.
// Supports exact hosts (example.com, 127.0.0.1:8080), wildcard ports (127.0.0.1:*), and wildcard subdomains (*.example.com).
func CheckHostAllowed(hostPort, allowlist string) error {
	targetHost, targetPort := splitHostAndPort(hostPort)
	if targetHost == "" {
		return &PolicyError{Err: fmt.Errorf("blocked by host allowlist: empty host")}
	}

	for _, rawPattern := range strings.Split(allowlist, ",") {
		pat := strings.ToLower(strings.TrimSpace(rawPattern))
		if pat == "" {
			continue
		}
		if pat == "*" {
			return nil
		}
		patHost, patPort := splitHostAndPort(pat)
		if !hostMatchesPattern(targetHost, patHost) {
			continue
		}
		if patPort == "" || patPort == "*" || patPort == targetPort {
			return nil
		}
	}

	return &PolicyError{Err: fmt.Errorf("blocked by host allowlist: host %q is not in allowed hosts (%s)", hostPort, allowlist)}
}

func splitHostAndPort(hp string) (string, string) {
	hp = strings.ToLower(strings.TrimSpace(hp))
	if hp == "" {
		return "", ""
	}
	if strings.Contains(hp, ":") {
		if h, p, err := net.SplitHostPort(hp); err == nil {
			return strings.Trim(h, "[]"), p
		}
	}
	return strings.Trim(hp, "[]"), ""
}

func hostMatchesPattern(host, pattern string) bool {
	if pattern == "*" || host == pattern {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return false
}

// ParseCaptureSpec parses a VAR=.path or VAR=status specification for --capture.
func ParseCaptureSpec(spec string) (varName, expr string, err error) {
	k, v, ok := strings.Cut(spec, "=")
	if !ok {
		return "", "", fmt.Errorf("invalid --capture %q: expected VAR=.path (e.g. API_TOKEN=.data.token)", spec)
	}
	varName = strings.TrimSpace(k)
	expr = strings.TrimSpace(v)
	if !validVarNameRe.MatchString(varName) {
		return "", "", fmt.Errorf("invalid --capture variable name %q: must match [A-Za-z_][A-Za-z0-9_]*", varName)
	}
	if expr == "" || (!strings.HasPrefix(expr, ".") && expr != "status") {
		return "", "", fmt.Errorf("invalid --capture expression %q: expected '.json.path' or 'status'", expr)
	}
	return varName, expr, nil
}

// ValidateAssertExpr checks that an --assert expression has valid basic structure.
func ValidateAssertExpr(expr string) error {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return fmt.Errorf("--assert expression cannot be empty")
	}
	for _, op := range []string{">=", "<=", "!=", "==", "~=", ">", "<", "="} {
		if idx := strings.Index(trimmed, op); idx != -1 {
			lhs := strings.TrimSpace(trimmed[:idx])
			if lhs == "" {
				return fmt.Errorf("invalid --assert %q: missing left-hand side", expr)
			}
			return validateAssertTarget(lhs, expr)
		}
	}
	target := strings.TrimSpace(strings.TrimPrefix(trimmed, "!"))
	return validateAssertTarget(target, expr)
}

func validateAssertTarget(lhs, full string) error {
	switch lhs {
	case "status", "duration_ms", "ttfb_ms", "ttfe_ms", "ttft_ms",
		"connect_ms", "events", "empty_events", "invalid_events",
		"tokens", "longest_stall_ms", "termination", "input_tokens", "output_tokens",
		"error_events", "finish_reason", "stop_reason", "truncated", "cached_tokens", "reasoning_tokens":
		return nil
	default:
		if strings.HasPrefix(lhs, ".") && len(lhs) > 1 {
			return nil
		}
		return fmt.Errorf("invalid --assert target %q in %q", lhs, full)
	}
}

// UsageSpec defines JSON paths used to extract input/output token counts from responses or streams.
type UsageSpec struct {
	InputPaths     []string
	OutputPaths    []string
	CachedPaths    []string
	ReasoningPaths []string
}

// ParseUsageSpec resolves a --usage adapter preset (openai, anthropic, ollama, gemini)
// or explicit comma-separated JSON dot-paths (.in.path,.out.path or .out.path).
func ParseUsageSpec(raw string) (*UsageSpec, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil, nil
	}
	switch strings.ToLower(v) {
	case "openai":
		return &UsageSpec{
			InputPaths:     []string{".usage.prompt_tokens", ".usage.input_tokens", ".response.usage.input_tokens"},
			OutputPaths:    []string{".usage.completion_tokens", ".usage.output_tokens", ".response.usage.output_tokens"},
			CachedPaths:    []string{".usage.prompt_tokens_details.cached_tokens", ".usage.input_tokens_details.cached_tokens", ".response.usage.input_tokens_details.cached_tokens"},
			ReasoningPaths: []string{".usage.completion_tokens_details.reasoning_tokens", ".usage.output_tokens_details.reasoning_tokens", ".response.usage.output_tokens_details.reasoning_tokens"},
		}, nil
	case "anthropic":
		return &UsageSpec{
			InputPaths:  []string{".message.usage.input_tokens", ".usage.input_tokens"},
			OutputPaths: []string{".usage.output_tokens"},
			CachedPaths: []string{".usage.cache_read_input_tokens", ".message.usage.cache_read_input_tokens"},
		}, nil
	case "ollama":
		return &UsageSpec{
			InputPaths:  []string{".prompt_eval_count"},
			OutputPaths: []string{".eval_count"},
		}, nil
	case "gemini":
		return &UsageSpec{
			InputPaths:     []string{".usageMetadata.promptTokenCount"},
			OutputPaths:    []string{".usageMetadata.candidatesTokenCount"},
			CachedPaths:    []string{".usageMetadata.cachedContentTokenCount"},
			ReasoningPaths: []string{".usageMetadata.thoughtsTokenCount"},
		}, nil
	}

	if strings.Contains(v, ",") {
		inPath, outPath, _ := strings.Cut(v, ",")
		inPath = strings.TrimSpace(inPath)
		outPath = strings.TrimSpace(outPath)
		if (inPath == "" && outPath == "") ||
			(inPath != "" && !strings.HasPrefix(inPath, ".")) ||
			(outPath != "" && !strings.HasPrefix(outPath, ".")) {
			return nil, fmt.Errorf("invalid --usage spec %q: use preset (openai, anthropic, ollama, gemini) or '.in.path,.out.path'", raw)
		}
		spec := &UsageSpec{}
		if inPath != "" {
			spec.InputPaths = []string{inPath}
		}
		if outPath != "" {
			spec.OutputPaths = []string{outPath}
		}
		return spec, nil
	}

	if strings.HasPrefix(v, ".") && len(v) > 1 {
		return &UsageSpec{OutputPaths: []string{v}}, nil
	}
	return nil, fmt.Errorf("invalid --usage spec %q: use openai, anthropic, ollama, gemini, or '.in.path,.out.path'", raw)
}

// IsLikelyURLTarget reports whether a positional CLI argument looks like an HTTP target
// (explicit scheme, localhost[:port]/path, or 127.0.0.1[:port]/path) rather than a subcommand or collection name.
func IsLikelyURLTarget(arg string) bool {
	if arg == "" || strings.HasPrefix(arg, "-") {
		return false
	}
	return strings.Contains(arg, "://") ||
		arg == "localhost" ||
		strings.HasPrefix(arg, "localhost:") ||
		strings.HasPrefix(arg, "localhost/") ||
		arg == "127.0.0.1" ||
		strings.HasPrefix(arg, "127.0.0.1:") ||
		strings.HasPrefix(arg, "127.0.0.1/")
}
