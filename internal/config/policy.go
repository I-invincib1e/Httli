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

// IsReadOnlyMethod reports whether method is safe for --read-only execution.
func IsReadOnlyMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", "GET", "HEAD", "OPTIONS":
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
		return fmt.Errorf("blocked by --read-only: method %s is not permitted (allowed: GET, HEAD, OPTIONS)", cfg.Method)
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
		return fmt.Errorf("blocked by host allowlist: unable to determine target host from URL")
	}
	return CheckHostAllowed(u.Host, allowed)
}

// CheckHostAllowed verifies host (host or host:port) against a comma-separated allowlist.
// Supports exact hosts (example.com, 127.0.0.1:8080), wildcard ports (127.0.0.1:*), and wildcard subdomains (*.example.com).
func CheckHostAllowed(hostPort, allowlist string) error {
	targetHost, targetPort := splitHostAndPort(hostPort)
	if targetHost == "" {
		return fmt.Errorf("blocked by host allowlist: empty host")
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

	return fmt.Errorf("blocked by host allowlist: host %q is not in allowed hosts (%s)", hostPort, allowlist)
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
	return validateAssertTarget(trimmed, expr)
}

func validateAssertTarget(lhs, full string) error {
	switch lhs {
	case "status", "duration_ms", "ttfb_ms", "ttfe_ms", "ttft_ms":
		return nil
	default:
		if strings.HasPrefix(lhs, ".") && len(lhs) > 1 {
			return nil
		}
		return fmt.Errorf("invalid --assert target %q in %q (use status, duration_ms, ttfb_ms, ttfe_ms, ttft_ms, or .json.path)", lhs, full)
	}
}
