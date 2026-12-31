package runtime

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
)

var (
	templateVarRe  = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_]+)\s*\}\}`)
	validEnvNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// ValidateEnvName validates an environment name.
// Empty or whitespace-only names are permitted. Names containing path separators or leading dots
// are rejected with *domain.PolicyError (LOCAL_FILES_BLOCKED); other invalid names return domain.ErrValidation.
func ValidateEnvName(envName string) error {
	trimmed := strings.TrimSpace(envName)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsAny(trimmed, "/\\") || strings.HasPrefix(trimmed, ".") {
		return &domain.PolicyError{
			Code: "LOCAL_FILES_BLOCKED",
			Err:  fmt.Errorf("local .env file reference or path %q is blocked as an environment name", envName),
		}
	}
	if !validEnvNameRe.MatchString(trimmed) {
		return fmt.Errorf("%w: invalid environment name %q", domain.ErrValidation, envName)
	}
	return nil
}

// ValidateRuntimePolicy enforces [C2] runtime security boundaries on cfg under ctx:
//   - When Policy.AllowLocalFiles is false: blocks @file, @- stdin, -f/BodyFile,
//     --cacert file paths, -o/OutputFile paths, local .env* references, and host HTTLI_ALLOWED_HOSTS.
//   - Denies -k/--insecure when !Policy.AllowInsecureTLS, or for non-admin/non-owner roles
//     on secret-bearing requests.
//   - Enforces read-only HTTP methods when Policy.ReadOnly or cfg.ReadOnly is set.
//   - Enforces effective host allowlist restrictions.
func ValidateRuntimePolicy(ctx *Context, cfg *config.Config) error {
	if cfg == nil {
		return nil
	}

	var policy domain.SecurityPolicy
	var env *EnvScope
	if ctx != nil {
		policy = ctx.Policy
		env = ctx.Env
	}

	if !policy.AllowLocalFiles {
		if cfg.Body == "@-" {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("stdin request body '@-' is blocked when AllowLocalFiles is false"),
			}
		}
		if strings.HasPrefix(cfg.Body, "@") {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("local file request body %q is blocked when AllowLocalFiles is false", cfg.Body),
			}
		}
		if strings.TrimSpace(cfg.BodyFile) != "" {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("request body file (-f/--file) %q is blocked when AllowLocalFiles is false", cfg.BodyFile),
			}
		}
		if strings.TrimSpace(cfg.CACert) != "" {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("--cacert file path %q is blocked when AllowLocalFiles is false", cfg.CACert),
			}
		}
		if strings.TrimSpace(cfg.OutputFile) != "" {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("output file (-o/--output) %q is blocked when AllowLocalFiles is false", cfg.OutputFile),
			}
		}
	}

	if err := ValidateEnvName(cfg.Env); err != nil {
		return err
	}

	if err := validateEffectiveInsecureTLS(policy, env, cfg, cfg.Insecure); err != nil {
		return err
	}

	if (policy.ReadOnly || cfg.ReadOnly) && !config.IsReadOnlyMethod(cfg.Method) {
		return &domain.PolicyError{
			Code: "READ_ONLY_DENIED",
			Err:  fmt.Errorf("blocked by --read-only policy: method %s is not permitted (allowed: GET, HEAD, OPTIONS)", cfg.Method),
		}
	}

	if strings.TrimSpace(policy.AllowedHosts) != "" && strings.TrimSpace(cfg.URL) != "" {
		if err := CheckTargetURLAllowed(cfg.URL, policy.AllowedHosts, env, cfg.IgnoreMissingEnv); err != nil {
			return err
		}
	}

	allowed := effectiveAllowedHosts(ctx, cfg)
	if allowed != "" && allowed != strings.TrimSpace(policy.AllowedHosts) && strings.TrimSpace(cfg.URL) != "" {
		if err := CheckTargetURLAllowed(cfg.URL, allowed, env, cfg.IgnoreMissingEnv); err != nil {
			return err
		}
	}

	return nil
}

// ValidateProfileTLS enforces TLS policy rules across both cfg and an optional ConnectionProfile's TLSProfile.
// It checks local certificate file path usage when AllowLocalFiles is false, and enforces AllowInsecureTLS
// as well as non-privileged secret-bearing restrictions against the effective insecure flag
// (cfg.Insecure || (tlsProfile != nil && tlsProfile.Insecure)).
func ValidateProfileTLS(ctx *Context, cfg *config.Config, tlsProfile *domain.TLSProfile) error {
	var policy domain.SecurityPolicy
	var env *EnvScope
	if ctx != nil {
		policy = ctx.Policy
		env = ctx.Env
	}

	if !policy.AllowLocalFiles {
		if cfg != nil && strings.TrimSpace(cfg.CACert) != "" {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("--cacert file path %q is blocked when AllowLocalFiles is false", cfg.CACert),
			}
		}
		if tlsProfile != nil {
			if strings.TrimSpace(tlsProfile.CACert) != "" ||
				strings.TrimSpace(tlsProfile.ClientCert) != "" ||
				strings.TrimSpace(tlsProfile.ClientKey) != "" {
				return &domain.PolicyError{
					Code: "LOCAL_FILES_BLOCKED",
					Err:  fmt.Errorf("connection TLS file paths (cacert/client_cert/client_key) are blocked when AllowLocalFiles is false"),
				}
			}
		}
	}

	effectiveInsecure := (cfg != nil && cfg.Insecure) || (tlsProfile != nil && tlsProfile.Insecure)
	return validateEffectiveInsecureTLS(policy, env, cfg, effectiveInsecure)
}

func validateEffectiveInsecureTLS(policy domain.SecurityPolicy, env *EnvScope, cfg *config.Config, insecure bool) error {
	if !insecure {
		return nil
	}
	if !policy.AllowInsecureTLS {
		return &domain.PolicyError{
			Code: "INSECURE_TLS_DENIED",
			Err:  fmt.Errorf("--insecure (-k) / insecure TLS is blocked by security policy"),
		}
	}
	if !isPrivilegedTLSRole(policy.Role) && IsSecretBearingRequest(cfg, env) {
		return &domain.PolicyError{
			Code: "INSECURE_TLS_SECRET_DENIED",
			Err:  fmt.Errorf("--insecure (-k) / insecure TLS is denied for role %q on secret-bearing requests", policy.Role),
		}
	}
	return nil
}

// CheckTargetURLAllowed validates targetURL against a comma-separated host allowlist.
// Any host rejection or unparseable URL returns *domain.PolicyError.
func CheckTargetURLAllowed(targetURL, allowlist string, env *EnvScope, ignoreMissing bool) error {
	if strings.TrimSpace(allowlist) == "" {
		return nil
	}

	candidate := targetURL
	if strings.Contains(candidate, "{{") && env != nil {
		resolved, err := env.Interpolate(candidate, ignoreMissing)
		if err != nil {
			return &domain.PolicyError{
				Code: "HOST_NOT_ALLOWED",
				Err:  fmt.Errorf("blocked by host allowlist: unable to resolve URL templates: %w", err),
			}
		}
		candidate = resolved
	}

	normalized := strings.TrimSpace(candidate)
	if normalized != "" && !strings.Contains(normalized, "://") {
		normalized = "http://" + normalized
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Host == "" {
		return &domain.PolicyError{
			Code: "HOST_NOT_ALLOWED",
			Err:  fmt.Errorf("blocked by host allowlist: unable to determine target host from URL"),
		}
	}
	if err := config.CheckHostAllowed(u.Host, allowlist); err != nil {
		return &domain.PolicyError{
			Code: "HOST_NOT_ALLOWED",
			Err:  err,
		}
	}
	return nil
}

// IsSecretBearingRequest reports whether cfg carries credentials directly, via sensitive headers/params/body,
// via {{VAR}} references to secret EnvScope keys, or via active resolved secret substrings.
func IsSecretBearingRequest(cfg *config.Config, env *EnvScope) bool {
	if cfg == nil {
		return false
	}

	if strings.TrimSpace(cfg.BearerToken) != "" || strings.TrimSpace(cfg.BasicAuth) != "" {
		return true
	}

	for k, v := range cfg.Headers {
		if strings.TrimSpace(v) != "" && redact.IsSensitiveHeader(k) {
			return true
		}
	}

	if cfg.URL != "" {
		if config.SanitizeURL(cfg.URL) != cfg.URL || urlHasSensitiveParam(cfg.URL) {
			return true
		}
	}

	if cfg.Body != "" {
		if config.ValidateNoLiteralBodySecrets(cfg.Body, cfg.Headers) != nil {
			return true
		}
		if config.MaskBodyForDisplay(cfg.Body, cfg.Headers) != cfg.Body {
			return true
		}
	}

	if env != nil {
		if containsSecretTemplateRef(cfg.URL, env) ||
			containsSecretTemplateRef(cfg.Body, env) ||
			containsSecretTemplateRef(cfg.BearerToken, env) ||
			containsSecretTemplateRef(cfg.BasicAuth, env) {
			return true
		}
		for _, v := range cfg.Headers {
			if containsSecretTemplateRef(v, env) {
				return true
			}
		}

		secrets := env.SecretValues()
		if len(secrets) > 0 {
			for _, sec := range secrets {
				if sec == "" {
					continue
				}
				if containsSecretSubstring(cfg.URL, sec) ||
					containsSecretSubstring(cfg.Body, sec) ||
					containsSecretSubstring(cfg.BearerToken, sec) ||
					containsSecretSubstring(cfg.BasicAuth, sec) {
					return true
				}
				for _, v := range cfg.Headers {
					if containsSecretSubstring(v, sec) {
						return true
					}
				}
			}
		}
	}

	return false
}

func isPrivilegedTLSRole(role string) bool {
	return role == domain.RoleAdmin || role == domain.RoleOwner
}

func effectiveAllowedHosts(ctx *Context, cfg *config.Config) string {
	if ctx != nil {
		return ctx.EffectiveAllowedHosts(cfg)
	}
	if cfg != nil && strings.TrimSpace(cfg.AllowedHosts) != "" {
		return strings.TrimSpace(cfg.AllowedHosts)
	}
	// Fail closed: with nil Context, AllowLocalFiles/AllowProcessEnv are false so host HTTLI_ALLOWED_HOSTS is ignored.
	return ""
}

func urlHasSensitiveParam(rawURL string) bool {
	qIdx := strings.Index(rawURL, "?")
	if qIdx == -1 {
		return false
	}
	query := rawURL[qIdx+1:]
	if fragIdx := strings.Index(query, "#"); fragIdx != -1 {
		query = query[:fragIdx]
	}
	for _, pair := range strings.Split(query, "&") {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[1]) == "" {
			continue
		}
		key := kv[0]
		if dec, err := url.QueryUnescape(key); err == nil {
			key = dec
		}
		if redact.IsSensitiveParam(key) {
			return true
		}
	}
	return false
}

func containsSecretTemplateRef(s string, env *EnvScope) bool {
	if s == "" || env == nil || !strings.Contains(s, "{{") {
		return false
	}
	matches := templateVarRe.FindAllStringSubmatch(s, -1)
	for _, m := range matches {
		if len(m) > 1 && env.IsSecret(m[1]) {
			return true
		}
	}
	return false
}

func containsSecretSubstring(haystack, secret string) bool {
	if haystack == "" || secret == "" {
		return false
	}
	if strings.Contains(haystack, secret) {
		return true
	}
	if qe := url.QueryEscape(secret); qe != "" && strings.Contains(haystack, qe) {
		return true
	}
	if pe := url.PathEscape(secret); pe != "" && strings.Contains(haystack, pe) {
		return true
	}
	return false
}

// HostAllowedHostsEnvBlocked reports whether host HTTLI_ALLOWED_HOSTS is set while blocked by policy.
// Useful for diagnostics or audit logging when AllowLocalFiles is false.
func HostAllowedHostsEnvBlocked(policy domain.SecurityPolicy) bool {
	if policy.AllowLocalFiles {
		return false
	}
	return strings.TrimSpace(os.Getenv(hostAllowedHostsEnvKey)) != ""
}
