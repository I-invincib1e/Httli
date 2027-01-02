package runtime

import (
	"fmt"
	"strings"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
)

// ApplySafeOverrides applies display, output-budget, and tighter-timeout overrides onto cfg.
// These overrides are permitted even for runner/MCP roles, though attempts to widen an
// existing positive timeout are rejected with *domain.PolicyError.
func ApplySafeOverrides(cfg *config.Config, safe *domain.SafeOverrides) error {
	if cfg == nil || safe == nil {
		return nil
	}

	if safe.Format != "" && safe.Format != "json" {
		return fmt.Errorf("%w: unsupported format %q (supported: json)", domain.ErrValidation, safe.Format)
	}
	if safe.MaxBytes < 0 {
		return fmt.Errorf("%w: --max-bytes cannot be negative", domain.ErrValidation)
	}
	if safe.Timeout < 0 {
		return fmt.Errorf("%w: --timeout cannot be negative", domain.ErrValidation)
	}
	if safe.Timeout > 0 && cfg.Timeout > 0 && safe.Timeout > cfg.Timeout {
		return &domain.PolicyError{
			Code: "TIMEOUT_OVERRIDE_DENIED",
			Err:  fmt.Errorf("timeout override %s exceeds configured timeout %s; only tighter timeouts are permitted", safe.Timeout, cfg.Timeout),
		}
	}
	if safe.Shape && strings.TrimSpace(safe.Extract) != "" {
		return fmt.Errorf("%w: --shape and --extract cannot be combined", domain.ErrValidation)
	}

	if safe.Format != "" {
		cfg.Format = safe.Format
	}
	if safe.MaxBytes > 0 {
		cfg.MaxBytes = safe.MaxBytes
	}
	if safe.Silent {
		cfg.Silent = true
	}
	if safe.Quiet {
		cfg.Quiet = true
	}
	if safe.Raw {
		cfg.Raw = true
	}
	if safe.StatusOnly {
		cfg.StatusOnly = true
	}
	if safe.Shape {
		cfg.Shape = true
		setConfigFlag(cfg, "shape")
	}
	if ext := strings.TrimSpace(safe.Extract); ext != "" {
		cfg.Extract = ext
		setConfigFlag(cfg, "extract")
	}
	if safe.Timeout > 0 {
		cfg.Timeout = safe.Timeout
		setConfigFlag(cfg, "timeout")
	}
	return nil
}

// HasPrivilegedMutators reports whether m contains any request-mutating field.
func HasPrivilegedMutators(m *domain.PrivilegedMutators) bool {
	if m == nil {
		return false
	}
	return m.Method != nil ||
		m.URL != nil ||
		len(m.Headers) > 0 ||
		m.Body != nil ||
		m.AllowedHosts != nil ||
		m.Env != nil ||
		m.Insecure != nil ||
		m.CACert != nil ||
		m.FollowRedirects != nil ||
		len(m.Capture) > 0
}

// ApplyPrivilegedMutators enforces [C1] and [C2] before mutating cfg with request-altering overrides.
// Any non-empty PrivilegedMutators are rejected with *domain.PolicyError when Policy.Role == domain.RoleRunner
// (or RoleViewer) or when !Policy.AllowPrivilegedMutators.
func ApplyPrivilegedMutators(cfg *config.Config, policy domain.SecurityPolicy, env *EnvScope, mutators *domain.PrivilegedMutators) error {
	if cfg == nil || !HasPrivilegedMutators(mutators) {
		return nil
	}

	if policy.Role == domain.RoleRunner || policy.Role == domain.RoleViewer {
		return &domain.PolicyError{
			Code: "PRIVILEGED_MUTATOR_DENIED",
			Err:  fmt.Errorf("privileged mutators are not allowed for role %q", policy.Role),
		}
	}
	if !policy.AllowPrivilegedMutators {
		return &domain.PolicyError{
			Code: "PRIVILEGED_MUTATOR_DENIED",
			Err:  fmt.Errorf("privileged mutators are disabled by security policy"),
		}
	}

	cand := CloneConfig(cfg)

	if mutators.Method != nil {
		cand.Method = strings.ToUpper(strings.TrimSpace(*mutators.Method))
	}
	if mutators.URL != nil {
		cand.URL = *mutators.URL
	}
	if len(mutators.Headers) > 0 {
		if cand.Headers == nil {
			cand.Headers = make(map[string]string, len(mutators.Headers))
		}
		for k, v := range mutators.Headers {
			config.SetHeaderCaseInsensitive(cand.Headers, k, v)
		}
	}
	if mutators.Body != nil {
		cand.Body = *mutators.Body
	}
	if mutators.AllowedHosts != nil {
		cand.AllowedHosts = *mutators.AllowedHosts
	}
	if mutators.Env != nil {
		cand.Env = *mutators.Env
	}
	if mutators.Insecure != nil {
		cand.Insecure = *mutators.Insecure
	}
	if mutators.CACert != nil {
		cand.CACert = *mutators.CACert
	}
	if mutators.FollowRedirects != nil {
		cand.FollowRedirects = *mutators.FollowRedirects
	}
	if len(mutators.Capture) > 0 {
		for _, spec := range mutators.Capture {
			if _, _, err := config.ParseCaptureSpec(spec); err != nil {
				return fmt.Errorf("%w: %v", domain.ErrValidation, err)
			}
		}
		cand.Capture = append([]string(nil), mutators.Capture...)
	}

	if !policy.AllowLocalFiles {
		if mutators.Body != nil && (cand.Body == "@-" || strings.HasPrefix(cand.Body, "@")) {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("local body input %q is blocked when AllowLocalFiles is false", cand.Body),
			}
		}
		if mutators.CACert != nil && strings.TrimSpace(cand.CACert) != "" {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("--cacert file path %q is blocked when AllowLocalFiles is false", cand.CACert),
			}
		}
	}

	if mutators.Env != nil {
		if err := ValidateEnvName(cand.Env); err != nil {
			return err
		}
		cand.Env = strings.TrimSpace(cand.Env)
	}

	if mutators.Insecure != nil && *mutators.Insecure {
		if !policy.AllowInsecureTLS {
			return &domain.PolicyError{
				Code: "INSECURE_TLS_DENIED",
				Err:  fmt.Errorf("--insecure (-k) is blocked by security policy"),
			}
		}
		if !isPrivilegedTLSRole(policy.Role) && IsSecretBearingRequest(cand, env) {
			return &domain.PolicyError{
				Code: "INSECURE_TLS_SECRET_DENIED",
				Err:  fmt.Errorf("--insecure (-k) is denied for role %q on secret-bearing requests", policy.Role),
			}
		}
	}

	if (policy.ReadOnly || cand.ReadOnly) && !config.IsReadOnlyMethod(cand.Method) {
		return &domain.PolicyError{
			Code: "READ_ONLY_DENIED",
			Err:  fmt.Errorf("blocked by --read-only policy: method %s is not permitted (allowed: GET, HEAD, OPTIONS)", cand.Method),
		}
	}

	*cfg = *cand
	return nil
}

// ApplyOverrides atomically applies privileged mutators (when authorized), safe overrides,
// and validates runtime policy constraints [C1] and [C2] against ctx.
func ApplyOverrides(ctx *Context, cfg *config.Config, safe *domain.SafeOverrides, mutators *domain.PrivilegedMutators) error {
	if cfg == nil {
		return nil
	}

	var policy domain.SecurityPolicy
	var env *EnvScope
	if ctx != nil {
		policy = ctx.Policy
		env = ctx.Env
	}

	cand := CloneConfig(cfg)
	if err := ApplyPrivilegedMutators(cand, policy, env, mutators); err != nil {
		return err
	}
	if err := ApplySafeOverrides(cand, safe); err != nil {
		return err
	}
	if err := ValidateRuntimePolicy(ctx, cand); err != nil {
		return err
	}

	*cfg = *cand
	return nil
}

// SplitConfigOverrides splits a parsed CLI override Config into SafeOverrides and PrivilegedMutators.
func SplitConfigOverrides(runCfg *config.Config) (domain.SafeOverrides, domain.PrivilegedMutators) {
	var safe domain.SafeOverrides
	var mut domain.PrivilegedMutators
	if runCfg == nil {
		return safe, mut
	}

	if runCfg.SetFlags != nil {
		if runCfg.HasFlag("format") {
			safe.Format = runCfg.Format
		}
		if runCfg.HasFlag("max-bytes") {
			safe.MaxBytes = runCfg.MaxBytes
		}
		if runCfg.HasFlag("silent") {
			safe.Silent = runCfg.Silent
		}
		if runCfg.HasFlag("quiet") {
			safe.Quiet = runCfg.Quiet
		}
		if runCfg.HasFlag("raw") {
			safe.Raw = runCfg.Raw
		}
		if runCfg.HasFlag("status-only") {
			safe.StatusOnly = runCfg.StatusOnly
		}
		if runCfg.HasFlag("shape") {
			safe.Shape = runCfg.Shape
		}
		if runCfg.HasFlag("extract") {
			safe.Extract = runCfg.Extract
		}
		if runCfg.HasFlag("timeout") {
			safe.Timeout = runCfg.Timeout
		}

		if runCfg.HasFlag("method") {
			v := runCfg.Method
			mut.Method = &v
		}
		if runCfg.HasFlag("url") {
			v := runCfg.URL
			mut.URL = &v
		}
		if len(runCfg.Headers) > 0 {
			mut.Headers = make(map[string]string, len(runCfg.Headers))
			for k, v := range runCfg.Headers {
				mut.Headers[k] = v
			}
		}
		if runCfg.HasFlag("data") || runCfg.HasFlag("file") {
			v := runCfg.Body
			mut.Body = &v
		}
		if runCfg.HasFlag("allow-hosts") {
			v := runCfg.AllowedHosts
			mut.AllowedHosts = &v
		}
		if runCfg.HasFlag("env") {
			v := runCfg.Env
			mut.Env = &v
		}
		if runCfg.HasFlag("insecure") {
			v := runCfg.Insecure
			mut.Insecure = &v
		}
		if runCfg.HasFlag("cacert") {
			v := runCfg.CACert
			mut.CACert = &v
		}
		if runCfg.HasFlag("follow") {
			v := runCfg.FollowRedirects
			mut.FollowRedirects = &v
		}
		if runCfg.HasFlag("capture") {
			mut.Capture = append([]string(nil), runCfg.Capture...)
		}
		return safe, mut
	}

	// Fallback when runCfg was constructed directly as a Go struct without SetFlags.
	safe.Format = runCfg.Format
	safe.MaxBytes = runCfg.MaxBytes
	safe.Silent = runCfg.Silent
	safe.Quiet = runCfg.Quiet
	safe.Raw = runCfg.Raw
	safe.StatusOnly = runCfg.StatusOnly
	if runCfg.Timeout != 0 && runCfg.Timeout != 30*time.Second {
		safe.Timeout = runCfg.Timeout
	}

	if runCfg.Method != "" {
		v := runCfg.Method
		mut.Method = &v
	}
	if runCfg.URL != "" {
		v := runCfg.URL
		mut.URL = &v
	}
	if len(runCfg.Headers) > 0 {
		mut.Headers = make(map[string]string, len(runCfg.Headers))
		for k, v := range runCfg.Headers {
			mut.Headers[k] = v
		}
	}
	if runCfg.Body != "" {
		v := runCfg.Body
		mut.Body = &v
	}
	if runCfg.AllowedHosts != "" {
		v := runCfg.AllowedHosts
		mut.AllowedHosts = &v
	}
	if runCfg.Env != "" {
		v := runCfg.Env
		mut.Env = &v
	}
	if runCfg.Insecure {
		v := true
		mut.Insecure = &v
	}
	if runCfg.CACert != "" {
		v := runCfg.CACert
		mut.CACert = &v
	}
	if runCfg.FollowRedirects {
		v := true
		mut.FollowRedirects = &v
	}
	if len(runCfg.Capture) > 0 {
		mut.Capture = append([]string(nil), runCfg.Capture...)
	}

	return safe, mut
}

// ApplyConfigOverrides applies a CLI runCfg onto cfg while enforcing SafeOverrides/PrivilegedMutators separation.
func ApplyConfigOverrides(ctx *Context, cfg *config.Config, runCfg *config.Config) error {
	if cfg == nil || runCfg == nil {
		return nil
	}

	var policy domain.SecurityPolicy
	if ctx != nil {
		policy = ctx.Policy
	}

	safe, mut := SplitConfigOverrides(runCfg)
	cand := CloneConfig(cfg)

	if ctx != nil && policy.Mode == domain.ModeCLI && mut.Env != nil {
		if err := ValidateEnvName(*mut.Env); err != nil {
			return err
		}
		cand.Env = strings.TrimSpace(*mut.Env)
		mut.Env = nil
	}

	if err := ApplyPrivilegedMutators(cand, policy, getEnv(ctx), &mut); err != nil {
		return err
	}
	if err := ApplySafeOverrides(cand, &safe); err != nil {
		return err
	}

	// Handle additional CLI flags outside SafeOverrides / PrivilegedMutators.
	hasExtraPrivileged := false
	if runCfg.SetFlags != nil {
		hasExtraPrivileged = runCfg.HasFlag("bearer") ||
			runCfg.HasFlag("auth") ||
			runCfg.HasFlag("json") ||
			runCfg.HasFlag("query") ||
			runCfg.HasFlag("file") ||
			runCfg.HasFlag("output") ||
			runCfg.HasFlag("assert") ||
			runCfg.HasFlag("order") ||
			runCfg.HasFlag("usage") ||
			runCfg.HasFlag("stream") ||
			runCfg.HasFlag("idle-timeout") ||
			runCfg.HasFlag("retry") ||
			runCfg.HasFlag("retry-delay") ||
			runCfg.HasFlag("retry-backoff") ||
			runCfg.HasFlag("retry-unsafe") ||
			runCfg.HasFlag("ignore-missing-env")
	} else {
		hasExtraPrivileged = runCfg.BearerToken != "" ||
			runCfg.BasicAuth != "" ||
			len(runCfg.Query) > 0 ||
			runCfg.BodyFile != "" ||
			runCfg.OutputFile != "" ||
			len(runCfg.Assert) > 0 ||
			runCfg.Order != nil ||
			runCfg.Extract != "" ||
			runCfg.Usage != "" ||
			runCfg.Stream ||
			runCfg.IdleTimeout > 0 ||
			runCfg.Retry > 0 ||
			(runCfg.RetryDelay > 0 && runCfg.RetryDelay != 2) ||
			runCfg.RetryBackoff ||
			runCfg.RetryUnsafe ||
			runCfg.IgnoreMissingEnv
	}

	if hasExtraPrivileged {
		if policy.Role == domain.RoleRunner || policy.Role == domain.RoleViewer {
			return &domain.PolicyError{
				Code: "PRIVILEGED_MUTATOR_DENIED",
				Err:  fmt.Errorf("privileged request overrides are not allowed for role %q", policy.Role),
			}
		}
		if !policy.AllowPrivilegedMutators {
			return &domain.PolicyError{
				Code: "PRIVILEGED_MUTATOR_DENIED",
				Err:  fmt.Errorf("privileged request overrides are disabled by security policy"),
			}
		}
	}

	if runCfg.SetFlags != nil {
		if runCfg.HasFlag("timeout") {
			setConfigFlag(cand, "timeout")
			if runCfg.Timeout == 0 {
				cand.Timeout = 0
			}
		}
		if runCfg.HasFlag("bearer") {
			cand.BearerToken = runCfg.BearerToken
		}
		if runCfg.HasFlag("auth") {
			cand.BasicAuth = runCfg.BasicAuth
		}
		if runCfg.HasFlag("json") {
			cand.Body = runCfg.Body
		}
		if runCfg.HasFlag("query") && len(runCfg.Query) > 0 {
			cand.Query = append(append([]string(nil), cand.Query...), runCfg.Query...)
		}
		if runCfg.HasFlag("file") {
			cand.BodyFile = runCfg.BodyFile
		}
		if runCfg.HasFlag("output") {
			cand.OutputFile = runCfg.OutputFile
		}
		if runCfg.HasFlag("assert") {
			cand.Assert = append([]string(nil), runCfg.Assert...)
		}
		if runCfg.HasFlag("order") {
			cand.Order = copyIntPtr(runCfg.Order)
		}
		if runCfg.HasFlag("extract") {
			cand.Extract = runCfg.Extract
		}
		if runCfg.HasFlag("usage") {
			cand.Usage = runCfg.Usage
		}
		if runCfg.HasFlag("stream") {
			cand.Stream = runCfg.Stream
		}
		if runCfg.HasFlag("idle-timeout") {
			cand.IdleTimeout = runCfg.IdleTimeout
		}
		if runCfg.HasFlag("retry") {
			cand.Retry = runCfg.Retry
		}
		if runCfg.HasFlag("retry-delay") {
			cand.RetryDelay = runCfg.RetryDelay
		}
		if runCfg.HasFlag("retry-backoff") {
			cand.RetryBackoff = runCfg.RetryBackoff
		}
		if runCfg.HasFlag("retry-unsafe") {
			cand.RetryUnsafe = runCfg.RetryUnsafe
		}
		if runCfg.HasFlag("ignore-missing-env") {
			cand.IgnoreMissingEnv = runCfg.IgnoreMissingEnv
		}
		if runCfg.HasFlag("read-only") && runCfg.ReadOnly {
			cand.ReadOnly = true
		}
		if runCfg.HasFlag("fail") {
			cand.Fail = runCfg.Fail
		}
		if runCfg.HasFlag("fail-fast") {
			cand.FailFast = runCfg.FailFast
		}
		if runCfg.HasFlag("dry-run") {
			cand.DryRun = runCfg.DryRun
		}
		if runCfg.HasFlag("no-history") {
			cand.NoHistory = runCfg.NoHistory
		}
		if runCfg.HasFlag("shape") {
			cand.Shape = runCfg.Shape
		}
		if runCfg.HasFlag("verbose") {
			cand.Verbose = runCfg.Verbose
		}
		if runCfg.HasFlag("diag") {
			cand.Diag = runCfg.Diag
		}
	} else {
		if runCfg.BearerToken != "" {
			cand.BearerToken = runCfg.BearerToken
		}
		if runCfg.BasicAuth != "" {
			cand.BasicAuth = runCfg.BasicAuth
		}
		if runCfg.BodyFile != "" {
			cand.BodyFile = runCfg.BodyFile
		}
		if runCfg.OutputFile != "" {
			cand.OutputFile = runCfg.OutputFile
		}
		if len(runCfg.Assert) > 0 {
			cand.Assert = append([]string(nil), runCfg.Assert...)
		}
		if runCfg.Order != nil {
			cand.Order = copyIntPtr(runCfg.Order)
		}
		if runCfg.Extract != "" {
			cand.Extract = runCfg.Extract
		}
		if runCfg.Usage != "" {
			cand.Usage = runCfg.Usage
		}
		if runCfg.Stream {
			cand.Stream = true
		}
		if runCfg.IdleTimeout > 0 {
			cand.IdleTimeout = runCfg.IdleTimeout
		}
		if runCfg.Retry > 0 {
			cand.Retry = runCfg.Retry
		}
		if runCfg.RetryDelay > 0 && runCfg.RetryDelay != 2 {
			cand.RetryDelay = runCfg.RetryDelay
		}
		if runCfg.RetryBackoff {
			cand.RetryBackoff = true
		}
		if runCfg.RetryUnsafe {
			cand.RetryUnsafe = true
		}
		if len(runCfg.Query) > 0 {
			cand.Query = append(append([]string(nil), cand.Query...), runCfg.Query...)
		}
		if runCfg.IgnoreMissingEnv {
			cand.IgnoreMissingEnv = true
		}
		if runCfg.ReadOnly {
			cand.ReadOnly = true
		}
		if runCfg.Fail {
			cand.Fail = true
		}
		if runCfg.FailFast {
			cand.FailFast = true
		}
		if runCfg.DryRun {
			cand.DryRun = true
		}
		if runCfg.NoHistory {
			cand.NoHistory = true
		}
		if runCfg.Shape {
			cand.Shape = true
		}
		if runCfg.Verbose {
			cand.Verbose = true
		}
		if runCfg.Diag {
			cand.Diag = true
		}
	}

	if err := ValidateRuntimePolicy(ctx, cand); err != nil {
		return err
	}

	*cfg = *cand
	return nil
}

// RequestDataFromConfig converts a config.Config into a domain.RequestData snapshot for persistence.
func RequestDataFromConfig(cfg *config.Config) domain.RequestData {
	if cfg == nil {
		return domain.RequestData{}
	}
	resolved := CloneConfig(cfg)
	hasPlaceholderQuery := false
	for _, q := range resolved.Query {
		if strings.Contains(q, "{{") {
			hasPlaceholderQuery = true
			break
		}
	}
	if !hasPlaceholderQuery {
		_ = resolved.ResolveQueryParams(false)
	}
	var headers map[string]string
	if resolved.Headers != nil {
		headers = make(map[string]string, len(resolved.Headers))
		for k, v := range resolved.Headers {
			headers[k] = v
		}
	}
	rd := domain.RequestData{
		Method:          resolved.Method,
		URL:             resolved.URL,
		Query:           append([]string(nil), resolved.Query...),
		Headers:         headers,
		Body:            resolved.Body,
		BearerToken:     resolved.BearerToken,
		BasicAuth:       resolved.BasicAuth,
		FollowRedirects: resolved.FollowRedirects,
		Insecure:        resolved.Insecure,
		CACert:          resolved.CACert,
		Retry:           resolved.Retry,
		RetryDelay:      resolved.RetryDelay,
		RetryBackoff:    resolved.RetryBackoff,
		RetryUnsafe:     resolved.RetryUnsafe,
		Stream:          resolved.Stream,
		Extract:         resolved.Extract,
		Usage:           resolved.Usage,
		Assert:          append([]string(nil), resolved.Assert...),
		Capture:         append([]string(nil), resolved.Capture...),
		Order:           copyIntPtr(resolved.Order),
		Connection:      resolved.Conn,
	}
	if resolved.Timeout > 0 {
		rd.TimeoutStr = resolved.Timeout.String()
	}
	if resolved.IdleTimeout > 0 {
		rd.IdleTimeoutStr = resolved.IdleTimeout.String()
	}
	return rd
}

// ConfigFromRequestData hydrates an isolated config.Config from a domain.RequestData template.
func ConfigFromRequestData(req domain.RequestData) (*config.Config, error) {
	cfg := &config.Config{
		Method:          req.Method,
		URL:             req.URL,
		Query:           append([]string(nil), req.Query...),
		Headers:         make(map[string]string, len(req.Headers)),
		Body:            req.Body,
		BearerToken:     req.BearerToken,
		BasicAuth:       req.BasicAuth,
		FollowRedirects: req.FollowRedirects,
		Insecure:        req.Insecure,
		CACert:          req.CACert,
		Retry:           req.Retry,
		RetryDelay:      req.RetryDelay,
		RetryBackoff:    req.RetryBackoff,
		RetryUnsafe:     req.RetryUnsafe,
		Stream:          req.Stream,
		Extract:         req.Extract,
		Usage:           req.Usage,
		Assert:          append([]string(nil), req.Assert...),
		Capture:         append([]string(nil), req.Capture...),
		Order:           copyIntPtr(req.Order),
		Conn:            req.Connection,
		Timeout:         30 * time.Second,
	}
	if cfg.Method == "" {
		cfg.Method = "GET"
	}
	if req.TimeoutStr != "" {
		d, err := time.ParseDuration(req.TimeoutStr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid request timeout %q: %v", domain.ErrValidation, req.TimeoutStr, err)
		}
		cfg.Timeout = d
		setConfigFlag(cfg, "timeout")
	}
	if req.IdleTimeoutStr != "" {
		d, err := time.ParseDuration(req.IdleTimeoutStr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid request idle_timeout %q: %v", domain.ErrValidation, req.IdleTimeoutStr, err)
		}
		cfg.IdleTimeout = d
	}
	for k, v := range req.Headers {
		cfg.Headers[k] = v
	}
	return cfg, nil
}

// CloneConfig returns a deep copy of cfg.
func CloneConfig(cfg *config.Config) *config.Config {
	if cfg == nil {
		return nil
	}
	cp := *cfg
	if cfg.Query != nil {
		cp.Query = append([]string(nil), cfg.Query...)
	}
	if cfg.Headers != nil {
		cp.Headers = make(map[string]string, len(cfg.Headers))
		for k, v := range cfg.Headers {
			cp.Headers[k] = v
		}
	}
	if cfg.Assert != nil {
		cp.Assert = append([]string(nil), cfg.Assert...)
	}
	if cfg.Capture != nil {
		cp.Capture = append([]string(nil), cfg.Capture...)
	}
	if cfg.SetFlags != nil {
		cp.SetFlags = make(map[string]bool, len(cfg.SetFlags))
		for k, v := range cfg.SetFlags {
			cp.SetFlags[k] = v
		}
	}
	cp.Order = copyIntPtr(cfg.Order)
	return &cp
}

func setConfigFlag(cfg *config.Config, name string) {
	if cfg == nil || name == "" {
		return
	}
	if cfg.SetFlags == nil {
		cfg.SetFlags = make(map[string]bool)
	}
	cfg.SetFlags[name] = true
}

func copyIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func getEnv(ctx *Context) *EnvScope {
	if ctx == nil {
		return nil
	}
	return ctx.Env
}
