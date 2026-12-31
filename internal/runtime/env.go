package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
)

const hostAllowedHostsEnvKey = "HTTLI_ALLOWED_HOSTS"

type envEntry struct {
	value    string
	isSecret bool
	source   string
}

// DotEnvEntry describes an entry loaded from a local .env* file alongside its source filename.
type DotEnvEntry struct {
	Value    string
	Source   string
	IsSecret bool
}

// EnvOption configures an EnvScope during construction.
type EnvOption func(*EnvScope)

// WithEnvWorkDir sets the working directory used when loading local .env* files (when allowed by policy).
func WithEnvWorkDir(dir string) EnvOption {
	return func(s *EnvScope) {
		s.workDir = dir
	}
}

// EnvScope implements a non-mutating, concurrency-safe layered environment store.
//
// Precedence (lowest to highest):
//
//	workspace defaults < local .env* files (if AllowLocalFiles) < process env (if AllowProcessEnv) < env vars < user overrides < session captures
//
// EnvScope never mutates the host process environment (never calls os.Setenv or os.Unsetenv).
type EnvScope struct {
	mu                sync.RWMutex
	policy            domain.SecurityPolicy
	workDir           string
	version           uint64
	workspaceDefaults map[string]envEntry
	dotEnvVars        map[string]envEntry
	envVars           map[string]envEntry
	userOverrides     map[string]envEntry
	sessionCaptures   map[string]envEntry
	explicitSecrets   map[string]bool
}

// NewEnvScope constructs a new isolated EnvScope governed by policy.
func NewEnvScope(policy domain.SecurityPolicy, opts ...EnvOption) *EnvScope {
	s := &EnvScope{
		policy:            policy,
		workspaceDefaults: make(map[string]envEntry),
		dotEnvVars:        make(map[string]envEntry),
		envVars:           make(map[string]envEntry),
		userOverrides:     make(map[string]envEntry),
		sessionCaptures:   make(map[string]envEntry),
		explicitSecrets:   make(map[string]bool),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Policy returns the SecurityPolicy bound to this EnvScope.
func (s *EnvScope) Policy() domain.SecurityPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy
}

// SecretVersion returns a monotonically increasing revision counter incremented whenever
// EnvScope entries or secret flags change.
func (s *EnvScope) SecretVersion() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.version
}

// SetWorkspaceDefault sets a workspace-wide default variable.
func (s *EnvScope) SetWorkspaceDefault(key, value string, isSecret bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.workspaceDefaults[key] = envEntry{value: value, isSecret: isSecret, source: "workspace_default"}
	s.version++
}

// SetEnvVar sets an environment-scoped variable (e.g. dev, staging, prod).
func (s *EnvScope) SetEnvVar(key, value string, isSecret bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.envVars[key] = envEntry{value: value, isSecret: isSecret, source: "env_var"}
	s.version++
}

// SetUserOverride sets a per-user variable override.
func (s *EnvScope) SetUserOverride(key, value string, isSecret bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.userOverrides[key] = envEntry{value: value, isSecret: isSecret, source: "user_override"}
	s.version++
}

// SetCapture sets an in-memory session capture variable.
func (s *EnvScope) SetCapture(key, value string, isSecret bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionCaptures[key] = envEntry{value: value, isSecret: isSecret, source: "session_capture"}
	s.version++
}

// SetCaptures records multiple session capture variables atomically.
func (s *EnvScope) SetCaptures(values map[string]string, isSecret bool) {
	if len(values) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range values {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		s.sessionCaptures[key] = envEntry{value: v, isSecret: isSecret, source: "session_capture"}
	}
	s.version++
}

// ClearCaptures removes all session-captured variables without affecting lower layers.
func (s *EnvScope) ClearCaptures() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessionCaptures) == 0 {
		return
	}
	s.sessionCaptures = make(map[string]envEntry)
	s.version++
}

// MarkSecret explicitly marks key as sensitive so its resolved value is always included in SecretValues.
func (s *EnvScope) MarkSecret(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.explicitSecrets[key] = true
	s.version++
}

// LoadRecords populates workspace defaults, env vars, and user overrides from domain.EnvVarRecord values.
// Records with ScopeUserOverride are only loaded if OwnerUserID matches currentUserID (or OwnerUserID is empty).
func (s *EnvScope) LoadRecords(records []domain.EnvVarRecord, currentUserID string) {
	if len(records) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range records {
		key := strings.TrimSpace(rec.Key)
		if key == "" {
			continue
		}
		if rec.IsSecret {
			s.explicitSecrets[key] = true
		}
		// Do not populate empty plaintext for encrypted records that haven't been decrypted.
		if rec.IsSecret && rec.PlainValue == "" && len(rec.Ciphertext) > 0 {
			continue
		}
		switch rec.Scope {
		case domain.ScopeUserOverride:
			if rec.OwnerUserID != "" && rec.OwnerUserID != currentUserID {
				continue
			}
			s.userOverrides[key] = envEntry{
				value:    rec.PlainValue,
				isSecret: rec.IsSecret,
				source:   domain.ScopeUserOverride,
			}
		default:
			if rec.EnvName == "" || rec.EnvName == "*" {
				s.workspaceDefaults[key] = envEntry{
					value:    rec.PlainValue,
					isSecret: rec.IsSecret,
					source:   "workspace_default",
				}
			} else {
				s.envVars[key] = envEntry{
					value:    rec.PlainValue,
					isSecret: rec.IsSecret,
					source:   "env:" + rec.EnvName,
				}
			}
		}
	}
	s.version++
}

// LoadDotEnv reads .env, .env.local, and .env.<envName> into the scope without mutating process env.
// Returns *domain.PolicyError when Policy.AllowLocalFiles is false or envName contains path separators.
func (s *EnvScope) LoadDotEnv(envName string) error {
	s.mu.RLock()
	allowLocal := s.policy.AllowLocalFiles
	workDir := s.workDir
	s.mu.RUnlock()

	if !allowLocal {
		return &domain.PolicyError{
			Code: "LOCAL_FILES_BLOCKED",
			Err:  fmt.Errorf("reading host .env* files is blocked when AllowLocalFiles is false"),
		}
	}

	if err := ValidateEnvName(envName); err != nil {
		return err
	}
	trimmedEnv := strings.TrimSpace(envName)

	baseDir := workDir
	if baseDir == "" {
		baseDir = "."
	}

	files := []string{
		filepath.Join(baseDir, ".env"),
		filepath.Join(baseDir, ".env.local"),
	}
	if trimmedEnv != "" {
		files = append(files, filepath.Join(baseDir, ".env."+trimmedEnv))
	}

	loaded := make(map[string]envEntry)
	for _, f := range files {
		parsed := parseEnvFile(f)
		for k, v := range parsed {
			isSec := config.IsSensitiveEnvKey(k) && !strings.EqualFold(k, "PWD")
			loaded[k] = envEntry{
				value:    v,
				isSecret: isSec,
				source:   filepath.Base(f),
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.policy.AllowLocalFiles {
		return &domain.PolicyError{
			Code: "LOCAL_FILES_BLOCKED",
			Err:  fmt.Errorf("reading host .env* files is blocked when AllowLocalFiles is false"),
		}
	}
	s.dotEnvVars = loaded
	s.version++
	return nil
}

// Lookup resolves key across active layers and reports whether it was found.
func (s *EnvScope) Lookup(key string) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lookupLocked(key)
}

// Get returns the resolved value for key, or empty string if unset.
func (s *EnvScope) Get(key string) string {
	val, _ := s.Lookup(key)
	return val
}

// IsSecret reports whether key is marked secret in any active layer.
func (s *EnvScope) IsSecret(key string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isSecretLocked(key)
}

// SecretValues returns the deduplicated, sorted non-empty resolved values of all keys marked secret.
// Implements redact.SecretProvider.
func (s *EnvScope) SecretValues() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	candidateKeys := make(map[string]struct{})
	for k := range s.explicitSecrets {
		candidateKeys[k] = struct{}{}
	}
	for k, e := range s.workspaceDefaults {
		if e.isSecret {
			candidateKeys[k] = struct{}{}
		}
	}
	for k, e := range s.dotEnvVars {
		if e.isSecret {
			candidateKeys[k] = struct{}{}
		}
	}
	for k, e := range s.envVars {
		if e.isSecret {
			candidateKeys[k] = struct{}{}
		}
	}
	for k, e := range s.userOverrides {
		if e.isSecret {
			candidateKeys[k] = struct{}{}
		}
	}
	for k, e := range s.sessionCaptures {
		if e.isSecret {
			candidateKeys[k] = struct{}{}
		}
	}

	if len(candidateKeys) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(candidateKeys))
	values := make([]string, 0, len(candidateKeys))
	for k := range candidateKeys {
		if !s.isSecretLocked(k) {
			continue
		}
		val, ok := s.lookupLocked(k)
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		if _, exists := seen[val]; exists {
			continue
		}
		seen[val] = struct{}{}
		values = append(values, val)
	}
	sort.Strings(values)
	return values
}

// Interpolate resolves {{VAR}} placeholders in str using an atomic read snapshot of EnvScope.
func (s *EnvScope) Interpolate(str string, ignoreMissing bool) (string, error) {
	if s == nil {
		return config.InterpolateWithLookup(str, ignoreMissing, func(string) (string, bool) {
			return "", false
		})
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return config.InterpolateWithLookup(str, ignoreMissing, s.lookupLocked)
}

// InterpolateConfig resolves {{VAR}} placeholders in cfg using an atomic read snapshot of EnvScope.
func (s *EnvScope) InterpolateConfig(cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	if s == nil {
		return cfg.InterpolateAllWithLookup(func(string) (string, bool) {
			return "", false
		})
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cfg.InterpolateAllWithLookup(s.lookupLocked)
}

// EffectiveAllowedHosts returns the active host allowlist for cfg governed by policy.
// When Policy.AllowLocalFiles is false, host HTTLI_ALLOWED_HOSTS (from host env or .env* files) is blocked.
func (s *EnvScope) EffectiveAllowedHosts(cfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.AllowedHosts) != "" {
		return strings.TrimSpace(cfg.AllowedHosts)
	}
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if strings.TrimSpace(s.policy.AllowedHosts) != "" {
		return strings.TrimSpace(s.policy.AllowedHosts)
	}
	if !s.policy.AllowLocalFiles {
		return ""
	}
	if val, ok := s.lookupLocked(hostAllowedHostsEnvKey); ok {
		return strings.TrimSpace(val)
	}
	return ""
}

// DotEnvSnapshot returns a copy of all variables loaded from local .env* files
// (empty when Policy.AllowLocalFiles is false).
func (s *EnvScope) DotEnvSnapshot() map[string]DotEnvEntry {
	if s == nil {
		return map[string]DotEnvEntry{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.policy.AllowLocalFiles || len(s.dotEnvVars) == 0 {
		return map[string]DotEnvEntry{}
	}
	out := make(map[string]DotEnvEntry, len(s.dotEnvVars))
	for k, e := range s.dotEnvVars {
		out[k] = DotEnvEntry{
			Value:    e.value,
			Source:   e.source,
			IsSecret: e.isSecret,
		}
	}
	return out
}

// Snapshot returns a merged copy of all non-process layers (plus process env if AllowProcessEnv is true,
// excluding host HTTLI_ALLOWED_HOSTS when AllowLocalFiles is false).
func (s *EnvScope) Snapshot() map[string]string {
	if s == nil {
		return map[string]string{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make(map[string]string)
	for k, e := range s.workspaceDefaults {
		out[k] = e.value
	}
	if s.policy.AllowLocalFiles {
		for k, e := range s.dotEnvVars {
			out[k] = e.value
		}
	}
	if s.policy.AllowProcessEnv {
		for _, pair := range os.Environ() {
			if k, v, ok := strings.Cut(pair, "="); ok {
				if k == hostAllowedHostsEnvKey && !s.policy.AllowLocalFiles {
					continue
				}
				out[k] = v
			}
		}
	}
	for k, e := range s.envVars {
		out[k] = e.value
	}
	for k, e := range s.userOverrides {
		out[k] = e.value
	}
	for k, e := range s.sessionCaptures {
		out[k] = e.value
	}
	return out
}

// Clone creates an independent deep copy of EnvScope suitable for per-request isolation.
func (s *EnvScope) Clone() *EnvScope {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	cp := &EnvScope{
		policy:            s.policy,
		workDir:           s.workDir,
		version:           s.version,
		workspaceDefaults: copyEntryMap(s.workspaceDefaults),
		dotEnvVars:        copyEntryMap(s.dotEnvVars),
		envVars:           copyEntryMap(s.envVars),
		userOverrides:     copyEntryMap(s.userOverrides),
		sessionCaptures:   copyEntryMap(s.sessionCaptures),
		explicitSecrets:   make(map[string]bool, len(s.explicitSecrets)),
	}
	for k, v := range s.explicitSecrets {
		cp.explicitSecrets[k] = v
	}
	return cp
}

func (s *EnvScope) lookupLocked(key string) (string, bool) {
	if e, ok := s.sessionCaptures[key]; ok {
		return e.value, true
	}
	if e, ok := s.userOverrides[key]; ok {
		return e.value, true
	}
	if e, ok := s.envVars[key]; ok {
		return e.value, true
	}
	if s.policy.AllowProcessEnv {
		if !(key == hostAllowedHostsEnvKey && !s.policy.AllowLocalFiles) {
			if v, ok := os.LookupEnv(key); ok {
				return v, true
			}
		}
	}
	if s.policy.AllowLocalFiles {
		if e, ok := s.dotEnvVars[key]; ok {
			return e.value, true
		}
	}
	if e, ok := s.workspaceDefaults[key]; ok {
		return e.value, true
	}
	return "", false
}

func (s *EnvScope) isSecretLocked(key string) bool {
	if s.explicitSecrets[key] {
		return true
	}
	if e, ok := s.workspaceDefaults[key]; ok && e.isSecret {
		return true
	}
	if e, ok := s.dotEnvVars[key]; ok && e.isSecret {
		return true
	}
	if e, ok := s.envVars[key]; ok && e.isSecret {
		return true
	}
	if e, ok := s.userOverrides[key]; ok && e.isSecret {
		return true
	}
	if e, ok := s.sessionCaptures[key]; ok && e.isSecret {
		return true
	}
	return false
}

func copyEntryMap(src map[string]envEntry) map[string]envEntry {
	dst := make(map[string]envEntry, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func parseEnvFile(filename string) map[string]string {
	result := make(map[string]string)
	data, err := os.ReadFile(filename)
	if err != nil {
		return result
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])
			val = strings.Trim(val, `"'`)
			if key != "" {
				result[key] = val
			}
		}
	}
	return result
}
