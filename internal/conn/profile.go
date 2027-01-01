package conn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/storage"
)

// ResolveInput specifies target resolution parameters for ConnectionResolver.
type ResolveInput struct {
	Target       string
	ExplicitConn string // Explicit --conn <name> override from CLI/caller
	ProfileHint  string // Saved RequestData.Connection binding (no staging override privilege)
	Env          string
	Policy       domain.SecurityPolicy
	Stderr       io.Writer
}

// ResolvedConnection is the outcome of resolving a target URL against .httli/connections.json.
type ResolvedConnection struct {
	Profile      domain.ConnectionProfile
	TargetURL    string
	Origin       string
	EffectiveEnv string
	MatchedBy    string // "explicit_conn", "at_syntax", "profile_hint", "exact_origin"
	IsOverride   bool
}

// ConnectionResolver matches targets to ConnectionProfiles using explicit --conn,
// @conn/path syntax, or exact (scheme, host, port) origin matching.
type ConnectionResolver struct {
	profiles map[string]domain.ConnectionProfile
	ordered  []domain.ConnectionProfile
}

// DefaultConnectionsPath returns the active .httli/connections.json path.
func DefaultConnectionsPath() string {
	return storage.ConnectionsPath()
}

// LoadDefaultConnections loads .httli/connections.json if present, or returns an empty ConnectionsFile.
func LoadDefaultConnections() (*domain.ConnectionsFile, error) {
	p := DefaultConnectionsPath()
	cf, err := LoadConnectionsFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &domain.ConnectionsFile{
				Connections: make(map[string]domain.ConnectionProfile),
			}, nil
		}
		return nil, err
	}
	return cf, nil
}

// LoadConnectionsFile reads and normalizes a connections.json file from path.
func LoadConnectionsFile(filePath string) (*domain.ConnectionsFile, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	var cf domain.ConnectionsFile
	if err := json.Unmarshal(data, &cf); err != nil {
		return nil, fmt.Errorf("invalid connections file %q: %w", filePath, err)
	}
	normalizeConnectionsFile(&cf)
	return &cf, nil
}

// SaveConnectionsFile validates and atomically persists cf to filePath with 0600 permissions.
func SaveConnectionsFile(filePath string, cf *domain.ConnectionsFile) error {
	if cf == nil {
		cf = &domain.ConnectionsFile{Connections: make(map[string]domain.ConnectionProfile)}
	}
	normalizeConnectionsFile(cf)
	for _, prof := range cf.Connections {
		if err := ValidateProfile(prof); err != nil {
			return err
		}
	}
	if err := storage.EnsureDir(filePath); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cf, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(filePath)
	tmp, err := os.CreateTemp(dir, ".connections-*.json.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func normalizeConnectionsFile(cf *domain.ConnectionsFile) {
	if cf.Connections == nil {
		cf.Connections = make(map[string]domain.ConnectionProfile)
		return
	}
	for k, prof := range cf.Connections {
		if strings.TrimSpace(prof.Name) == "" {
			prof.Name = k
		}
		cf.Connections[k] = prof
	}
}

// ValidateProfile verifies that a ConnectionProfile does not use wildcards in origins/base_url.
func ValidateProfile(prof domain.ConnectionProfile) error {
	name := strings.TrimSpace(prof.Name)
	if name == "" || strings.ContainsAny(name, "/\\@?# \t\r\n") {
		return fmt.Errorf("%w: invalid connection name %q", domain.ErrValidation, prof.Name)
	}
	if strings.TrimSpace(prof.BaseURL) != "" {
		u, err := parseStrictOriginURL(prof.BaseURL)
		if err != nil {
			return fmt.Errorf("%w: invalid base_url for connection %q: %v", domain.ErrValidation, name, err)
		}
		if strings.Contains(u.Hostname(), "*") {
			return fmt.Errorf("%w: wildcard host not allowed in base_url for connection %q", domain.ErrValidation, name)
		}
	}
	if strings.TrimSpace(prof.DefaultEnv) != "" {
		if err := runtime.ValidateEnvName(prof.DefaultEnv); err != nil {
			return fmt.Errorf("%w: invalid default_env for connection %q: %w", domain.ErrValidation, name, err)
		}
	}
	for _, rawOrigin := range prof.Match.ExactOrigins {
		if strings.Contains(rawOrigin, "*") {
			return fmt.Errorf("%w: wildcard origin %q not allowed in exact_origins for connection %q", domain.ErrValidation, rawOrigin, name)
		}
		if _, err := parseStrictOriginURL(rawOrigin); err != nil {
			return fmt.Errorf("%w: invalid exact_origin %q for connection %q: %v", domain.ErrValidation, rawOrigin, name, err)
		}
	}
	return nil
}

// NewConnectionResolver creates a ConnectionResolver from cf.
func NewConnectionResolver(cf *domain.ConnectionsFile) *ConnectionResolver {
	profiles := make(map[string]domain.ConnectionProfile)
	ordered := make([]domain.ConnectionProfile, 0)
	if cf != nil {
		for k, prof := range cf.Connections {
			if strings.TrimSpace(prof.Name) == "" {
				prof.Name = k
			}
			profiles[prof.Name] = prof
			ordered = append(ordered, prof)
		}
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Match.Priority != ordered[j].Match.Priority {
			return ordered[i].Match.Priority > ordered[j].Match.Priority
		}
		return ordered[i].Name < ordered[j].Name
	})
	return &ConnectionResolver{
		profiles: profiles,
		ordered:  ordered,
	}
}

// Summaries returns secret-free metadata views for all configured connections.
func (r *ConnectionResolver) Summaries() []domain.ConnectionSummary {
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(r.profiles))
	for name := range r.profiles {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]domain.ConnectionSummary, 0, len(names))
	for _, name := range names {
		p := r.profiles[name]
		authType := ""
		if p.Auth != nil {
			authType = p.Auth.Type
		}
		origin, _ := CanonicalOriginString(p.BaseURL)
		out = append(out, domain.ConnectionSummary{
			Name:       p.Name,
			BaseURL:    p.BaseURL,
			Origin:     origin,
			AuthType:   authType,
			DefaultEnv: p.DefaultEnv,
		})
	}
	return out
}

// Get returns a named ConnectionProfile if configured.
func (r *ConnectionResolver) Get(name string) (domain.ConnectionProfile, bool) {
	if r == nil {
		return domain.ConnectionProfile{}, false
	}
	if p, ok := r.profiles[name]; ok {
		return p, true
	}
	for k, p := range r.profiles {
		if strings.EqualFold(k, name) {
			return p, true
		}
	}
	return domain.ConnectionProfile{}, false
}

// Resolve resolves input.Target and explicit/hinted connection names against configured profiles,
// enforcing exact (scheme, host, port) origin lock and role-based override policies.
// Returns (nil, nil) when no connection applies (including bare /path targets without --conn).
func (r *ConnectionResolver) Resolve(_ context.Context, input ResolveInput) (*ResolvedConnection, error) {
	if r == nil {
		return nil, nil
	}

	rawTarget := strings.TrimSpace(input.Target)
	explicitConn := strings.TrimSpace(input.ExplicitConn)
	profileHint := strings.TrimSpace(input.ProfileHint)

	// 1. @conn/path syntax
	connRef, relPath, isAtSyntax, err := ParseConnTarget(rawTarget)
	if err != nil {
		return nil, err
	}
	if isAtSyntax {
		if explicitConn != "" && !strings.EqualFold(explicitConn, connRef) {
			return nil, fmt.Errorf("%w: conflicting connection %q (--conn) and @%s", domain.ErrValidation, explicitConn, connRef)
		}
		prof, ok := r.Get(connRef)
		if !ok {
			return nil, fmt.Errorf("%w: connection %q", domain.ErrNotFound, connRef)
		}
		joinedURL, err := joinConnectionBaseAndPath(prof.BaseURL, relPath)
		if err != nil {
			return nil, fmt.Errorf("%w: connection %q: %v", domain.ErrValidation, prof.Name, err)
		}
		return r.finalizeMatch(prof, joinedURL, input, "at_syntax", false, false)
	}

	// 2. Never expand bare /path arguments (prevents Git Bash MSYS2 path rewriting & accidental prod mutations).
	if strings.HasPrefix(rawTarget, "/") {
		if explicitConn != "" {
			return nil, fmt.Errorf("%w: bare path %q is not expanded with --conn %q; use @%s%s or a full URL", domain.ErrValidation, rawTarget, explicitConn, explicitConn, rawTarget)
		}
		if profileHint != "" {
			return nil, fmt.Errorf("%w: bare path %q cannot be expanded via connection %q; use @%s%s or a full URL", domain.ErrValidation, rawTarget, profileHint, profileHint, rawTarget)
		}
		return nil, nil
	}

	// 3. Explicit --conn with empty target defaults to connection BaseURL.
	if explicitConn != "" && rawTarget == "" {
		prof, ok := r.Get(explicitConn)
		if !ok {
			return nil, fmt.Errorf("%w: connection %q", domain.ErrNotFound, explicitConn)
		}
		if strings.TrimSpace(prof.BaseURL) == "" {
			return nil, fmt.Errorf("%w: connection %q has no base_url", domain.ErrValidation, prof.Name)
		}
		return r.finalizeMatch(prof, prof.BaseURL, input, "explicit_conn", false, true)
	}

	normalizedTarget := normalizeTargetURL(rawTarget)
	u, parseErr := parseStrictOriginURL(normalizedTarget)

	// 4. Explicit --conn or saved RequestData.Connection with target URL.
	if explicitConn != "" || profileHint != "" {
		connName := explicitConn
		matchedBy := "explicit_conn"
		allowStagingOverride := true
		if connName == "" {
			connName = profileHint
			matchedBy = "profile_hint"
			allowStagingOverride = false
		}
		prof, ok := r.Get(connName)
		if !ok {
			return nil, fmt.Errorf("%w: connection %q", domain.ErrNotFound, connName)
		}
		if parseErr != nil {
			return nil, fmt.Errorf("%w: invalid target URL %q for connection %q: %v", domain.ErrValidation, rawTarget, prof.Name, parseErr)
		}
		return r.finalizeMatch(prof, u.String(), input, matchedBy, true, allowStagingOverride)
	}

	// 5. Auto-matching by exact (scheme, host, port) origin only — NEVER match wildcards.
	if parseErr != nil || u == nil {
		return nil, nil //nolint:nilerr // unparseable target simply matches no profile
	}
	targetOrigin, err := CanonicalOriginFromURL(u)
	if err != nil {
		return nil, nil //nolint:nilerr // no canonical origin means no auto-match
	}

	for _, prof := range r.ordered {
		if !matchesApprovedOrigin(prof, targetOrigin) {
			continue
		}
		if !matchesPathPrefixes(prof.Match.PathPrefixes, u.Path) {
			continue
		}
		return r.finalizeMatch(prof, u.String(), input, "exact_origin", false, false)
	}

	return nil, nil
}

func (r *ConnectionResolver) finalizeMatch(
	prof domain.ConnectionProfile,
	targetURL string,
	input ResolveInput,
	matchedBy string,
	checkOverride bool,
	allowStagingOverride bool,
) (*ResolvedConnection, error) {
	u, err := parseStrictOriginURL(targetURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid resolved URL %q: %v", domain.ErrValidation, targetURL, err)
	}
	targetOrigin, err := CanonicalOriginFromURL(u)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid origin for %q: %v", domain.ErrValidation, targetURL, err)
	}

	isApproved := matchesApprovedOrigin(prof, targetOrigin)
	isOverride := !isApproved
	if checkOverride && isOverride {
		if !isPrivilegedDevRole(input.Policy) {
			return nil, &domain.PolicyError{
				Code: "origin_lock",
				Err:  fmt.Errorf("connection %q origin lock: origin %s is not approved for role %s", prof.Name, targetOrigin, effectiveRole(input.Policy)),
			}
		}
		isLoopback := isLoopbackHost(u.Hostname())
		allowed := (allowStagingOverride) || (prof.AllowLocalDev && isLoopback)
		if !allowed {
			return nil, &domain.PolicyError{
				Code: "origin_lock",
				Err:  fmt.Errorf("connection %q origin lock: origin %s requires --conn override or allow_local_dev on loopback", prof.Name, targetOrigin),
			}
		}
	}

	// Enforce HTTP auth protection unless explicitly permitted or loopback local dev.
	if prof.Auth != nil && prof.Auth.Type != "" && !strings.EqualFold(prof.Auth.Type, "none") {
		if strings.EqualFold(u.Scheme, "http") && !prof.Auth.AllowHTTPAuth {
			isLocalLoopbackDev := isLoopbackHost(u.Hostname()) && (prof.AllowLocalDev || (allowStagingOverride && isPrivilegedDevRole(input.Policy)))
			if !isLocalLoopbackDev {
				return nil, &domain.PolicyError{
					Code: "http_auth_blocked",
					Err:  fmt.Errorf("connection %q refuses to send %s credentials over plaintext HTTP (%s)", prof.Name, prof.Auth.Type, targetOrigin),
				}
			}
		}
	}

	effEnv := strings.TrimSpace(input.Env)
	if effEnv == "" {
		effEnv = strings.TrimSpace(prof.DefaultEnv)
	}
	if effEnv == "" {
		effEnv = "default"
	}

	if input.Stderr != nil {
		_, _ = fmt.Fprintf(input.Stderr, "[conn: %s (%s) -> %s]\n", prof.Name, effEnv, targetOrigin)
	}

	return &ResolvedConnection{
		Profile:      prof,
		TargetURL:    u.String(),
		Origin:       targetOrigin,
		EffectiveEnv: effEnv,
		MatchedBy:    matchedBy,
		IsOverride:   isOverride,
	}, nil
}

// ParseConnTarget parses @conn/path, @conn?query, or @conn syntax.
// Bare /path arguments are never treated as connection references.
func ParseConnTarget(target string) (connName, relPath string, isConnRef bool, err error) {
	trimmed := strings.TrimSpace(target)
	if !strings.HasPrefix(trimmed, "@") {
		return "", "", false, nil
	}
	rest := trimmed[1:]
	if rest == "" {
		return "", "", true, fmt.Errorf("%w: empty connection name in %q", domain.ErrValidation, target)
	}
	cutIdx := strings.IndexAny(rest, "/?#")
	if cutIdx == -1 {
		connName = rest
		relPath = ""
	} else {
		connName = rest[:cutIdx]
		relPath = rest[cutIdx:]
	}
	if strings.TrimSpace(connName) == "" {
		return "", "", true, fmt.Errorf("%w: empty connection name in %q", domain.ErrValidation, target)
	}
	if strings.ContainsAny(connName, ": \t\r\n") {
		return "", "", true, fmt.Errorf("%w: invalid connection name %q", domain.ErrValidation, connName)
	}
	return connName, relPath, true, nil
}

func joinConnectionBaseAndPath(baseURL, relPath string) (string, error) {
	base, err := parseStrictOriginURL(baseURL)
	if err != nil {
		return "", fmt.Errorf("invalid base_url %q: %w", baseURL, err)
	}
	if relPath == "" {
		return base.String(), nil
	}
	ref, err := url.Parse(relPath)
	if err != nil {
		return "", fmt.Errorf("invalid path %q: %w", relPath, err)
	}
	if ref.Scheme != "" || ref.Host != "" {
		return "", fmt.Errorf("connection path suffix %q must not specify scheme or host", relPath)
	}

	joined := *base
	if ref.Path != "" {
		cleanSuffix := path.Clean("/" + strings.TrimLeft(ref.Path, "/"))
		if strings.HasSuffix(ref.Path, "/") && cleanSuffix != "/" {
			cleanSuffix += "/"
		}
		basePath := strings.TrimRight(base.Path, "/")
		if cleanSuffix == "/" {
			if basePath != "" {
				joined.Path = basePath + "/"
			} else {
				joined.Path = "/"
			}
		} else {
			joined.Path = basePath + cleanSuffix
		}
		joined.RawPath = ""
	}
	if ref.RawQuery != "" {
		if joined.RawQuery != "" {
			joined.RawQuery = joined.RawQuery + "&" + ref.RawQuery
		} else {
			joined.RawQuery = ref.RawQuery
		}
	}
	if ref.Fragment != "" {
		joined.Fragment = ref.Fragment
	}
	return joined.String(), nil
}

// CanonicalOriginString returns the canonical "(scheme, host, port)" origin string for rawURL
// (e.g. "https://api.example.com" or "http://127.0.0.1:8080").
func CanonicalOriginString(rawURL string) (string, error) {
	u, err := parseStrictOriginURL(rawURL)
	if err != nil {
		return "", err
	}
	return CanonicalOriginFromURL(u)
}

// CanonicalOriginFromURL returns the canonical origin string for u.
func CanonicalOriginFromURL(u *url.URL) (string, error) {
	if u == nil {
		return "", fmt.Errorf("nil URL")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || strings.Contains(host, "*") {
		return "", fmt.Errorf("invalid host %q", u.Host)
	}
	port := u.Port()
	if port == "" {
		if scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("%s://[%s]", scheme, host), nil
		}
		return fmt.Sprintf("%s://%s", scheme, host), nil
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)), nil
}

// SameOrigin reports whether two raw URLs share the exact same canonical (scheme, host, port) origin.
func SameOrigin(rawA, rawB string) bool {
	oa, errA := CanonicalOriginString(rawA)
	ob, errB := CanonicalOriginString(rawB)
	return errA == nil && errB == nil && oa != "" && oa == ob
}

func matchesApprovedOrigin(prof domain.ConnectionProfile, targetOrigin string) bool {
	if targetOrigin == "" {
		return false
	}
	if strings.TrimSpace(prof.BaseURL) != "" {
		if origin, err := CanonicalOriginString(prof.BaseURL); err == nil && origin == targetOrigin {
			return true
		}
	}
	for _, raw := range prof.Match.ExactOrigins {
		if strings.Contains(raw, "*") {
			continue
		}
		if origin, err := CanonicalOriginString(raw); err == nil && origin == targetOrigin {
			return true
		}
	}
	return false
}

func matchesPathPrefixes(prefixes []string, urlPath string) bool {
	if len(prefixes) == 0 {
		return true
	}
	p := urlPath
	if p == "" {
		p = "/"
	}
	for _, rawPref := range prefixes {
		pref := strings.TrimSpace(rawPref)
		if pref == "" {
			continue
		}
		if !strings.HasPrefix(pref, "/") {
			pref = "/" + pref
		}
		if strings.HasSuffix(pref, "/") {
			if strings.HasPrefix(p, pref) || p == strings.TrimRight(pref, "/") {
				return true
			}
			continue
		}
		if p == pref || strings.HasPrefix(p, pref+"/") {
			return true
		}
	}
	return false
}

func parseStrictOriginURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("empty URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, fmt.Errorf("empty host")
	}
	return u, nil
}

func normalizeTargetURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "://") {
		return trimmed
	}
	if config.IsLikelyURLTarget(trimmed) {
		return "http://" + trimmed
	}
	return trimmed
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func isPrivilegedDevRole(policy domain.SecurityPolicy) bool {
	role := effectiveRole(policy)
	switch role {
	case domain.RoleOwner, domain.RoleAdmin, domain.RoleEditor:
		return true
	default:
		return false
	}
}

func effectiveRole(policy domain.SecurityPolicy) string {
	role := strings.ToLower(strings.TrimSpace(policy.Role))
	if role != "" {
		return role
	}
	mode := strings.ToLower(strings.TrimSpace(policy.Mode))
	if (mode == domain.ModeCLI || mode == "") && policy.SSRFMode != domain.SSRFModeStrict {
		return domain.RoleOwner
	}
	return domain.RoleRunner
}

// BuildAuthHeaders returns cloned connection headers + resolved auth headers without mutating profile.
// Secrets are looked up exclusively through secretLookup (never directly reading os.Getenv inside conn).
func BuildAuthHeaders(
	profile domain.ConnectionProfile,
	session *domain.SessionRecord,
	secretLookup func(ref string) (string, bool),
) (map[string]string, error) {
	headers := make(map[string]string, len(profile.Headers)+1)
	for k, v := range profile.Headers {
		headers[k] = v
	}
	if profile.Auth == nil {
		return headers, nil
	}

	lookup := secretLookup
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}

	authType := strings.ToLower(strings.TrimSpace(profile.Auth.Type))
	switch authType {
	case "", "none":
		return headers, nil
	case "bearer":
		tok := ""
		if session != nil && session.AccessToken != "" {
			tok = session.AccessToken
		} else if profile.Auth.TokenRef != "" {
			var ok bool
			tok, ok = lookup(profile.Auth.TokenRef)
			if !ok || tok == "" {
				return nil, fmt.Errorf("secret ref %q not found for connection %q", profile.Auth.TokenRef, profile.Name)
			}
		}
		if tok != "" {
			headers["Authorization"] = "Bearer " + tok
		}
	case "basic":
		creds, ok := lookup(profile.Auth.BasicRef)
		if !ok || !strings.Contains(creds, ":") {
			return nil, fmt.Errorf("basic_ref %q not found or invalid for connection %q", profile.Auth.BasicRef, profile.Name)
		}
		headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(creds))
	case "api_key":
		val, ok := lookup(profile.Auth.TokenRef)
		if !ok || val == "" {
			return nil, fmt.Errorf("token_ref %q not found for connection %q", profile.Auth.TokenRef, profile.Name)
		}
		headerName := strings.TrimSpace(profile.Auth.HeaderName)
		if headerName == "" {
			headerName = "X-API-Key"
		}
		headers[headerName] = val
	case "oauth2_cc", "collection_login":
		if session != nil && session.AccessToken != "" {
			headerName := strings.TrimSpace(profile.Auth.HeaderName)
			if headerName == "" {
				headers["Authorization"] = "Bearer " + session.AccessToken
			} else {
				headers[headerName] = session.AccessToken
			}
		}
	default:
		return nil, fmt.Errorf("unsupported auth type %q for connection %q", profile.Auth.Type, profile.Name)
	}
	return headers, nil
}
