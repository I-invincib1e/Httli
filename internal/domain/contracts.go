// Package domain defines the canonical cross-package contracts, RBAC models,
// connection schemas, security policies, and store/runner interfaces shared by all Httli subsystems.
package domain

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"
)

// Role constants define workspace and per-environment RBAC levels.
const (
	RoleOwner  = "owner"
	RoleAdmin  = "admin"
	RoleEditor = "editor"
	RoleRunner = "runner"
	RoleViewer = "viewer"
)

// Execution mode constants for SecurityPolicy.Mode.
const (
	ModeCLI    = "cli"
	ModeServer = "server"
	ModeMCP    = "mcp"
)

// SSRF protection mode constants for SecurityPolicy.SSRFMode.
const (
	SSRFModeOff    = "off"
	SSRFModeStrict = "strict"
)

// Secret and environment variable scopes.
const (
	ScopeShared       = "shared"
	ScopeUserOverride = "user_override"
)

// Sentinel errors returned across store, auth, policy, and runner boundaries.
var (
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrNotFound     = errors.New("not found")
	ErrConflict     = errors.New("version conflict")
	ErrValidation   = errors.New("validation failed")
)

// PolicyError indicates a request or operation was blocked by a security policy
// (such as --read-only, host allowlist, runner lock, local file block, or SSRF dial guard).
type PolicyError struct {
	Code string
	Err  error
}

func (e *PolicyError) Error() string {
	if e == nil || e.Err == nil {
		return "policy violation"
	}
	if e.Code != "" {
		return fmt.Sprintf("policy violation (%s): %v", e.Code, e.Err)
	}
	return e.Err.Error()
}

func (e *PolicyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Actor identifies the authenticated user, system/workspace role, and token context.
type Actor struct {
	UserID   string `json:"user_id"`
	Username string `json:"username,omitempty"`
	Role     string `json:"role"`
	TokenID  string `json:"token_id,omitempty"`
}

// SecurityPolicy governs runtime execution boundaries across CLI, MCP, and server modes.
type SecurityPolicy struct {
	Mode                    string         `json:"mode"`
	Role                    string         `json:"role"`
	AllowPrivilegedMutators bool           `json:"allow_privileged_mutators"`
	AllowLocalFiles         bool           `json:"allow_local_files"`
	AllowProcessEnv         bool           `json:"allow_process_env"`
	AllowInsecureTLS        bool           `json:"allow_insecure_tls"`
	SSRFMode                string         `json:"ssrf_mode"`
	AllowedCIDRs            []netip.Prefix `json:"allowed_cidrs,omitempty"`
	AllowedHosts            string         `json:"allowed_hosts,omitempty"`
	ReadOnly                bool           `json:"read_only"`
	MaxBufferedBodyBytes    int64          `json:"max_buffered_body_bytes,omitempty"`
}

// SecretScrubber redacts known credential patterns AND exact resolved secret substrings
// (including URL-encoded and Base64-encoded forms) from output, errors, and MCP payloads.
type SecretScrubber interface {
	ScrubString(s string) string
	ScrubBytes(b []byte) []byte
	ScrubError(err error) error
	WrapWriter(w io.Writer) io.Writer
}

// SafeOverrides are display, formatting, and non-privileged runtime parameters allowed even for runner/MCP roles.
type SafeOverrides struct {
	Format     string        `json:"format,omitempty"`
	MaxBytes   int           `json:"max_bytes,omitempty"`
	Silent     bool          `json:"silent,omitempty"`
	Quiet      bool          `json:"quiet,omitempty"`
	Raw        bool          `json:"raw,omitempty"`
	StatusOnly bool          `json:"status_only,omitempty"`
	Shape      bool          `json:"shape,omitempty"`
	Extract    string        `json:"extract,omitempty"`
	Timeout    time.Duration `json:"timeout,omitempty"`
}

// PrivilegedMutators are request-altering overrides blocked for runner/MCP roles to prevent secret exfiltration.
type PrivilegedMutators struct {
	Method          *string           `json:"method,omitempty"`
	URL             *string           `json:"url,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            *string           `json:"body,omitempty"`
	AllowedHosts    *string           `json:"allowed_hosts,omitempty"`
	Env             *string           `json:"env,omitempty"`
	Insecure        *bool             `json:"insecure,omitempty"`
	CACert          *string           `json:"cacert,omitempty"`
	FollowRedirects *bool             `json:"follow_redirects,omitempty"`
	Capture         []string          `json:"capture,omitempty"`
}

// RequestData represents a saved secret-free collection request template ({{VAR}} placeholders only).
type RequestData struct {
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Query           []string          `json:"query,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	BearerToken     string            `json:"bearer_token,omitempty"`
	BasicAuth       string            `json:"basic_auth,omitempty"`
	TimeoutStr      string            `json:"timeout,omitempty"`
	FollowRedirects bool              `json:"follow_redirects,omitempty"`
	Insecure        bool              `json:"insecure,omitempty"`
	CACert          string            `json:"cacert,omitempty"`
	Retry           int               `json:"retry,omitempty"`
	RetryDelay      int               `json:"retry_delay,omitempty"`
	RetryBackoff    bool              `json:"retry_backoff,omitempty"`
	RetryUnsafe     bool              `json:"retry_unsafe,omitempty"`
	Stream          bool              `json:"stream,omitempty"`
	Extract         string            `json:"extract,omitempty"`
	IdleTimeoutStr  string            `json:"idle_timeout,omitempty"`
	Usage           string            `json:"usage,omitempty"`
	Assert          []string          `json:"assert,omitempty"`
	Capture         []string          `json:"capture,omitempty"`
	Order           *int              `json:"order,omitempty"`
	Description     string            `json:"description,omitempty"`
	Connection      string            `json:"connection,omitempty"`
	Version         int64             `json:"version,omitempty"`
	ETag            string            `json:"etag,omitempty"`
	OwnerID         string            `json:"owner_id,omitempty"`
	UpdatedBy       string            `json:"updated_by,omitempty"`
	CreatedAt       string            `json:"created_at,omitempty"`
	UpdatedAt       string            `json:"updated_at,omitempty"`
}

// CollectionStorage mirrors the .httli/collections.json file structure.
type CollectionStorage struct {
	Requests map[string]RequestData `json:"requests"`
}

// RequestSummary exposes safe, secret-free request metadata for listing, MCP inspection, and UI.
type RequestSummary struct {
	CollectionID string   `json:"collection_id"`
	RequestID    string   `json:"request_id"`
	Method       string   `json:"method"`
	URLTemplate  string   `json:"url_template"`
	Description  string   `json:"description,omitempty"`
	HeaderNames  []string `json:"header_names,omitempty"`
	RequiredEnvs []string `json:"required_envs,omitempty"`
	Connection   string   `json:"connection,omitempty"`
	Order        *int     `json:"order,omitempty"`
}

// CollectionSummary groups safe request metadata for a collection/namespace.
type CollectionSummary struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	Description  string           `json:"description,omitempty"`
	RequiredEnvs []string         `json:"required_envs,omitempty"`
	Requests     []RequestSummary `json:"requests,omitempty"`
}

// MatchRule defines explicit matching targets for ConnectionProfile selection.
type MatchRule struct {
	ExactOrigins []string `json:"exact_origins,omitempty"`
	Hosts        []string `json:"hosts,omitempty"`
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	Priority     int      `json:"priority,omitempty"`
}

// AuthProfile defines origin-locked authentication and 401 refresh behavior.
type AuthProfile struct {
	Type            string   `json:"type"` // none | bearer | basic | api_key | oauth2_cc | collection_login
	TokenRef        string   `json:"token_ref,omitempty"`
	BasicRef        string   `json:"basic_ref,omitempty"`
	HeaderName      string   `json:"header_name,omitempty"`
	TokenURL        string   `json:"token_url,omitempty"`
	ClientIDRef     string   `json:"client_id_ref,omitempty"`
	ClientSecretRef string   `json:"client_secret_ref,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	LoginCollection string   `json:"login_collection,omitempty"`
	CaptureTokenVar string   `json:"capture_token_var,omitempty"`
	RefreshOn401    bool     `json:"refresh_on_401,omitempty"`
	AllowHTTPAuth   bool     `json:"allow_http_auth,omitempty"`
}

// TLSProfile configures custom CA trust, mTLS certs, and dev-only insecure overrides.
type TLSProfile struct {
	CACert     string `json:"cacert,omitempty"`
	CACertPEM  []byte `json:"cacert_pem,omitempty"`
	ClientCert string `json:"client_cert,omitempty"`
	ClientKey  string `json:"client_key,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
}

// ConnectionProfile represents a named connection entry in .httli/connections.json.
type ConnectionProfile struct {
	Name            string            `json:"name"`
	BaseURL         string            `json:"base_url,omitempty"`
	Match           MatchRule         `json:"match,omitempty"`
	DefaultEnv      string            `json:"default_env,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Auth            *AuthProfile      `json:"auth,omitempty"`
	TLS             *TLSProfile       `json:"tls,omitempty"`
	ProxyURL        string            `json:"proxy_url,omitempty"`
	Resolve         map[string]string `json:"resolve,omitempty"`
	Timeout         string            `json:"timeout,omitempty"`
	IdleTimeout     string            `json:"idle_timeout,omitempty"`
	Usage           string            `json:"usage,omitempty"`
	AllowedHosts    string            `json:"allowed_hosts,omitempty"`
	ReadOnly        bool              `json:"read_only,omitempty"`
	CookieJar       bool              `json:"cookie_jar,omitempty"`
	PersistCaptures bool              `json:"persist_captures,omitempty"`
	AllowLocalDev   bool              `json:"allow_local_dev,omitempty"`
	Version         int64             `json:"version,omitempty"`
}

// ConnectionsFile represents the persisted .httli/connections.json structure.
type ConnectionsFile struct {
	Connections map[string]ConnectionProfile `json:"connections"`
}

// ConnectionSummary exposes non-secret connection profile metadata for listing and MCP.
type ConnectionSummary struct {
	Name       string `json:"name"`
	BaseURL    string `json:"base_url,omitempty"`
	Origin     string `json:"origin,omitempty"`
	AuthType   string `json:"auth_type,omitempty"`
	DefaultEnv string `json:"default_env,omitempty"`
}

// SessionKey uniquely isolates cached auth tokens and captures per tenant, environment, user, and connection.
type SessionKey struct {
	WorkspaceID    string `json:"workspace_id"`
	EnvName        string `json:"env_name"`
	UserID         string `json:"user_id"`
	ConnectionName string `json:"connection_name"`
	Origin         string `json:"origin"`
}

// SessionRecord stores encrypted runtime auth/capture session state.
type SessionRecord struct {
	Key          SessionKey        `json:"key"`
	AccessToken  string            `json:"access_token,omitempty"`
	RefreshToken string            `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time         `json:"expires_at,omitempty"`
	CapturedVars map[string]string `json:"captured_vars,omitempty"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

// User represents a self-hosted Httli account.
type User struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	Email        string     `json:"email"`
	DisplayName  string     `json:"display_name,omitempty"`
	PasswordHash string     `json:"-"`
	OIDCIssuer   string     `json:"oidc_issuer,omitempty"`
	OIDCSubject  string     `json:"oidc_subject,omitempty"`
	SystemRole   string     `json:"system_role"`
	DisabledAt   *time.Time `json:"disabled_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// Workspace represents a team/project namespace with its own envelope-wrapped DEK.
type Workspace struct {
	ID         string    `json:"id"`
	Slug       string    `json:"slug"`
	Name       string    `json:"name"`
	WrappedDEK []byte    `json:"-"`
	KEKVersion int       `json:"kek_version"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// EnvMembership binds a user to a role within a specific workspace environment ("dev", "staging", "prod", or "*").
type EnvMembership struct {
	WorkspaceID string    `json:"workspace_id"`
	UserID      string    `json:"user_id"`
	EnvName     string    `json:"env_name"`
	Role        string    `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// TokenRecord stores a hashed Personal Access Token (httli_pat_...) with scoped per-env roles.
type TokenRecord struct {
	ID          string            `json:"id"`
	Prefix      string            `json:"prefix"`
	TokenHash   string            `json:"-"`
	UserID      string            `json:"user_id"`
	WorkspaceID string            `json:"workspace_id"`
	Name        string            `json:"name,omitempty"`
	EnvRoles    map[string]string `json:"env_roles"`
	ExpiresAt   *time.Time        `json:"expires_at,omitempty"`
	RevokedAt   *time.Time        `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time        `json:"last_used_at,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
}

// String implements fmt.Stringer without exposing secret values or ciphertext bytes.
func (r EnvVarRecord) String() string {
	val := r.PlainValue
	if r.IsSecret && val != "" {
		val = "[REDACTED]"
	}
	return fmt.Sprintf("EnvVarRecord{WorkspaceID:%q EnvName:%q Scope:%q OwnerUserID:%q Key:%q IsSecret:%t AdminOnly:%t Value:%q Version:%d}",
		r.WorkspaceID, r.EnvName, r.Scope, r.OwnerUserID, r.Key, r.IsSecret, r.AdminOnly, val, r.Version)
}

// GoString implements fmt.GoStringer without exposing secret values or ciphertext bytes.
func (r EnvVarRecord) GoString() string {
	return r.String()
}

// EnvVarRecord stores a workspace or user-override environment variable (encrypted when IsSecret is true).
type EnvVarRecord struct {
	WorkspaceID string    `json:"workspace_id"`
	EnvName     string    `json:"env_name"`
	Scope       string    `json:"scope"`
	OwnerUserID string    `json:"owner_user_id,omitempty"`
	Key         string    `json:"key"`
	IsSecret    bool      `json:"is_secret"`
	AdminOnly   bool      `json:"admin_only,omitempty"`
	PlainValue  string    `json:"value,omitempty"` // populated only for non-secret vars or authorized decryption
	Ciphertext  []byte    `json:"-"`
	Nonce       []byte    `json:"-"`
	KeyVersion  int       `json:"key_version"`
	Version     int64     `json:"version"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// MaskedEnvVar represents an API-safe environment variable listing without secret plaintext.
type MaskedEnvVar struct {
	Key       string    `json:"key"`
	EnvName   string    `json:"env_name"`
	Scope     string    `json:"scope"`
	IsSecret  bool      `json:"is_secret"`
	AdminOnly bool      `json:"admin_only,omitempty"`
	Masked    string    `json:"masked_value"`
	Version   int64     `json:"version"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AuditEvent is an append-only, secret-free record of security-relevant actions.
type AuditEvent struct {
	ID           string            `json:"id"`
	Timestamp    time.Time         `json:"timestamp"`
	WorkspaceID  string            `json:"workspace_id,omitempty"`
	EnvName      string            `json:"env_name,omitempty"`
	ActorUserID  string            `json:"actor_user_id,omitempty"`
	ActorTokenID string            `json:"actor_token_id,omitempty"`
	Action       string            `json:"action"`
	TargetType   string            `json:"target_type,omitempty"`
	TargetID     string            `json:"target_id,omitempty"`
	StatusCode   int               `json:"status_code,omitempty"`
	RemoteIP     string            `json:"remote_ip,omitempty"`
	Outcome      string            `json:"outcome"`
	Summary      map[string]string `json:"summary,omitempty"`
}

// RunRequest describes a request to execute a saved collection item under an approved policy.
type RunRequest struct {
	WorkspaceID  string              `json:"workspace_id"`
	CollectionID string              `json:"collection_id"`
	RequestID    string              `json:"request_id"`
	EnvName      string              `json:"env_name"`
	UserID       string              `json:"user_id"`
	Stream       bool                `json:"stream,omitempty"`
	Overrides    *SafeOverrides      `json:"overrides,omitempty"`
	Mutators     *PrivilegedMutators `json:"mutators,omitempty"`
}

// ExecutionMetrics carries protocol-honest timing and stream diagnostics.
type ExecutionMetrics struct {
	DurationMs     int64   `json:"duration_ms"`
	ConnectMs      *int64  `json:"connect_ms,omitempty"`
	ReusedConn     bool    `json:"reused_conn,omitempty"`
	StreamMode     string  `json:"stream_mode,omitempty"`
	TTFBMs         int64   `json:"ttfb_ms"`
	TTFEMs         *int64  `json:"ttfe_ms,omitempty"`
	TTFTMs         *int64  `json:"ttft_ms,omitempty"`
	Events         int     `json:"events,omitempty"`
	LongestStallMs int64   `json:"longest_stall_ms,omitempty"`
	Termination    string  `json:"termination,omitempty"`
	InputTokens    int64   `json:"input_tokens,omitempty"`
	OutputTokens   int64   `json:"output_tokens,omitempty"`
	TokensPerSec   float64 `json:"tokens_per_sec,omitempty"`
}

// RunResult is the scrubbed result of executing a saved collection request.
type RunResult struct {
	StatusCode int                 `json:"status_code"`
	Status     string              `json:"status"`
	Headers    map[string][]string `json:"headers,omitempty"`
	Body       []byte              `json:"body,omitempty"`
	Truncated  bool                `json:"truncated,omitempty"`
	Metrics    ExecutionMetrics    `json:"metrics"`
}

// StreamChunk represents one incremental SSE/NDJSON event or final summary over a streaming execution.
type StreamChunk struct {
	Type      string     `json:"type"` // "event", "summary", "error"
	Event     string     `json:"event,omitempty"`
	ID        string     `json:"id,omitempty"`
	ElapsedMs int64      `json:"elapsed_ms"`
	Data      []byte     `json:"data,omitempty"`
	Summary   *RunResult `json:"summary,omitempty"`
	Err       string     `json:"err,omitempty"`
}

// CapturedVar holds an in-memory workflow variable extracted during batch execution.
type CapturedVar struct {
	Value    string `json:"-"`
	IsSecret bool   `json:"is_secret,omitempty"`
}

// BatchStepOutcome carries a single batch step's scrubbed RunResult, any assertion error,
// and in-memory captures carried server-side into subsequent batch steps.
type BatchStepOutcome struct {
	Result         *RunResult             `json:"result,omitempty"`
	AssertionError string                 `json:"assertion_error,omitempty"`
	Captures       map[string]CapturedVar `json:"-"`
	ResolvedURL    string                 `json:"resolved_url,omitempty"`
	Method         string                 `json:"method,omitempty"`
}

// RunAllStepResult represents one executed request inside a server-side batch run.
type RunAllStepResult struct {
	Name         string  `json:"name"`
	Method       string  `json:"method"`
	URL          string  `json:"url"`
	StatusCode   int     `json:"status_code"`
	DurationMs   int64   `json:"duration_ms"`
	StreamMode   string  `json:"stream_mode,omitempty"`
	TTFEMs       *int64  `json:"ttfe_ms,omitempty"`
	TTFTMs       *int64  `json:"ttft_ms,omitempty"`
	Events       int     `json:"events,omitempty"`
	Termination  string  `json:"termination,omitempty"`
	InputTokens  int64   `json:"input_tokens,omitempty"`
	OutputTokens int64   `json:"output_tokens,omitempty"`
	TokensPerSec float64 `json:"tokens_per_sec,omitempty"`
	Error        string  `json:"error,omitempty"`
}

// RunAllResult summarizes a sequential remote batch run over saved collection requests.
type RunAllResult struct {
	WorkspaceID      string             `json:"workspace_id"`
	EnvName          string             `json:"env_name"`
	StoppedOnFailure bool               `json:"stopped_on_failure,omitempty"`
	Total            int                `json:"total"`
	Passed           int                `json:"passed"`
	Failed           int                `json:"failed"`
	DurationMs       int64              `json:"duration_ms"`
	Results          []RunAllStepResult `json:"results"`
}

// Runner executes immutable saved collection requests under an enforced SecurityPolicy.
type Runner interface {
	RunCollectionRequest(ctx context.Context, policy SecurityPolicy, req RunRequest) (*RunResult, error)
	StreamCollectionRequest(ctx context.Context, policy SecurityPolicy, req RunRequest, emit func(StreamChunk) error) (*RunResult, error)
}

// WorkspaceStore defines persistence operations for multi-user state, encrypted secrets, RBAC, collections, connections, and audit logs.
type WorkspaceStore interface {
	// Users & Workspaces
	CreateUser(ctx context.Context, u User) error
	GetUserByID(ctx context.Context, id string) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	GetUserByOIDC(ctx context.Context, issuer, subject string) (*User, error)

	CreateWorkspace(ctx context.Context, w Workspace) error
	GetWorkspace(ctx context.Context, idOrSlug string) (*Workspace, error)

	// Per-Environment RBAC & PATs
	SetEnvMembership(ctx context.Context, m EnvMembership) error
	GetEnvRole(ctx context.Context, workspaceID, userID, envName string) (string, error)
	CreateToken(ctx context.Context, t TokenRecord) error
	GetTokenByHash(ctx context.Context, tokenHash string) (*TokenRecord, error)
	RevokeToken(ctx context.Context, tokenID string) error

	// Encrypted Secrets & Environment Variables
	PutEnvVar(ctx context.Context, v EnvVarRecord) error
	GetEnvVar(ctx context.Context, workspaceID, envName, scope, ownerUserID, key string) (*EnvVarRecord, error)
	ListEnvVars(ctx context.Context, workspaceID, envName string) ([]EnvVarRecord, error)
	DeleteEnvVar(ctx context.Context, workspaceID, envName, scope, ownerUserID, key string, expectedVersion int64) error

	// Safe Metadata Views (for MCP, CLI, and Server)
	ListCollections(ctx context.Context, workspaceID string) ([]CollectionSummary, error)
	GetRequestSummary(ctx context.Context, workspaceID, collectionID, requestID string) (*RequestSummary, error)
	ListConnections(ctx context.Context, workspaceID string) ([]ConnectionSummary, error)

	// Audit Trail
	AppendAudit(ctx context.Context, ev AuditEvent) error
	ListAudit(ctx context.Context, workspaceID string, limit int) ([]AuditEvent, error)
}

// ManagementStore extends WorkspaceStore with self-hosted workspace, user, RBAC membership,
// collection, and connection management operations for httli serve.
type ManagementStore interface {
	WorkspaceStore

	ListWorkspaces(ctx context.Context) ([]Workspace, error)
	ListUserWorkspaces(ctx context.Context, userID string) ([]Workspace, error)
	ListUsers(ctx context.Context) ([]User, error)
	SetUserDisabled(ctx context.Context, userID string, disabled bool) error

	ListEnvMemberships(ctx context.Context, workspaceID string) ([]EnvMembership, error)
	DeleteEnvMembership(ctx context.Context, workspaceID, userID, envName string) error

	PutCollectionRequest(ctx context.Context, workspaceID, collectionID, requestID string, rd RequestData) error
	GetCollectionRequest(ctx context.Context, workspaceID, collectionID, requestID string) (*RequestData, error)
	DeleteCollectionRequest(ctx context.Context, workspaceID, collectionID, requestID string) error

	PutConnection(ctx context.Context, workspaceID string, prof ConnectionProfile) error
	GetConnection(ctx context.Context, workspaceID, name string) (*ConnectionProfile, error)
	DeleteConnection(ctx context.Context, workspaceID, name string) error
}
