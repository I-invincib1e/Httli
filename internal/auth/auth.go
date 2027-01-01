// Package auth provides Argon2id password hashing, scoped Personal Access Tokens,
// signed session JWTs, OIDC PKCE (S256) discovery/JWKS verification, and per-environment RBAC.
package auth

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
	"golang.org/x/crypto/argon2"
)

const (
	// PATPrefix identifies Httli scoped Personal Access Tokens.
	PATPrefix = "httli_pat_"

	defaultSessionTTL             = 12 * time.Hour
	defaultSessionIss             = "httli"
	defaultOIDCStateTTL           = 10 * time.Minute
	DefaultMaxOIDCStates          = 2048
	DefaultMaxOIDCStatesPerClient = 16
	defaultMaxConsumedOIDCStates  = 8192
	DefaultMaxConcurrentAuthOps   = 8
	DefaultAuthQueueTimeout       = 2 * time.Second
	defaultDiscoveryTTL           = 5 * time.Minute
	jwtClockSkew                  = 30 * time.Second
	maxOIDCResponseSize           = 2 * 1024 * 1024
	oidcCookieAAD                 = "httli-oidc-state-cookie-v1"
	sessionCookieAAD              = "httli-web-session-cookie-v1"
)

// ErrOIDCStateCapacity indicates the pending OIDC PKCE login state cache reached its capacity bound.
var ErrOIDCStateCapacity = errors.New("too many pending OIDC login states")

// ErrAuthCapacity indicates Argon2id concurrency capacity was exhausted or timed out.
var ErrAuthCapacity = errors.New("authentication capacity exceeded")

// Permission enumerates fine-grained authorization capabilities checked against per-env RBAC.
type Permission string

const (
	PermCollectionRead      Permission = "collection:read"
	PermCollectionWrite     Permission = "collection:write"
	PermRun                 Permission = "run:execute"
	PermRunMutate           Permission = "run:mutate"
	PermSecretReadMetadata  Permission = "secret:read_metadata"
	PermSecretReadPlaintext Permission = "secret:read_plaintext"
	PermSecretWrite         Permission = "secret:write"
	PermAdminSecret         Permission = "secret:admin_only"
	PermAuditRead           Permission = "audit:read"
	PermMembershipManage    Permission = "membership:manage"
)

// RoleRank returns the hierarchical privilege level of a role (higher is more privileged).
func RoleRank(role string) int {
	switch role {
	case domain.RoleOwner:
		return 5
	case domain.RoleAdmin:
		return 4
	case domain.RoleEditor:
		return 3
	case domain.RoleRunner:
		return 2
	case domain.RoleViewer:
		return 1
	default:
		return 0
	}
}

// IsValidRole reports whether role is one of the 5 canonical RBAC roles.
func IsValidRole(role string) bool {
	return RoleRank(role) > 0
}

// MinRole returns the lower-privileged of roles a and b (used to cap PATs against current membership).
func MinRole(a, b string) string {
	if RoleRank(a) <= RoleRank(b) {
		return a
	}
	return b
}

// Allows reports whether role is authorized to perform perm.
func Allows(role string, perm Permission) bool {
	rank := RoleRank(role)
	if rank == 0 {
		return false
	}
	switch perm {
	case PermCollectionRead:
		return rank >= RoleRank(domain.RoleViewer)
	case PermRun:
		return rank >= RoleRank(domain.RoleRunner)
	case PermRunMutate, PermCollectionWrite, PermSecretReadMetadata, PermSecretReadPlaintext, PermSecretWrite:
		return rank >= RoleRank(domain.RoleEditor)
	case PermAdminSecret, PermAuditRead, PermMembershipManage:
		return rank >= RoleRank(domain.RoleAdmin)
	default:
		return false
	}
}

// SecurityPolicyForRole derives the server execution SecurityPolicy for role,
// strictly disabling local files, process env, insecure TLS, and enforcing strict SSRF mode.
func SecurityPolicyForRole(role string, base domain.SecurityPolicy) domain.SecurityPolicy {
	p := base
	p.Mode = domain.ModeServer
	p.Role = role
	p.AllowPrivilegedMutators = Allows(role, PermRunMutate)
	p.AllowLocalFiles = false
	p.AllowProcessEnv = false
	p.AllowInsecureTLS = false
	p.SSRFMode = domain.SSRFModeStrict
	return p
}

// VerifiedPolicy binds an RBAC-authorized Actor together with the locked SecurityPolicy
// computed for their resolved environment role. Unexported fields enforce construction via AuthorizeEnvPolicy.
type VerifiedPolicy struct {
	actor  *domain.Actor
	policy domain.SecurityPolicy
}

// Actor returns the authorized actor record.
func (vp VerifiedPolicy) Actor() *domain.Actor {
	return vp.actor
}

// Policy returns the server-enforced SecurityPolicy locked to the actor's environment role.
func (vp VerifiedPolicy) Policy() domain.SecurityPolicy {
	return vp.policy
}

// AuthorizeEnvPolicy verifies perm for id on (workspaceID, envName) and returns both
// the authorized Actor and the role-locked SecurityPolicy in a single VerifiedPolicy capability.
func (s *Service) AuthorizeEnvPolicy(ctx context.Context, id *AuthIdentity, workspaceID, envName string, perm Permission, basePolicy domain.SecurityPolicy) (VerifiedPolicy, error) {
	actor, err := s.AuthorizeEnv(ctx, id, workspaceID, envName, perm)
	if err != nil {
		return VerifiedPolicy{}, err
	}
	return VerifiedPolicy{
		actor:  actor,
		policy: SecurityPolicyForRole(actor.Role, basePolicy),
	}, nil
}

// --- Argon2id Password Hashing ---

// Argon2Params configures Argon2id password derivation.
type Argon2Params struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2Params returns OWASP-aligned Argon2id parameters.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Memory:      64 * 1024,
		Iterations:  3,
		Parallelism: 2,
		SaltLength:  16,
		KeyLength:   32,
	}
}

// HashPassword hashes password with Argon2id using DefaultArgon2Params.
func HashPassword(password string) (string, error) {
	return HashPasswordWithParams(password, DefaultArgon2Params())
}

// HashPasswordWithParams hashes password with Argon2id and encodes it in standard PHC format.
func HashPasswordWithParams(password string, p Argon2Params) (string, error) {
	if password == "" {
		return "", fmt.Errorf("%w: password must not be empty", domain.ErrValidation)
	}
	if p.Memory == 0 || p.Iterations == 0 || p.Parallelism == 0 || p.SaltLength < 8 || p.KeyLength < 16 {
		return "", fmt.Errorf("%w: invalid argon2 parameters", domain.ErrValidation)
	}
	salt := make([]byte, p.SaltLength)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hashBytes := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hashBytes)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Iterations, p.Parallelism, b64Salt, b64Hash), nil
}

// VerifyPassword verifies password against a PHC-encoded Argon2id hash in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	if password == "" || encodedHash == "" {
		return false, nil
	}
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, fmt.Errorf("%w: unsupported password hash format", domain.ErrValidation)
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, fmt.Errorf("%w: unsupported argon2 version", domain.ErrValidation)
	}

	var mem, iter uint32
	var par uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &iter, &par); err != nil || mem == 0 || iter == 0 || par == 0 {
		return false, fmt.Errorf("%w: malformed argon2 parameters", domain.ErrValidation)
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false, fmt.Errorf("%w: malformed argon2 salt", domain.ErrValidation)
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) < 16 {
		return false, fmt.Errorf("%w: malformed argon2 digest", domain.ErrValidation)
	}

	computed := argon2.IDKey([]byte(password), salt, iter, mem, par, uint32(len(expectedHash)))
	ok := subtle.ConstantTimeCompare(computed, expectedHash) == 1
	return ok, nil
}

// --- Personal Access Tokens ---

// HashToken computes the SHA-256 hex digest of a raw Personal Access Token.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// GeneratePAT mints a new scoped PAT in the format httli_pat_<prefix>_<rand>.
func GeneratePAT() (rawToken, prefix, tokenHash string, err error) {
	prefixBytes := make([]byte, 4)
	if _, err = io.ReadFull(rand.Reader, prefixBytes); err != nil {
		return "", "", "", err
	}
	secretBytes := make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, secretBytes); err != nil {
		return "", "", "", err
	}
	prefix = hex.EncodeToString(prefixBytes)
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	rawToken = PATPrefix + prefix + "_" + secret
	tokenHash = HashToken(rawToken)
	return rawToken, prefix, tokenHash, nil
}

// ParsePAT extracts prefix and secret from a raw httli_pat_<prefix>_<rand> token.
func ParsePAT(rawToken string) (prefix, secret string, ok bool) {
	if !strings.HasPrefix(rawToken, PATPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(rawToken, PATPrefix)
	p, s, found := strings.Cut(rest, "_")
	if !found || len(p) < 4 || len(s) < 16 {
		return "", "", false
	}
	return p, s, true
}

// --- Auth Service, Session JWTs & OIDC PKCE ---

// Config configures the authentication & RBAC service.
type Config struct {
	Store                domain.WorkspaceStore
	SigningKey           []byte
	SessionIssuer        string
	SessionTTL           time.Duration
	Argon2               *Argon2Params
	MaxConcurrentAuthOps int
	AuthQueueTimeout     time.Duration
	OIDC                 *OIDCConfig
	Now                  func() time.Time
}

// OIDCConfig configures OIDC Authorization Code + PKCE (S256) with Discovery and JWKS validation.
type OIDCConfig struct {
	Issuer                 string
	ClientID               string
	ClientSecret           redact.SecretString
	AllowInsecureHTTP      bool
	RedirectURL            string
	Scopes                 []string
	AutoProvision          bool
	DefaultSystemRole      string
	MaxOIDCStates          int
	MaxOIDCStatesPerClient int
	HTTPClient             *http.Client
}

// SessionClaims represents the payload of an Httli HS256 session JWT.
type SessionClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Username  string `json:"username,omitempty"`
	Role      string `json:"role,omitempty"`
	JTI       string `json:"jti"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// LoginResult is returned on successful password or OIDC login.
type LoginResult struct {
	AccessToken string      `json:"access_token"`
	TokenType   string      `json:"token_type"`
	ExpiresAt   time.Time   `json:"expires_at"`
	User        domain.User `json:"user"`
}

// CreatePATRequest specifies parameters for minting a scoped Personal Access Token.
type CreatePATRequest struct {
	WorkspaceID string            `json:"workspace_id"`
	Name        string            `json:"name"`
	EnvRoles    map[string]string `json:"env_roles"`
	ExpiresIn   time.Duration     `json:"-"`
}

// AuthIdentity represents an authenticated caller (session JWT or scoped PAT).
type AuthIdentity struct {
	User  domain.User
	Token *domain.TokenRecord
	IsPAT bool
}

type oidcDiscovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint,omitempty"`
	IDTokenSigningAlgs    []string `json:"id_token_signing_alg_values_supported,omitempty"`
}

type pendingOIDCState struct {
	CodeVerifier string
	Nonce        string
	ClientKey    string
	Flow         string
	Seq          uint64
	ExpiresAt    time.Time
}

type consumedOIDCState struct {
	Seq       uint64
	ExpiresAt time.Time
}

type oidcCookiePayload struct {
	State        string `json:"s"`
	CodeVerifier string `json:"v"`
	Nonce        string `json:"n"`
	Flow         string `json:"f,omitempty"`
	ExpiresAt    int64  `json:"e"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Crv string `json:"crv,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type jwksDoc struct {
	Keys []jwkKey `json:"keys"`
}

type parsedJWK struct {
	kid string
	alg string
	use string
	pub crypto.PublicKey
}

// Service implements authentication, token minting, OIDC PKCE, and per-environment RBAC.
type Service struct {
	store            domain.WorkspaceStore
	signingKey       []byte
	oidcCookieKey    []byte
	sessionCookieKey []byte
	sessionIssuer    string
	sessionTTL       time.Duration
	argon2           Argon2Params
	authSem          chan struct{}
	authQueueTimeout time.Duration
	oidc             *OIDCConfig
	now              func() time.Time

	oidcMu                 sync.Mutex
	oidcStates             map[string]pendingOIDCState
	consumedStates         map[string]consumedOIDCState
	oidcSeq                uint64
	maxOIDCStates          int
	maxOIDCStatesPerClient int
	cachedDiscovery        *oidcDiscovery
	discoveryExpiry        time.Time
	cachedJWKS             []parsedJWK
	jwksURI                string
}

// DeriveSigningKey derives an isolated 32-byte HMAC signing key from a master key.
func DeriveSigningKey(masterKey []byte) ([]byte, error) {
	if len(masterKey) < 32 {
		return nil, fmt.Errorf("%w: master key must be at least 32 bytes", domain.ErrValidation)
	}
	mac := hmac.New(sha256.New, masterKey)
	_, _ = mac.Write([]byte("httli-session-jwt-signing-v1"))
	return mac.Sum(nil), nil
}

// NewService constructs an auth Service. SigningKey must be at least 32 bytes.
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store is required", domain.ErrValidation)
	}
	if len(cfg.SigningKey) < 32 {
		return nil, fmt.Errorf("%w: session signing key must be at least 32 bytes", domain.ErrValidation)
	}
	issuer := strings.TrimSpace(cfg.SessionIssuer)
	if issuer == "" {
		issuer = defaultSessionIss
	}
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	argonParams := DefaultArgon2Params()
	if cfg.Argon2 != nil {
		argonParams = *cfg.Argon2
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var oidcCopy *OIDCConfig
	if cfg.OIDC != nil {
		cp := *cfg.OIDC
		cp.Issuer = strings.TrimRight(strings.TrimSpace(cp.Issuer), "/")
		cp.ClientID = strings.TrimSpace(cp.ClientID)
		cp.RedirectURL = strings.TrimSpace(cp.RedirectURL)
		if cp.Issuer == "" || cp.ClientID == "" || cp.RedirectURL == "" {
			return nil, fmt.Errorf("%w: OIDC issuer, client_id, and redirect_url are required", domain.ErrValidation)
		}
		if len(cp.Scopes) == 0 {
			cp.Scopes = []string{"openid", "profile", "email"}
		} else {
			cp.Scopes = append([]string(nil), cp.Scopes...)
		}
		if cp.DefaultSystemRole == "" {
			cp.DefaultSystemRole = domain.RoleViewer
		}
		if !IsValidRole(cp.DefaultSystemRole) {
			return nil, fmt.Errorf("%w: invalid OIDC default_system_role %q", domain.ErrValidation, cp.DefaultSystemRole)
		}
		if cp.Issuer != "" {
			if _, err := validateOIDCURL(cp.Issuer, cp.AllowInsecureHTTP); err != nil {
				return nil, fmt.Errorf("invalid OIDC issuer: %w", err)
			}
		}
		if cp.HTTPClient == nil {
			oidcPolicy := domain.SecurityPolicy{
				Mode:             domain.ModeServer,
				SSRFMode:         domain.SSRFModeStrict,
				AllowInsecureTLS: false,
			}
			if cp.AllowInsecureHTTP {
				oidcPolicy.SSRFMode = domain.SSRFModeOff
			}
			safeClient, bErr := client.NewSafeClientBuilder().
				WithTimeout(10 * time.Second).
				WithDialGuard(oidcPolicy).
				WithRedirectPolicy(nil).
				Build()
			if bErr != nil {
				return nil, fmt.Errorf("build OIDC HTTP client: %w", bErr)
			}
			cp.HTTPClient = safeClient
		}
		if cp.MaxOIDCStates <= 0 {
			cp.MaxOIDCStates = DefaultMaxOIDCStates
		}
		if cp.MaxOIDCStatesPerClient <= 0 {
			cp.MaxOIDCStatesPerClient = DefaultMaxOIDCStatesPerClient
		}
		oidcCopy = &cp
	}

	maxStates := DefaultMaxOIDCStates
	maxPerClient := DefaultMaxOIDCStatesPerClient
	if oidcCopy != nil {
		maxStates = oidcCopy.MaxOIDCStates
		maxPerClient = oidcCopy.MaxOIDCStatesPerClient
	}
	maxConcAuth := cfg.MaxConcurrentAuthOps
	if maxConcAuth <= 0 {
		maxConcAuth = DefaultMaxConcurrentAuthOps
	}
	authTimeout := cfg.AuthQueueTimeout
	if authTimeout <= 0 {
		authTimeout = DefaultAuthQueueTimeout
	}

	cookieMAC := hmac.New(sha256.New, cfg.SigningKey)
	_, _ = cookieMAC.Write([]byte("httli-oidc-cookie-aead-v1"))
	oidcCookieKey := cookieMAC.Sum(nil)

	sessionMAC := hmac.New(sha256.New, cfg.SigningKey)
	_, _ = sessionMAC.Write([]byte("httli-web-session-cookie-aead-v1"))
	sessionCookieKey := sessionMAC.Sum(nil)

	return &Service{
		store:                  cfg.Store,
		signingKey:             append([]byte(nil), cfg.SigningKey...),
		oidcCookieKey:          oidcCookieKey,
		sessionCookieKey:       sessionCookieKey,
		sessionIssuer:          issuer,
		sessionTTL:             ttl,
		argon2:                 argonParams,
		authSem:                make(chan struct{}, maxConcAuth),
		authQueueTimeout:       authTimeout,
		oidc:                   oidcCopy,
		now:                    nowFn,
		oidcStates:             make(map[string]pendingOIDCState),
		consumedStates:         make(map[string]consumedOIDCState),
		maxOIDCStates:          maxStates,
		maxOIDCStatesPerClient: maxPerClient,
	}, nil
}

func (s *Service) acquireAuthSlot(ctx context.Context) (func(), error) {
	if s.authSem == nil {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case s.authSem <- struct{}{}:
		return func() { <-s.authSem }, nil
	default:
	}

	timer := time.NewTimer(s.authQueueTimeout)
	defer timer.Stop()

	select {
	case s.authSem <- struct{}{}:
		return func() { <-s.authSem }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrAuthCapacity, ctx.Err())
	case <-timer.C:
		return nil, ErrAuthCapacity
	}
}

// HashPassword hashes password using this service's Argon2id configuration.
func (s *Service) HashPassword(password string) (string, error) {
	return s.HashPasswordContext(context.Background(), password)
}

// HashPasswordContext hashes password using Argon2id while respecting the service concurrency bound.
func (s *Service) HashPasswordContext(ctx context.Context, password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("%w: password must not be empty", domain.ErrValidation)
	}
	release, err := s.acquireAuthSlot(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	return HashPasswordWithParams(password, s.argon2)
}

// OIDCEnabled reports whether OIDC PKCE login is configured.
func (s *Service) OIDCEnabled() bool {
	return s.oidc != nil
}

// LoginPassword authenticates username/password against the Argon2id hash in WorkspaceStore and issues a session JWT.
func (s *Service) LoginPassword(ctx context.Context, username, password string) (*LoginResult, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, domain.ErrUnauthorized
	}
	user, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}
	if user.DisabledAt != nil {
		return nil, domain.ErrForbidden
	}
	release, err := s.acquireAuthSlot(ctx)
	if err != nil {
		return nil, err
	}
	ok, verErr := VerifyPassword(password, user.PasswordHash)
	release()
	if verErr != nil || !ok {
		return nil, domain.ErrUnauthorized
	}
	tok, exp, err := s.IssueSessionToken(*user)
	if err != nil {
		return nil, err
	}
	return &LoginResult{
		AccessToken: tok,
		TokenType:   "Bearer",
		ExpiresAt:   exp,
		User:        *user,
	}, nil
}

// IssueSessionToken mints a signed HS256 JWT for user.
func (s *Service) IssueSessionToken(user domain.User) (string, time.Time, error) {
	now := s.now().UTC()
	exp := now.Add(s.sessionTTL)
	jti, err := randomURLToken(16)
	if err != nil {
		return "", time.Time{}, err
	}
	claims := SessionClaims{
		Issuer:    s.sessionIssuer,
		Subject:   user.ID,
		Username:  user.Username,
		Role:      user.SystemRole,
		JTI:       jti,
		IssuedAt:  now.Unix(),
		ExpiresAt: exp.Unix(),
	}
	tok, err := s.signJWT(claims)
	if err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, nil
}

// VerifySessionToken verifies signature and claims of an HS256 session JWT.
func (s *Service) VerifySessionToken(rawToken string) (*SessionClaims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, domain.ErrUnauthorized
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, domain.ErrUnauthorized
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "HS256" {
		return nil, domain.ErrUnauthorized
	}

	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, domain.ErrUnauthorized
	}
	mac := hmac.New(sha256.New, s.signingKey)
	_, _ = mac.Write([]byte(signingInput))
	expected := mac.Sum(nil)
	if !hmac.Equal(sig, expected) {
		return nil, domain.ErrUnauthorized
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, domain.ErrUnauthorized
	}
	var claims SessionClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, domain.ErrUnauthorized
	}

	nowUnix := s.now().UTC().Unix()
	if claims.Subject == "" || claims.Issuer != s.sessionIssuer {
		return nil, domain.ErrUnauthorized
	}
	if claims.ExpiresAt <= nowUnix-int64(jwtClockSkew.Seconds()) {
		return nil, domain.ErrUnauthorized
	}
	if claims.IssuedAt > nowUnix+int64(jwtClockSkew.Seconds()) {
		return nil, domain.ErrUnauthorized
	}
	return &claims, nil
}

// AuthenticateBearer validates an HTTP Authorization header value ("Bearer <token>") or raw bearer token.
func (s *Service) AuthenticateBearer(ctx context.Context, authHeader string) (*AuthIdentity, error) {
	token := strings.TrimSpace(authHeader)
	if token == "" {
		return nil, domain.ErrUnauthorized
	}
	if fields := strings.Fields(token); len(fields) == 2 && strings.EqualFold(fields[0], "bearer") {
		token = fields[1]
	} else if strings.Contains(token, " ") {
		return nil, domain.ErrUnauthorized
	}
	return s.AuthenticateToken(ctx, token)
}

// AuthenticateToken validates either a scoped PAT (httli_pat_...) or a session JWT.
func (s *Service) AuthenticateToken(ctx context.Context, rawToken string) (*AuthIdentity, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, domain.ErrUnauthorized
	}

	if strings.HasPrefix(rawToken, PATPrefix) {
		if _, _, ok := ParsePAT(rawToken); !ok {
			return nil, domain.ErrUnauthorized
		}
		tokHash := HashToken(rawToken)
		rec, err := s.store.GetTokenByHash(ctx, tokHash)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, domain.ErrUnauthorized
			}
			return nil, err
		}
		if rec.RevokedAt != nil {
			return nil, domain.ErrUnauthorized
		}
		if rec.ExpiresAt != nil && s.now().UTC().After(*rec.ExpiresAt) {
			return nil, domain.ErrUnauthorized
		}
		user, err := s.store.GetUserByID(ctx, rec.UserID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, domain.ErrUnauthorized
			}
			return nil, err
		}
		if user.DisabledAt != nil {
			return nil, domain.ErrForbidden
		}
		return &AuthIdentity{
			User:  *user,
			Token: rec,
			IsPAT: true,
		}, nil
	}

	claims, err := s.VerifySessionToken(rawToken)
	if err != nil {
		return nil, err
	}
	user, err := s.store.GetUserByID(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}
	if user.DisabledAt != nil {
		return nil, domain.ErrForbidden
	}
	return &AuthIdentity{
		User:  *user,
		IsPAT: false,
	}, nil
}

// ResolveEnvRole determines the caller's effective RBAC role for (workspaceID, envName).
// For PATs, workspace binding and PAT env_roles (exact envName then "*") are enforced and
// capped by any active workspace membership role in store.
func (s *Service) ResolveEnvRole(ctx context.Context, id *AuthIdentity, workspaceID, envName string) (string, error) {
	if id == nil {
		return "", domain.ErrUnauthorized
	}
	if id.User.DisabledAt != nil {
		return "", domain.ErrForbidden
	}
	workspaceID = strings.TrimSpace(workspaceID)
	envName = strings.TrimSpace(envName)
	if workspaceID == "" || envName == "" {
		return "", domain.ErrForbidden
	}

	if id.IsPAT {
		if id.Token == nil || id.Token.WorkspaceID != workspaceID {
			return "", domain.ErrForbidden
		}
		patRole, ok := id.Token.EnvRoles[envName]
		if !ok && envName != "*" {
			patRole, ok = id.Token.EnvRoles["*"]
		}
		if !ok || !IsValidRole(patRole) {
			return "", domain.ErrForbidden
		}
		memberRole, err := s.store.GetEnvRole(ctx, workspaceID, id.User.ID, envName)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				// Fail closed: revoked or absent workspace/env membership invalidates PAT access.
				return "", domain.ErrForbidden
			}
			return "", err
		}
		if !IsValidRole(memberRole) {
			return "", domain.ErrForbidden
		}
		return MinRole(patRole, memberRole), nil
	}

	role, err := s.store.GetEnvRole(ctx, workspaceID, id.User.ID, envName)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return "", domain.ErrForbidden
		}
		return "", err
	}
	if !IsValidRole(role) {
		return "", domain.ErrForbidden
	}
	return role, nil
}

// AuthorizeEnv verifies id holds perm in (workspaceID, envName) and returns the resolved Actor.
func (s *Service) AuthorizeEnv(ctx context.Context, id *AuthIdentity, workspaceID, envName string, perm Permission) (*domain.Actor, error) {
	role, err := s.ResolveEnvRole(ctx, id, workspaceID, envName)
	if err != nil {
		return nil, err
	}
	if !Allows(role, perm) {
		return nil, domain.ErrForbidden
	}
	actor := &domain.Actor{
		UserID:   id.User.ID,
		Username: id.User.Username,
		Role:     role,
	}
	if id.IsPAT && id.Token != nil {
		actor.TokenID = id.Token.ID
	}
	return actor, nil
}

type envMembershipLister interface {
	ListEnvMemberships(ctx context.Context, workspaceID string) ([]domain.EnvMembership, error)
}

// RequireGlobalSystemAdmin enforces that id is a non-PAT, enabled user with global SystemRole owner or admin.
func RequireGlobalSystemAdmin(id *AuthIdentity) error {
	if id == nil {
		return domain.ErrUnauthorized
	}
	if id.User.DisabledAt != nil || id.IsPAT {
		return domain.ErrForbidden
	}
	if id.User.SystemRole != domain.RoleOwner && id.User.SystemRole != domain.RoleAdmin {
		return domain.ErrForbidden
	}
	return nil
}

// HasWorkspacePermission grants access when id holds perm on "*" OR on at least one concrete environment
// in workspaceID (scanning the user's memberships and intersecting with Token.EnvRoles for PATs).
func (s *Service) HasWorkspacePermission(ctx context.Context, id *AuthIdentity, workspaceID string, perm Permission) (*domain.Actor, error) {
	if id == nil {
		return nil, domain.ErrUnauthorized
	}
	if id.User.DisabledAt != nil {
		return nil, domain.ErrForbidden
	}
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, domain.ErrForbidden
	}
	if id.IsPAT && (id.Token == nil || id.Token.WorkspaceID != workspaceID) {
		return nil, domain.ErrForbidden
	}

	if actor, err := s.AuthorizeEnv(ctx, id, workspaceID, "*", perm); err == nil {
		return actor, nil
	} else if !errors.Is(err, domain.ErrForbidden) {
		return nil, err
	}

	lister, ok := s.store.(envMembershipLister)
	if !ok {
		return nil, domain.ErrForbidden
	}
	memberships, err := lister.ListEnvMemberships(ctx, workspaceID)
	if err != nil {
		return nil, err
	}

	bestRole := ""
	considerEnv := func(envName string) error {
		role, rErr := s.ResolveEnvRole(ctx, id, workspaceID, envName)
		if rErr != nil {
			if errors.Is(rErr, domain.ErrForbidden) {
				return nil
			}
			return rErr
		}
		if Allows(role, perm) && RoleRank(role) > RoleRank(bestRole) {
			bestRole = role
		}
		return nil
	}

	for _, m := range memberships {
		if m.UserID != id.User.ID {
			continue
		}
		if err := considerEnv(m.EnvName); err != nil {
			return nil, err
		}
	}
	if id.IsPAT && id.Token != nil {
		for envName := range id.Token.EnvRoles {
			if envName == "*" {
				continue
			}
			if err := considerEnv(envName); err != nil {
				return nil, err
			}
		}
	}

	if bestRole == "" {
		return nil, domain.ErrForbidden
	}
	actor := &domain.Actor{
		UserID:   id.User.ID,
		Username: id.User.Username,
		Role:     bestRole,
	}
	if id.IsPAT && id.Token != nil {
		actor.TokenID = id.Token.ID
	}
	return actor, nil
}

// CreatePAT mints and persists a scoped Personal Access Token, preventing privilege escalation
// beyond the caller's own role in each requested environment.
func (s *Service) CreatePAT(ctx context.Context, id *AuthIdentity, req CreatePATRequest) (string, *domain.TokenRecord, error) {
	if id == nil {
		return "", nil, domain.ErrUnauthorized
	}
	req.WorkspaceID = strings.TrimSpace(req.WorkspaceID)
	req.Name = strings.TrimSpace(req.Name)
	if req.WorkspaceID == "" || len(req.EnvRoles) == 0 {
		return "", nil, fmt.Errorf("%w: workspace_id and non-empty env_roles are required", domain.ErrValidation)
	}
	if _, err := s.store.GetWorkspace(ctx, req.WorkspaceID); err != nil {
		return "", nil, err
	}
	if id.IsPAT && (id.Token == nil || id.Token.WorkspaceID != req.WorkspaceID) {
		return "", nil, domain.ErrForbidden
	}

	normalizedRoles := make(map[string]string, len(req.EnvRoles))
	for env, requestedRole := range req.EnvRoles {
		env = strings.TrimSpace(env)
		if env == "" || !IsValidRole(requestedRole) {
			return "", nil, fmt.Errorf("%w: invalid env_roles entry %q=%q", domain.ErrValidation, env, requestedRole)
		}
		callerRole, err := s.ResolveEnvRole(ctx, id, req.WorkspaceID, env)
		if err != nil {
			return "", nil, err
		}
		// Viewers cannot mint tokens, and callers cannot escalate beyond their own role for that env.
		if RoleRank(callerRole) < RoleRank(domain.RoleRunner) || RoleRank(callerRole) < RoleRank(requestedRole) {
			return "", nil, domain.ErrForbidden
		}
		normalizedRoles[env] = requestedRole
	}

	rawToken, prefix, tokenHash, err := GeneratePAT()
	if err != nil {
		return "", nil, err
	}
	now := s.now().UTC()
	var exp *time.Time
	if req.ExpiresIn > 0 {
		t := now.Add(req.ExpiresIn)
		exp = &t
	}

	rec := domain.TokenRecord{
		Prefix:      prefix,
		TokenHash:   tokenHash,
		UserID:      id.User.ID,
		WorkspaceID: req.WorkspaceID,
		Name:        req.Name,
		EnvRoles:    normalizedRoles,
		ExpiresAt:   exp,
		CreatedAt:   now,
	}
	if err := s.store.CreateToken(ctx, rec); err != nil {
		return "", nil, err
	}
	stored, err := s.store.GetTokenByHash(ctx, tokenHash)
	if err != nil {
		return "", nil, err
	}
	return rawToken, stored, nil
}

// --- OIDC PKCE (S256) + Discovery + JWKS ---

// StartOIDCLogin performs OIDC discovery and builds an authorization URL using PKCE S256.
func (s *Service) StartOIDCLogin(ctx context.Context) (authURL, state string, err error) {
	authURL, state, _, err = s.StartOIDCLoginForClientWithToken(ctx, "")
	return authURL, state, err
}

// StartOIDCLoginForClient starts an OIDC PKCE login scoped with a clientKey (such as client IP)
// to prevent a single client from exhausting global pending state capacity.
func (s *Service) StartOIDCLoginForClient(ctx context.Context, clientKey string) (authURL, state string, err error) {
	authURL, state, _, err = s.StartOIDCLoginForClientWithToken(ctx, clientKey)
	return authURL, state, err
}

// StartOIDCLoginForClientWithToken starts an OIDC PKCE login and additionally returns an
// AEAD-sealed cookie token binding the browser session to state/verifier/nonce.
func (s *Service) StartOIDCLoginForClientWithToken(ctx context.Context, clientKey string) (authURL, state, sealedCookie string, err error) {
	return s.StartOIDCLoginForClientWithFlow(ctx, clientKey, "")
}

// StartOIDCLoginForClientWithFlow starts an OIDC PKCE login with an authenticated flow indicator
// ("", "json", or "browser") bound inside both server state and the AEAD-sealed state cookie.
func (s *Service) StartOIDCLoginForClientWithFlow(ctx context.Context, clientKey, flow string) (authURL, state, sealedCookie string, err error) {
	if s.oidc == nil {
		return "", "", "", fmt.Errorf("%w: OIDC is not configured", domain.ErrValidation)
	}
	flow = strings.TrimSpace(strings.ToLower(flow))
	switch flow {
	case "", "json", "browser":
	default:
		return "", "", "", fmt.Errorf("%w: unsupported oidc flow %q", domain.ErrValidation, flow)
	}
	disc, err := s.getDiscovery(ctx)
	if err != nil {
		return "", "", "", err
	}

	verifier, err := randomURLToken(32)
	if err != nil {
		return "", "", "", err
	}
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	state, err = randomURLToken(24)
	if err != nil {
		return "", "", "", err
	}
	nonce, err := randomURLToken(24)
	if err != nil {
		return "", "", "", err
	}

	now := s.now().UTC()
	exp := now.Add(defaultOIDCStateTTL)
	clientKey = strings.TrimSpace(clientKey)

	sealedCookie, err = s.sealOIDCCookie(oidcCookiePayload{
		State:        state,
		CodeVerifier: verifier,
		Nonce:        nonce,
		Flow:         flow,
		ExpiresAt:    exp.Unix(),
	})
	if err != nil {
		return "", "", "", err
	}

	s.oidcMu.Lock()
	clientCount := 0
	var oldestKey string
	var oldestSeq uint64
	for k, st := range s.oidcStates {
		if now.After(st.ExpiresAt) {
			delete(s.oidcStates, k)
			continue
		}
		if clientKey != "" && st.ClientKey == clientKey {
			clientCount++
		}
		if oldestKey == "" || st.Seq < oldestSeq {
			oldestKey = k
			oldestSeq = st.Seq
		}
	}
	if clientKey != "" && clientCount >= s.maxOIDCStatesPerClient {
		s.oidcMu.Unlock()
		return "", "", "", fmt.Errorf("%w: %w for client (max %d)", domain.ErrValidation, ErrOIDCStateCapacity, s.maxOIDCStatesPerClient)
	}
	// Evict the oldest pending entry if global capacity is reached so one attacker burst
	// cannot lock out all legitimate users for the 10-minute state TTL.
	for len(s.oidcStates) >= s.maxOIDCStates && oldestKey != "" {
		delete(s.oidcStates, oldestKey)
		oldestKey = ""
		oldestSeq = 0
		for k, st := range s.oidcStates {
			if oldestKey == "" || st.Seq < oldestSeq {
				oldestKey = k
				oldestSeq = st.Seq
			}
		}
	}
	s.oidcSeq++
	s.oidcStates[state] = pendingOIDCState{
		CodeVerifier: verifier,
		Nonce:        nonce,
		ClientKey:    clientKey,
		Flow:         flow,
		Seq:          s.oidcSeq,
		ExpiresAt:    exp,
	}
	s.oidcMu.Unlock()

	u, err := validateOIDCURL(disc.AuthorizationEndpoint, s.oidc.AllowInsecureHTTP)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid authorization_endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.oidc.ClientID)
	q.Set("redirect_uri", s.oidc.RedirectURL)
	q.Set("scope", strings.Join(s.oidc.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), state, sealedCookie, nil
}

// CompleteOIDCCallback validates state, exchanges code with PKCE code_verifier,
// verifies the ID token signature against the IdP JWKS, and issues an Httli session JWT.
func (s *Service) CompleteOIDCCallback(ctx context.Context, code, state string) (*LoginResult, error) {
	return s.CompleteOIDCCallbackWithToken(ctx, code, state, "")
}

// CompleteOIDCCallbackWithToken validates state (and an optional AEAD-sealed httli_oidc_state
// cookie if supplied by the browser), enforces single-use replay protection, exchanges the
// authorization code, verifies the ID token, and issues an Httli session JWT.
func (s *Service) CompleteOIDCCallbackWithToken(ctx context.Context, code, state, sealedCookie string) (*LoginResult, error) {
	res, _, err := s.CompleteOIDCCallbackWithFlow(ctx, code, state, sealedCookie)
	return res, err
}

// CompleteOIDCCallbackWithFlow validates state/cookie and returns the login result alongside the authenticated flow mode.
func (s *Service) CompleteOIDCCallbackWithFlow(ctx context.Context, code, state, sealedCookie string) (*LoginResult, string, error) {
	if s.oidc == nil {
		return nil, "", fmt.Errorf("%w: OIDC is not configured", domain.ErrValidation)
	}
	code = strings.TrimSpace(code)
	state = strings.TrimSpace(state)
	if code == "" || state == "" {
		return nil, "", domain.ErrUnauthorized
	}

	now := s.now().UTC()
	var cookieState *oidcCookiePayload
	if strings.TrimSpace(sealedCookie) != "" {
		cp, err := s.openOIDCCookie(strings.TrimSpace(sealedCookie))
		if err != nil {
			return nil, "", domain.ErrUnauthorized
		}
		if subtle.ConstantTimeCompare([]byte(cp.State), []byte(state)) != 1 {
			return nil, "", domain.ErrUnauthorized
		}
		if now.Unix() > cp.ExpiresAt {
			return nil, "", domain.ErrUnauthorized
		}
		cookieState = &cp
	}

	s.oidcMu.Lock()
	for k, cs := range s.consumedStates {
		if now.After(cs.ExpiresAt) {
			delete(s.consumedStates, k)
		}
	}
	if _, replayed := s.consumedStates[state]; replayed {
		s.oidcMu.Unlock()
		return nil, "", domain.ErrUnauthorized
	}
	pending, exists := s.oidcStates[state]
	var flow string
	if exists {
		if cookieState != nil && cookieState.Flow != pending.Flow {
			s.oidcMu.Unlock()
			return nil, "", domain.ErrUnauthorized
		}
		flow = pending.Flow
		delete(s.oidcStates, state) // one-time state consumption
	} else if cookieState != nil {
		flow = cookieState.Flow
		pending = pendingOIDCState{
			CodeVerifier: cookieState.CodeVerifier,
			Nonce:        cookieState.Nonce,
			Flow:         cookieState.Flow,
			ExpiresAt:    time.Unix(cookieState.ExpiresAt, 0).UTC(),
		}
		exists = true
	}
	if exists && !now.After(pending.ExpiresAt) {
		s.markConsumedOIDCStateLocked(state, pending.ExpiresAt)
	}
	s.oidcMu.Unlock()
	if !exists || now.After(pending.ExpiresAt) {
		return nil, "", domain.ErrUnauthorized
	}

	disc, err := s.getDiscovery(ctx)
	if err != nil {
		return nil, "", err
	}
	if _, err := validateOIDCURL(disc.TokenEndpoint, s.oidc.AllowInsecureHTTP); err != nil {
		return nil, "", fmt.Errorf("%w: invalid oidc token_endpoint", domain.ErrUnauthorized)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.oidc.RedirectURL)
	form.Set("client_id", s.oidc.ClientID)
	form.Set("code_verifier", pending.CodeVerifier)
	if !s.oidc.ClientSecret.IsEmpty() {
		form.Set("client_secret", s.oidc.ClientSecret.Expose())
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.oidc.HTTPClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("oidc token exchange: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCResponseSize))
	if err != nil {
		return nil, "", fmt.Errorf("read oidc token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("%w: oidc token endpoint returned %d", domain.ErrUnauthorized, resp.StatusCode)
	}

	var tokenResp struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || strings.TrimSpace(tokenResp.IDToken) == "" {
		return nil, "", fmt.Errorf("%w: missing id_token in oidc response", domain.ErrUnauthorized)
	}

	claims, err := s.verifyIDToken(ctx, disc, tokenResp.IDToken, pending.Nonce)
	if err != nil {
		return nil, "", err
	}

	user, err := s.resolveOrProvisionOIDCUser(ctx, claims)
	if err != nil {
		return nil, "", err
	}
	if user.DisabledAt != nil {
		return nil, "", domain.ErrForbidden
	}

	tok, exp, err := s.IssueSessionToken(*user)
	if err != nil {
		return nil, "", err
	}
	return &LoginResult{
		AccessToken: tok,
		TokenType:   "Bearer",
		ExpiresAt:   exp,
		User:        *user,
	}, flow, nil
}

type idTokenClaims struct {
	Issuer            string          `json:"iss"`
	Subject           string          `json:"sub"`
	AudienceRaw       json.RawMessage `json:"aud"`
	AuthorizedParty   string          `json:"azp,omitempty"`
	Nonce             string          `json:"nonce,omitempty"`
	ExpiresAt         int64           `json:"exp"`
	NotBefore         int64           `json:"nbf,omitempty"`
	IssuedAt          int64           `json:"iat"`
	Email             string          `json:"email,omitempty"`
	Name              string          `json:"name,omitempty"`
	PreferredUsername string          `json:"preferred_username,omitempty"`
}

func (s *Service) verifyIDToken(ctx context.Context, disc *oidcDiscovery, idToken, expectedNonce string) (*idTokenClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed id_token", domain.ErrUnauthorized)
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: malformed id_token header", domain.ErrUnauthorized)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid,omitempty"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") || strings.HasPrefix(hdr.Alg, "HS") {
		return nil, fmt.Errorf("%w: unsupported id_token alg %q", domain.ErrUnauthorized, hdr.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: malformed id_token signature", domain.ErrUnauthorized)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	keys, err := s.getJWKS(ctx, disc.JWKSURI, false)
	if err != nil {
		return nil, err
	}
	if !verifyWithJWKS(keys, hdr.Kid, hdr.Alg, signingInput, sigBytes) {
		// Key rotation fallback: refresh JWKS once and retry.
		keys, err = s.getJWKS(ctx, disc.JWKSURI, true)
		if err != nil || !verifyWithJWKS(keys, hdr.Kid, hdr.Alg, signingInput, sigBytes) {
			return nil, fmt.Errorf("%w: id_token signature verification failed", domain.ErrUnauthorized)
		}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: malformed id_token payload", domain.ErrUnauthorized)
	}
	var claims idTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: invalid id_token claims", domain.ErrUnauthorized)
	}

	issNormalized := strings.TrimRight(strings.TrimSpace(claims.Issuer), "/")
	if issNormalized != s.oidc.Issuer || strings.TrimSpace(claims.Subject) == "" {
		return nil, fmt.Errorf("%w: id_token issuer/subject mismatch", domain.ErrUnauthorized)
	}
	if !audienceContains(claims.AudienceRaw, s.oidc.ClientID, claims.AuthorizedParty) {
		return nil, fmt.Errorf("%w: id_token audience mismatch", domain.ErrUnauthorized)
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, fmt.Errorf("%w: id_token nonce mismatch", domain.ErrUnauthorized)
	}

	nowUnix := s.now().UTC().Unix()
	skew := int64(jwtClockSkew.Seconds())
	if claims.ExpiresAt <= nowUnix-skew {
		return nil, fmt.Errorf("%w: id_token expired", domain.ErrUnauthorized)
	}
	if claims.NotBefore > 0 && claims.NotBefore > nowUnix+skew {
		return nil, fmt.Errorf("%w: id_token not yet valid", domain.ErrUnauthorized)
	}
	if claims.IssuedAt > nowUnix+skew {
		return nil, fmt.Errorf("%w: id_token issued in future", domain.ErrUnauthorized)
	}
	return &claims, nil
}

func (s *Service) resolveOrProvisionOIDCUser(ctx context.Context, claims *idTokenClaims) (*domain.User, error) {
	u, err := s.store.GetUserByOIDC(ctx, s.oidc.Issuer, claims.Subject)
	if err == nil {
		return u, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	if !s.oidc.AutoProvision {
		return nil, domain.ErrUnauthorized
	}

	baseUsername := strings.TrimSpace(claims.PreferredUsername)
	if baseUsername == "" {
		baseUsername = strings.TrimSpace(claims.Email)
	}
	if baseUsername == "" {
		baseUsername = "oidc_" + sanitizeIDPart(claims.Subject)
	}

	candidate := baseUsername
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			suffix, err := randomHex(3)
			if err != nil {
				return nil, err
			}
			candidate = baseUsername + "_" + suffix
		}
		newUser := domain.User{
			Username:    candidate,
			Email:       claims.Email,
			DisplayName: claims.Name,
			OIDCIssuer:  s.oidc.Issuer,
			OIDCSubject: claims.Subject,
			SystemRole:  s.oidc.DefaultSystemRole,
		}
		createErr := s.store.CreateUser(ctx, newUser)
		if createErr == nil {
			return s.store.GetUserByOIDC(ctx, s.oidc.Issuer, claims.Subject)
		}
		if !errors.Is(createErr, domain.ErrConflict) {
			return nil, createErr
		}
		// Check if another concurrent callback already created this exact OIDC identity.
		if existing, getErr := s.store.GetUserByOIDC(ctx, s.oidc.Issuer, claims.Subject); getErr == nil {
			return existing, nil
		}
	}
	return nil, fmt.Errorf("%w: unable to provision OIDC user", domain.ErrConflict)
}

func (s *Service) getDiscovery(ctx context.Context) (*oidcDiscovery, error) {
	now := s.now().UTC()
	s.oidcMu.Lock()
	if s.cachedDiscovery != nil && now.Before(s.discoveryExpiry) {
		disc := *s.cachedDiscovery
		s.oidcMu.Unlock()
		return &disc, nil
	}
	s.oidcMu.Unlock()

	wellKnown := s.oidc.Issuer + "/.well-known/openid-configuration"
	if _, err := validateOIDCURL(wellKnown, s.oidc.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("invalid oidc discovery url: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.oidc.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCResponseSize))
	if err != nil {
		return nil, fmt.Errorf("read oidc discovery: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc discovery returned %d", resp.StatusCode)
	}

	var disc oidcDiscovery
	if err := json.Unmarshal(body, &disc); err != nil {
		return nil, fmt.Errorf("parse oidc discovery: %w", err)
	}
	if strings.TrimRight(strings.TrimSpace(disc.Issuer), "/") != s.oidc.Issuer {
		return nil, fmt.Errorf("%w: discovery issuer mismatch", domain.ErrUnauthorized)
	}
	if disc.AuthorizationEndpoint == "" || disc.TokenEndpoint == "" || disc.JWKSURI == "" {
		return nil, fmt.Errorf("incomplete oidc discovery document")
	}
	for _, ep := range []string{disc.AuthorizationEndpoint, disc.TokenEndpoint, disc.JWKSURI} {
		if _, err := validateOIDCURL(ep, s.oidc.AllowInsecureHTTP); err != nil {
			return nil, fmt.Errorf("%w: untrusted oidc discovery endpoint", domain.ErrUnauthorized)
		}
	}

	s.oidcMu.Lock()
	s.cachedDiscovery = &disc
	s.discoveryExpiry = now.Add(defaultDiscoveryTTL)
	s.oidcMu.Unlock()
	return &disc, nil
}

func (s *Service) getJWKS(ctx context.Context, jwksURI string, forceRefresh bool) ([]parsedJWK, error) {
	s.oidcMu.Lock()
	if !forceRefresh && s.jwksURI == jwksURI && len(s.cachedJWKS) > 0 {
		out := append([]parsedJWK(nil), s.cachedJWKS...)
		s.oidcMu.Unlock()
		return out, nil
	}
	s.oidcMu.Unlock()

	if _, err := validateOIDCURL(jwksURI, s.oidc.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("%w: untrusted jwks_uri", domain.ErrUnauthorized)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.oidc.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCResponseSize))
	if err != nil {
		return nil, fmt.Errorf("read jwks: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks endpoint returned %d", resp.StatusCode)
	}

	var doc jwksDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse jwks: %w", err)
	}

	var parsed []parsedJWK
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := parseJWKPublicKey(k)
		if err != nil {
			continue
		}
		parsed = append(parsed, parsedJWK{
			kid: k.Kid,
			alg: k.Alg,
			use: k.Use,
			pub: pub,
		})
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("%w: no usable signing keys in jwks", domain.ErrUnauthorized)
	}

	s.oidcMu.Lock()
	s.jwksURI = jwksURI
	s.cachedJWKS = append([]parsedJWK(nil), parsed...)
	s.oidcMu.Unlock()
	return parsed, nil
}

func parseJWKPublicKey(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nb) == 0 {
			return nil, errors.New("invalid rsa n")
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eb) == 0 {
			return nil, errors.New("invalid rsa e")
		}
		n := new(big.Int).SetBytes(nb)
		eInt := new(big.Int).SetBytes(eb)
		if !eInt.IsInt64() {
			return nil, errors.New("rsa exponent overflow")
		}
		e := int(eInt.Int64())
		if e < 3 || e%2 == 0 || n.BitLen() < 1024 {
			return nil, errors.New("weak or invalid rsa key")
		}
		return &rsa.PublicKey{N: n, E: e}, nil

	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, errors.New("unsupported ec curve")
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) == 0 {
			return nil, errors.New("invalid ec x")
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil || len(yb) == 0 {
			return nil, errors.New("invalid ec y")
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("ec point not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil

	default:
		return nil, errors.New("unsupported jwk kty")
	}
}

func verifyWithJWKS(keys []parsedJWK, kid, alg string, signingInput, sig []byte) bool {
	for _, k := range keys {
		if kid != "" && k.kid != kid {
			continue
		}
		if k.alg != "" && k.alg != alg {
			continue
		}
		if verifyAsymmetricSig(k.pub, alg, signingInput, sig) {
			return true
		}
	}
	return false
}

func verifyAsymmetricSig(pub crypto.PublicKey, alg string, signingInput, sig []byte) bool {
	var hashType crypto.Hash
	var newHash func() hash.Hash
	switch alg {
	case "RS256", "PS256", "ES256":
		hashType = crypto.SHA256
		newHash = sha256.New
	case "RS384", "PS384", "ES384":
		hashType = crypto.SHA384
		newHash = sha512.New384
	case "RS512", "PS512", "ES512":
		hashType = crypto.SHA512
		newHash = sha512.New
	default:
		return false
	}

	h := newHash()
	_, _ = h.Write(signingInput)
	digest := h.Sum(nil)

	switch alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		return rsa.VerifyPKCS1v15(rsaPub, hashType, digest, sig) == nil

	case "PS256", "PS384", "PS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		return rsa.VerifyPSS(rsaPub, hashType, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil

	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		expectedCurveBits := map[string]int{"ES256": 256, "ES384": 384, "ES512": 521}[alg]
		if ecPub.Curve.Params().BitSize != expectedCurveBits {
			return false
		}
		coordLen := (ecPub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*coordLen {
			return false
		}
		r := new(big.Int).SetBytes(sig[:coordLen])
		s := new(big.Int).SetBytes(sig[coordLen:])
		return ecdsa.Verify(ecPub, digest, r, s)
	}
	return false
}

func audienceContains(raw json.RawMessage, clientID, azp string) bool {
	if len(raw) == 0 {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == clientID
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err == nil {
		found := false
		for _, a := range multi {
			if a == clientID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		if len(multi) > 1 && azp != "" && azp != clientID {
			return false
		}
		return true
	}
	return false
}

func (s *Service) signJWT(claims SessionClaims) (string, error) {
	hdrBytes, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, s.signingKey)
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

func randomURLToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type sessionCookiePayload struct {
	Token     string `json:"t"`
	ExpiresAt int64  `json:"e"`
}

// SealSessionCookie encrypts and binds an authenticated session JWT for storage in an HttpOnly cookie.
func (s *Service) SealSessionCookie(token string, expiresAt time.Time) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("empty session token")
	}
	block, err := aes.NewCipher(s.sessionCookieKey)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plaintext, err := json.Marshal(sessionCookiePayload{
		Token:     token,
		ExpiresAt: expiresAt.UTC().Unix(),
	})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := make([]byte, 0, len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, []byte(sessionCookieAAD))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

// OpenSessionCookie authenticates and unseals a BFF web session cookie into its wrapped session JWT.
func (s *Service) OpenSessionCookie(sealed string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sealed))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(s.sessionCookieKey)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) <= aead.NonceSize() {
		return "", errors.New("malformed session cookie")
	}
	nonce := raw[:aead.NonceSize()]
	ct := raw[aead.NonceSize():]
	pt, err := aead.Open(nil, nonce, ct, []byte(sessionCookieAAD))
	if err != nil {
		return "", err
	}
	var p sessionCookiePayload
	if err := json.Unmarshal(pt, &p); err != nil {
		return "", err
	}
	if strings.TrimSpace(p.Token) == "" || s.now().UTC().After(time.Unix(p.ExpiresAt, 0).UTC()) {
		return "", errors.New("expired or incomplete session cookie")
	}
	return p.Token, nil
}

func validateOIDCURL(rawURL string, allowInsecureHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid oidc url: %w", err)
	}
	if strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("oidc url must include host")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme == "https" {
		return u, nil
	}
	if allowInsecureHTTP && scheme == "http" {
		return u, nil
	}
	return nil, fmt.Errorf("%w: oidc url scheme %q rejected (https required)", domain.ErrValidation, scheme)
}

func (s *Service) sealOIDCCookie(p oidcCookiePayload) (string, error) {
	block, err := aes.NewCipher(s.oidcCookieKey)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plaintext, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := make([]byte, 0, len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, []byte(oidcCookieAAD))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

func (s *Service) openOIDCCookie(sealed string) (oidcCookiePayload, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return oidcCookiePayload{}, err
	}
	block, err := aes.NewCipher(s.oidcCookieKey)
	if err != nil {
		return oidcCookiePayload{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return oidcCookiePayload{}, err
	}
	if len(raw) <= aead.NonceSize() {
		return oidcCookiePayload{}, errors.New("malformed oidc cookie")
	}
	nonce := raw[:aead.NonceSize()]
	ct := raw[aead.NonceSize():]
	pt, err := aead.Open(nil, nonce, ct, []byte(oidcCookieAAD))
	if err != nil {
		return oidcCookiePayload{}, err
	}
	var p oidcCookiePayload
	if err := json.Unmarshal(pt, &p); err != nil {
		return oidcCookiePayload{}, err
	}
	if p.State == "" || p.CodeVerifier == "" || p.Nonce == "" {
		return oidcCookiePayload{}, errors.New("incomplete oidc cookie")
	}
	return p, nil
}

func (s *Service) markConsumedOIDCStateLocked(state string, expiresAt time.Time) {
	for len(s.consumedStates) >= defaultMaxConsumedOIDCStates {
		var oldestKey string
		var oldestSeq uint64
		for k, cs := range s.consumedStates {
			if oldestKey == "" || cs.Seq < oldestSeq {
				oldestKey = k
				oldestSeq = cs.Seq
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.consumedStates, oldestKey)
	}
	s.oidcSeq++
	s.consumedStates[state] = consumedOIDCState{
		Seq:       s.oidcSeq,
		ExpiresAt: expiresAt,
	}
}

func sanitizeIDPart(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 16; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return strconv.FormatInt(time.Now().Unix(), 10)
	}
	return b.String()
}
