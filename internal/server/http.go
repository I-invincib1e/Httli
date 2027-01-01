// Package server implements the self-hosted Httli HTTP/SSE API server
// enforcing per-environment RBAC, vault startup guards, secret scrubbing, and audit logging.
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/I-invincib1e/httli/internal/auth"
	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/mcp"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/store"
)

var (
	validWorkspaceSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	validUsernameRe      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	validEnvNameRe       = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	validHTTPMethodRe    = regexp.MustCompile(`^[A-Za-z-]+$`)
)

const (
	maxJSONBodyBytes       = 1 * 1024 * 1024
	defaultAuditLim        = 100
	maxAuditLim            = 1000
	defaultBodyReadTimeout = 15 * time.Second
	defaultAuthRateLimit   = 20
	defaultAuthRateWindow  = 1 * time.Minute
	defaultMaxRateLimitIPs = 4096
	oidcStateCookieName    = "httli_oidc_state"
	sessionCookieName      = "httli_session"
)

// Config configures a Server with explicitly injected dependencies.
type Config struct {
	Store             domain.WorkspaceStore
	Auth              *auth.Service
	Runner            domain.Runner
	Scrubber          domain.SecretScrubber
	BasePolicy        domain.SecurityPolicy
	TrustProxyHeaders bool
	TrustedProxyCIDRs []netip.Prefix
	BodyReadTimeout   time.Duration
	TLSCertFile       string
	TLSKeyFile        string
	AuthRateLimit     int // 0 uses default (20); <0 disables per-IP auth rate limiting
	AuthRateWindow    time.Duration
	MaxRateLimitIPs   int
	DisableWebUI       bool
	ForceSecureCookies bool
	Now                func() time.Time
}

// EnvConfig configures NewServerFromEnv for httli serve startup.
type EnvConfig struct {
	DBPath            string
	AuditPath         string
	OIDC              *auth.OIDCConfig
	Runner            domain.Runner
	Scrubber          domain.SecretScrubber
	BasePolicy        domain.SecurityPolicy
	TrustProxyHeaders bool
	TrustedProxyCIDRs []netip.Prefix
	BodyReadTimeout   time.Duration
	TLSCertFile       string
	TLSKeyFile        string
	AuthRateLimit     int
	AuthRateWindow    time.Duration
	MaxRateLimitIPs   int
	DisableWebUI       bool
	ForceSecureCookies bool
}

// Server serves the /v1 HTTP and SSE API and optional embedded Workbench UI.
type Server struct {
	store             domain.WorkspaceStore
	auth              *auth.Service
	runner            domain.Runner
	scrubber          domain.SecretScrubber
	basePolicy        domain.SecurityPolicy
	trustProxy        bool
	trustedProxyCIDRs []netip.Prefix
	bodyReadTimeout   time.Duration
	tlsCertFile       string
	tlsKeyFile        string
	disableWebUI       bool
	forceSecureCookies bool
	authLimiter        *ipRateLimiter
	now               func() time.Time
	closer            io.Closer
}

// NewServer constructs a Server from validated Store and Auth dependencies.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store is required", domain.ErrValidation)
	}
	if cfg.Auth == nil {
		return nil, fmt.Errorf("%w: auth service is required", domain.ErrValidation)
	}
	certFile := strings.TrimSpace(cfg.TLSCertFile)
	keyFile := strings.TrimSpace(cfg.TLSKeyFile)
	if (certFile == "") != (keyFile == "") {
		return nil, fmt.Errorf("%w: both tls_cert_file and tls_key_file must be provided together", domain.ErrValidation)
	}
	var trustedCIDRs []netip.Prefix
	for _, p := range cfg.TrustedProxyCIDRs {
		if !p.IsValid() {
			return nil, fmt.Errorf("%w: invalid trusted proxy CIDR", domain.ErrValidation)
		}
		trustedCIDRs = append(trustedCIDRs, p)
	}

	readTimeout := cfg.BodyReadTimeout
	if readTimeout <= 0 {
		readTimeout = defaultBodyReadTimeout
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var limiter *ipRateLimiter
	if cfg.AuthRateLimit >= 0 {
		limit := cfg.AuthRateLimit
		if limit == 0 {
			limit = defaultAuthRateLimit
		}
		win := cfg.AuthRateWindow
		if win <= 0 {
			win = defaultAuthRateWindow
		}
		maxIPs := cfg.MaxRateLimitIPs
		if maxIPs <= 0 {
			maxIPs = defaultMaxRateLimitIPs
		}
		limiter = newIPRateLimiter(limit, win, maxIPs, nowFn)
	}

	base := cfg.BasePolicy
	base.Mode = domain.ModeServer
	base.AllowLocalFiles = false
	base.AllowProcessEnv = false
	base.AllowInsecureTLS = false
	base.SSRFMode = domain.SSRFModeStrict

	return &Server{
		store:             cfg.Store,
		auth:              cfg.Auth,
		runner:            cfg.Runner,
		scrubber:          cfg.Scrubber,
		basePolicy:        base,
		trustProxy:        cfg.TrustProxyHeaders,
		trustedProxyCIDRs: trustedCIDRs,
		bodyReadTimeout:   readTimeout,
		tlsCertFile:       certFile,
		tlsKeyFile:        keyFile,
		disableWebUI:       cfg.DisableWebUI,
		forceSecureCookies: cfg.ForceSecureCookies,
		authLimiter:        limiter,
		now:               nowFn,
	}, nil
}

// TLSEnabled reports whether TLS certificate and key files are configured.
func (s *Server) TLSEnabled() bool {
	return s.tlsCertFile != "" && s.tlsKeyFile != ""
}

// NewServerFromEnv initializes Vault (failing fast if HTTLI_MASTER_KEY is missing or <32 bytes),
// BoltStore, AuditLogger, Auth Service, and HTTP Server.
func NewServerFromEnv(cfg EnvConfig) (*Server, error) {
	vault, err := store.NewVaultFromEnv()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.DBPath) == "" {
		return nil, fmt.Errorf("%w: db path is required", domain.ErrValidation)
	}

	var auditLogger *store.AuditLogger
	if strings.TrimSpace(cfg.AuditPath) != "" {
		auditLogger, err = store.NewAuditLogger(cfg.AuditPath)
		if err != nil {
			return nil, err
		}
	}
	boltStore, err := store.NewBoltStore(cfg.DBPath, vault, auditLogger)
	if err != nil {
		if auditLogger != nil {
			_ = auditLogger.Close()
		}
		return nil, err
	}
	if cfg.Scrubber != nil && boltStore.AuditLogger() != nil {
		boltStore.AuditLogger().SetScrubber(cfg.Scrubber)
	}

	signingKey, err := vault.DeriveSubkey("httli-session-jwt-signing-v1")
	if err != nil {
		_ = boltStore.Close()
		if auditLogger != nil {
			_ = auditLogger.Close()
		}
		return nil, err
	}

	authSvc, err := auth.NewService(auth.Config{
		Store:      boltStore,
		SigningKey: signingKey,
		OIDC:       cfg.OIDC,
	})
	if err != nil {
		_ = boltStore.Close()
		if auditLogger != nil {
			_ = auditLogger.Close()
		}
		return nil, err
	}

	srv, err := NewServer(Config{
		Store:             boltStore,
		Auth:              authSvc,
		Runner:            cfg.Runner,
		Scrubber:          cfg.Scrubber,
		BasePolicy:        cfg.BasePolicy,
		TrustProxyHeaders: cfg.TrustProxyHeaders,
		TrustedProxyCIDRs: cfg.TrustedProxyCIDRs,
		BodyReadTimeout:   cfg.BodyReadTimeout,
		TLSCertFile:       cfg.TLSCertFile,
		TLSKeyFile:        cfg.TLSKeyFile,
		AuthRateLimit:     cfg.AuthRateLimit,
		AuthRateWindow:    cfg.AuthRateWindow,
		MaxRateLimitIPs:   cfg.MaxRateLimitIPs,
		DisableWebUI:       cfg.DisableWebUI,
		ForceSecureCookies: cfg.ForceSecureCookies,
	})
	if err != nil {
		_ = boltStore.Close()
		if auditLogger != nil {
			_ = auditLogger.Close()
		}
		return nil, err
	}
	closers := multiCloser{boltStore}
	if auditLogger != nil {
		closers = append(closers, auditLogger)
	}
	srv.closer = closers
	return srv, nil
}

// Close closes any store/audit resources owned by this Server.
func (s *Server) Close() error {
	if s.closer != nil {
		return s.closer.Close()
	}
	return nil
}

func (s *Server) buildHTTPServer(addr string) *http.Server {
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// WriteTimeout is intentionally omitted so long-lived SSE /run streams are not severed;
		// request body reads are bounded per-request via ResponseController.SetReadDeadline.
	}
	if s.TLSEnabled() {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}
	return httpSrv
}

// ListenAndServe starts the HTTP (or TLS 1.2+) server with safe timeouts and graceful shutdown on ctx cancellation.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	httpSrv := s.buildHTTPServer(addr)
	errCh := make(chan error, 1)
	go func() {
		var err error
		if s.TLSEnabled() {
			err = httpSrv.ListenAndServeTLS(s.tlsCertFile, s.tlsKeyFile)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

// ServeListener serves HTTP (or TLS 1.2+) over an already-bound net.Listener with graceful shutdown.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	httpSrv := s.buildHTTPServer(ln.Addr().String())
	errCh := make(chan error, 1)
	go func() {
		var err error
		if s.TLSEnabled() {
			err = httpSrv.ServeTLS(ln, s.tlsCertFile, s.tlsKeyFile)
		} else {
			err = httpSrv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

// ServeHTTP dispatches all /v1 routes and optional embedded Web UI using Go 1.21-compatible routing.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	if isUIPrefix(path) && s.serveWebUI(w, r) {
		return
	}

	switch path {
	case "/v1/health":
		if r.Method != http.MethodGet {
			s.methodNotAllowed(w, http.MethodGet)
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":       "ok",
			"oidc_enabled": s.auth.OIDCEnabled(),
			"ui_enabled":   !s.disableWebUI,
		})
		return

	case "/v1/auth/login":
		if r.Method != http.MethodPost {
			s.methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleLogin(w, r)
		return

	case "/v1/auth/session":
		if r.Method != http.MethodPost {
			s.methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleCreateSession(w, r)
		return

	case "/v1/auth/logout":
		if r.Method != http.MethodPost {
			s.methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleLogout(w, r)
		return

	case "/v1/auth/me":
		if r.Method != http.MethodGet {
			s.methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleMe(w, r)
		return

	case "/v1/auth/oidc/login":
		if r.Method != http.MethodGet {
			s.methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleOIDCLogin(w, r)
		return

	case "/v1/auth/oidc/callback":
		if r.Method != http.MethodGet {
			s.methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleOIDCCallback(w, r)
		return

	case "/v1/tokens":
		if r.Method != http.MethodPost {
			s.methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleCreateToken(w, r)
		return

	case "/v1/workspaces":
		switch r.Method {
		case http.MethodGet:
			s.handleListWorkspaces(w, r)
		case http.MethodPost:
			s.handleCreateWorkspace(w, r)
		default:
			s.methodNotAllowed(w, http.MethodGet, http.MethodPost)
		}
		return

	case "/v1/users":
		switch r.Method {
		case http.MethodGet:
			s.handleListUsers(w, r)
		case http.MethodPost:
			s.handleCreateUser(w, r)
		default:
			s.methodNotAllowed(w, http.MethodGet, http.MethodPost)
		}
		return
	}

	if strings.HasPrefix(path, "/v1/tokens/") {
		tokID := strings.TrimPrefix(path, "/v1/tokens/")
		if tokID != "" && !strings.Contains(tokID, "/") {
			if r.Method != http.MethodDelete {
				s.methodNotAllowed(w, http.MethodDelete)
				return
			}
			s.handleRevokeToken(w, r, tokID)
			return
		}
	}

	if strings.HasPrefix(path, "/v1/users/") {
		rawUserID := strings.TrimPrefix(path, "/v1/users/")
		if rawUserID != "" && !strings.Contains(rawUserID, "/") {
			userID, err := url.PathUnescape(rawUserID)
			if err != nil || !isValidPathSegment(userID) {
				s.writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
				return
			}
			if r.Method != http.MethodPatch {
				s.methodNotAllowed(w, http.MethodPatch)
				return
			}
			s.handlePatchUser(w, r, userID)
			return
		}
	}

	if strings.HasPrefix(path, "/v1/workspaces/") {
		s.dispatchWorkspaceRoute(w, r, strings.TrimPrefix(path, "/v1/workspaces/"))
		return
	}

	s.writeError(w, http.StatusNotFound, "not_found", "not found")
}

func (s *Server) dispatchWorkspaceRoute(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || strings.TrimSpace(parts[0]) == "" {
		s.writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	wsID, err := url.PathUnescape(parts[0])
	if err != nil || strings.TrimSpace(wsID) == "" || wsID == "." || wsID == ".." {
		s.writeError(w, http.StatusBadRequest, "bad_request", "invalid workspace id")
		return
	}

	switch parts[1] {
	case "secrets":
		if len(parts) == 3 {
			envName, err := url.PathUnescape(parts[2])
			if err != nil || strings.TrimSpace(envName) == "" {
				s.writeError(w, http.StatusBadRequest, "bad_request", "invalid environment name")
				return
			}
			switch r.Method {
			case http.MethodGet:
				s.handleGetSecrets(w, r, wsID, envName)
			case http.MethodPut:
				s.handlePutSecrets(w, r, wsID, envName)
			default:
				s.methodNotAllowed(w, http.MethodGet, http.MethodPut)
			}
			return
		}
		if len(parts) == 4 {
			envName, err1 := url.PathUnescape(parts[2])
			keyName, err2 := url.PathUnescape(parts[3])
			if err1 != nil || err2 != nil || strings.TrimSpace(envName) == "" || strings.TrimSpace(keyName) == "" {
				s.writeError(w, http.StatusBadRequest, "bad_request", "invalid secret key path")
				return
			}
			if r.Method != http.MethodDelete {
				s.methodNotAllowed(w, http.MethodDelete)
				return
			}
			s.handleDeleteSecret(w, r, wsID, envName, keyName)
			return
		}

	case "run":
		if len(parts) == 2 {
			if r.Method != http.MethodPost {
				s.methodNotAllowed(w, http.MethodPost)
				return
			}
			s.handleRun(w, r, wsID)
			return
		}

	case "run-all":
		if len(parts) == 2 {
			if r.Method != http.MethodPost {
				s.methodNotAllowed(w, http.MethodPost)
				return
			}
			s.handleRunAll(w, r, wsID)
			return
		}

	case "mcp":
		if len(parts) == 2 {
			if r.Method != http.MethodPost {
				s.methodNotAllowed(w, http.MethodPost)
				return
			}
			s.handleWorkspaceMCP(w, r, wsID)
			return
		}

	case "audit":
		if len(parts) == 2 {
			if r.Method != http.MethodGet {
				s.methodNotAllowed(w, http.MethodGet)
				return
			}
			s.handleAudit(w, r, wsID)
			return
		}

	case "memberships":
		if len(parts) == 2 {
			switch r.Method {
			case http.MethodGet:
				s.handleListMemberships(w, r, wsID)
			case http.MethodPut:
				s.handlePutMembership(w, r, wsID)
			default:
				s.methodNotAllowed(w, http.MethodGet, http.MethodPut)
			}
			return
		}
		if len(parts) == 4 {
			targetUserID, err1 := url.PathUnescape(parts[2])
			envName, err2 := url.PathUnescape(parts[3])
			if err1 != nil || err2 != nil || !isValidPathSegment(targetUserID) || !isValidMembershipEnv(envName) {
				s.writeError(w, http.StatusBadRequest, "bad_request", "invalid membership path")
				return
			}
			if r.Method != http.MethodDelete {
				s.methodNotAllowed(w, http.MethodDelete)
				return
			}
			s.handleDeleteMembership(w, r, wsID, targetUserID, envName)
			return
		}

	case "collections":
		if len(parts) == 2 {
			if r.Method != http.MethodGet {
				s.methodNotAllowed(w, http.MethodGet)
				return
			}
			s.handleListCollections(w, r, wsID)
			return
		}
		if len(parts) == 4 {
			colID, err1 := url.PathUnescape(parts[2])
			reqID, err2 := url.PathUnescape(parts[3])
			if err1 != nil || err2 != nil || !isValidPathSegment(colID) || !isValidPathSegment(reqID) {
				s.writeError(w, http.StatusBadRequest, "bad_request", "invalid collection request path")
				return
			}
			switch r.Method {
			case http.MethodGet:
				s.handleGetCollectionRequest(w, r, wsID, colID, reqID)
			case http.MethodPut:
				s.handlePutCollectionRequest(w, r, wsID, colID, reqID)
			case http.MethodDelete:
				s.handleDeleteCollectionRequest(w, r, wsID, colID, reqID)
			default:
				s.methodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
			}
			return
		}

	case "connections":
		if len(parts) == 2 {
			if r.Method != http.MethodGet {
				s.methodNotAllowed(w, http.MethodGet)
				return
			}
			s.handleListConnections(w, r, wsID)
			return
		}
		if len(parts) == 3 {
			connName, err := url.PathUnescape(parts[2])
			if err != nil || !isValidPathSegment(connName) {
				s.writeError(w, http.StatusBadRequest, "bad_request", "invalid connection name")
				return
			}
			switch r.Method {
			case http.MethodGet:
				s.handleGetConnection(w, r, wsID, connName)
			case http.MethodPut:
				s.handlePutConnection(w, r, wsID, connName)
			case http.MethodDelete:
				s.handleDeleteConnection(w, r, wsID, connName)
			default:
				s.methodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
			}
			return
		}
	}

	s.writeError(w, http.StatusNotFound, "not_found", "not found")
}

// --- Auth Handlers ---

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthRequest(w, r, "auth.login") {
		return
	}
	var req loginRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	res, err := s.auth.LoginPassword(r.Context(), req.Username, req.Password)
	if err != nil {
		status, code := mapDomainError(err)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
		}
		s.emitAudit(r.Context(), domain.AuditEvent{
			Action:     "auth.login",
			TargetType: "user",
			TargetID:   strings.TrimSpace(req.Username),
			StatusCode: status,
			RemoteIP:   s.clientIP(r),
			Outcome:    "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		ActorUserID: res.User.ID,
		Action:      "auth.login",
		TargetType:  "user",
		TargetID:    res.User.ID,
		StatusCode:  http.StatusOK,
		RemoteIP:    s.clientIP(r),
		Outcome:     "success",
	})
	s.writeJSONRaw(w, http.StatusOK, res)
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthRequest(w, r, "auth.session") {
		return
	}
	if strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")) != "" {
		if err := validateSameOriginCSRF(r); err != nil {
			s.writeError(w, http.StatusForbidden, "policy_violation", err.Error())
			return
		}
	}
	var req loginRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	res, err := s.auth.LoginPassword(r.Context(), req.Username, req.Password)
	if err != nil {
		status, code := mapDomainError(err)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
		}
		s.emitAudit(r.Context(), domain.AuditEvent{
			Action:     "auth.session",
			TargetType: "user",
			TargetID:   strings.TrimSpace(req.Username),
			StatusCode: status,
			RemoteIP:   s.clientIP(r),
			Outcome:    "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	sealed, err := s.auth.SealSessionCookie(res.AccessToken, res.ExpiresAt)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "internal_error", "failed to create session cookie")
		return
	}
	maxAge := int(res.ExpiresAt.Sub(s.now()).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sealed,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  res.ExpiresAt,
		MaxAge:   maxAge,
	})

	s.emitAudit(r.Context(), domain.AuditEvent{
		ActorUserID: res.User.ID,
		Action:      "auth.session",
		TargetType:  "user",
		TargetID:    res.User.ID,
		StatusCode:  http.StatusOK,
		RemoteIP:    s.clientIP(r),
		Outcome:     "success",
	})
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"user":       toUserSummary(res.User),
		"expires_at": res.ExpiresAt,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		if csrfErr := validateSameOriginCSRF(r); csrfErr != nil {
			s.writeError(w, http.StatusForbidden, "policy_violation", csrfErr.Error())
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
	})
	s.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthRequest(w, r, "auth.oidc_login") {
		return
	}
	if !s.auth.OIDCEnabled() {
		s.writeError(w, http.StatusNotImplemented, "oidc_disabled", "OIDC is not configured")
		return
	}
	flow := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("flow")))
	if flow == "" && (r.URL.Query().Get("mode") == "json" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")) {
		flow = "json"
	}
	authURL, state, sealedCookie, err := s.auth.StartOIDCLoginForClientWithFlow(r.Context(), s.clientIP(r), flow)
	if err != nil {
		status, code := mapDomainError(err)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
		}
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    sealedCookie,
		Path:     "/v1/auth/oidc",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})
	if r.URL.Query().Get("mode") == "json" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		s.writeJSON(w, http.StatusOK, map[string]string{
			"authorization_url": authURL,
			"state":             state,
		})
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthRequest(w, r, "auth.oidc_callback") {
		return
	}
	if !s.auth.OIDCEnabled() {
		s.writeError(w, http.StatusNotImplemented, "oidc_disabled", "OIDC is not configured")
		return
	}
	var sealedCookie string
	if c, err := r.Cookie(oidcStateCookieName); err == nil {
		sealedCookie = c.Value
		http.SetCookie(w, &http.Cookie{
			Name:     oidcStateCookieName,
			Value:    "",
			Path:     "/v1/auth/oidc",
			HttpOnly: true,
			Secure:   s.isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})
	}
	q := r.URL.Query()
	if idpErr := q.Get("error"); idpErr != "" {
		s.emitAudit(r.Context(), domain.AuditEvent{
			Action:     "auth.oidc_callback",
			StatusCode: http.StatusUnauthorized,
			RemoteIP:   s.clientIP(r),
			Outcome:    "denied",
			Summary:    map[string]string{"idp_error": idpErr},
		})
		s.writeError(w, http.StatusUnauthorized, "oidc_error", "OIDC authentication failed")
		return
	}

	res, flow, err := s.auth.CompleteOIDCCallbackWithFlow(r.Context(), q.Get("code"), q.Get("state"), sealedCookie)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			Action:     "auth.oidc_callback",
			StatusCode: status,
			RemoteIP:   s.clientIP(r),
			Outcome:    "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	if flow == "browser" {
		sealed, err := s.auth.SealSessionCookie(res.AccessToken, res.ExpiresAt)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "internal_error", "failed to seal session cookie")
			return
		}
		maxAge := int(res.ExpiresAt.Sub(s.now()).Seconds())
		if maxAge < 0 {
			maxAge = 0
		}
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    sealed,
			Path:     "/",
			HttpOnly: true,
			Secure:   s.isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			Expires:  res.ExpiresAt,
			MaxAge:   maxAge,
		})
		s.emitAudit(r.Context(), domain.AuditEvent{
			ActorUserID: res.User.ID,
			Action:      "auth.oidc_callback",
			TargetType:  "user",
			TargetID:    res.User.ID,
			StatusCode:  http.StatusFound,
			RemoteIP:    s.clientIP(r),
			Outcome:     "success",
			Summary:     map[string]string{"flow": "browser"},
		})
		http.Redirect(w, r, "/ui/", http.StatusFound)
		return
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		ActorUserID: res.User.ID,
		Action:      "auth.oidc_callback",
		TargetType:  "user",
		TargetID:    res.User.ID,
		StatusCode:  http.StatusOK,
		RemoteIP:    s.clientIP(r),
		Outcome:     "success",
	})
	s.writeJSONRaw(w, http.StatusOK, res)
}

type createTokenHTTPRequest struct {
	WorkspaceID string            `json:"workspace_id"`
	Name        string            `json:"name"`
	EnvRoles    map[string]string `json:"env_roles"`
	ExpiresIn   string            `json:"expires_in,omitempty"`
	TTLSeconds  int64             `json:"ttl_seconds,omitempty"`
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	var req createTokenHTTPRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	if req.TTLSeconds < 0 {
		s.writeError(w, http.StatusBadRequest, "bad_request", "ttl_seconds must be non-negative")
		return
	}

	var expiresIn time.Duration
	if strings.TrimSpace(req.ExpiresIn) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(req.ExpiresIn))
		if err != nil || d <= 0 {
			s.writeError(w, http.StatusBadRequest, "bad_request", "invalid expires_in duration")
			return
		}
		expiresIn = d
	} else if req.TTLSeconds > 0 {
		if req.TTLSeconds > math.MaxInt64/int64(time.Second) {
			s.writeError(w, http.StatusBadRequest, "bad_request", "ttl_seconds exceeds maximum duration")
			return
		}
		expiresIn = time.Duration(req.TTLSeconds) * time.Second
	}

	ws, err := s.store.GetWorkspace(r.Context(), req.WorkspaceID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	rawToken, rec, err := s.auth.CreatePAT(r.Context(), id, auth.CreatePATRequest{
		WorkspaceID: ws.ID,
		Name:        req.Name,
		EnvRoles:    req.EnvRoles,
		ExpiresIn:   expiresIn,
	})
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "token.create",
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		ActorUserID:  id.User.ID,
		ActorTokenID: actorTokenID(id),
		Action:       "token.create",
		TargetType:   "token",
		TargetID:     rec.ID,
		StatusCode:   http.StatusCreated,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary:      map[string]string{"prefix": rec.Prefix, "name": rec.Name},
	})
	s.writeJSONRaw(w, http.StatusCreated, map[string]interface{}{
		"token":  rawToken,
		"record": rec,
	})
}

type tokenByIDLookup interface {
	GetTokenByID(ctx context.Context, tokenID string) (*domain.TokenRecord, error)
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, tokenID string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	var targetWS string
	allowed := false

	if lookup, ok := s.store.(tokenByIDLookup); ok {
		tok, lookupErr := lookup.GetTokenByID(r.Context(), tokenID)
		if lookupErr != nil {
			status, code := mapDomainError(lookupErr)
			s.writeError(w, status, code, s.scrubErrMsg(lookupErr))
			return
		}
		targetWS = tok.WorkspaceID
		if id.IsPAT {
			if id.Token != nil && id.Token.ID == tokenID {
				allowed = true
			} else if id.Token != nil && id.Token.WorkspaceID == tok.WorkspaceID {
				if _, authErr := s.auth.AuthorizeEnv(r.Context(), id, tok.WorkspaceID, "*", auth.PermMembershipManage); authErr == nil {
					allowed = true
				}
			}
		} else {
			if tok.UserID == id.User.ID || id.User.SystemRole == domain.RoleAdmin {
				allowed = true
			} else if _, authErr := s.auth.AuthorizeEnv(r.Context(), id, tok.WorkspaceID, "*", auth.PermMembershipManage); authErr == nil {
				allowed = true
			}
		}
	} else {
		if id.IsPAT && id.Token != nil && id.Token.ID == tokenID {
			allowed = true
			targetWS = id.Token.WorkspaceID
		} else if !id.IsPAT && id.User.SystemRole == domain.RoleAdmin {
			allowed = true
		}
	}

	if !allowed {
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  targetWS,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "token.revoke",
			TargetType:   "token",
			TargetID:     tokenID,
			StatusCode:   http.StatusForbidden,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "forbidden")
		return
	}

	if err := s.store.RevokeToken(r.Context(), tokenID); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  targetWS,
		ActorUserID:  id.User.ID,
		ActorTokenID: actorTokenID(id),
		Action:       "token.revoke",
		TargetType:   "token",
		TargetID:     tokenID,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
	})
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "token_id": tokenID})
}

// --- Secrets Handlers ---

func (s *Server) handleGetSecrets(w http.ResponseWriter, r *http.Request, wsIDOrSlug, envName string) {
	if envName == "*" {
		s.writeError(w, http.StatusBadRequest, "bad_request", "wildcard environment is not valid for secrets")
		return
	}
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	ws, err := s.store.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	reveal := r.URL.Query().Get("reveal") == "true" || r.URL.Query().Get("reveal") == "1"
	perm := auth.PermSecretReadMetadata
	action := "secret.read"
	if reveal {
		perm = auth.PermSecretReadPlaintext
		action = "secret.reveal"
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, envName, perm)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      envName,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       action,
			TargetType:   "env",
			TargetID:     envName,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	vars, err := s.store.ListEnvVars(r.Context(), ws.ID, envName)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	scopeFilter := strings.TrimSpace(r.URL.Query().Get("scope"))
	keyFilter := strings.TrimSpace(r.URL.Query().Get("key"))

	var visible []domain.EnvVarRecord
	for _, v := range vars {
		if scopeFilter != "" && v.Scope != scopeFilter {
			continue
		}
		if keyFilter != "" && v.Key != keyFilter {
			continue
		}
		if v.Scope == domain.ScopeUserOverride && v.OwnerUserID != actor.UserID && !auth.Allows(actor.Role, auth.PermAdminSecret) {
			continue
		}
		visible = append(visible, v)
	}

	if !reveal {
		masked := make([]domain.MaskedEnvVar, 0, len(visible))
		for _, v := range visible {
			masked = append(masked, maskEnvVar(v, s.scrubber))
		}
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      envName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       action,
			TargetType:   "env",
			TargetID:     envName,
			StatusCode:   http.StatusOK,
			RemoteIP:     s.clientIP(r),
			Outcome:      "success",
			Summary:      map[string]string{"count": strconv.Itoa(len(masked))},
		})
		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"workspace_id": ws.ID,
			"env_name":     envName,
			"vars":         masked,
		})
		return
	}

	revealed := make([]revealedEnvVarResponse, 0, len(visible))
	for _, v := range visible {
		if v.AdminOnly && !auth.Allows(actor.Role, auth.PermAdminSecret) {
			s.emitAudit(r.Context(), domain.AuditEvent{
				WorkspaceID:  ws.ID,
				EnvName:      envName,
				ActorUserID:  actor.UserID,
				ActorTokenID: actor.TokenID,
				Action:       action,
				TargetType:   "env_var",
				TargetID:     v.Key,
				StatusCode:   http.StatusForbidden,
				RemoteIP:     s.clientIP(r),
				Outcome:      "denied",
				Summary:      map[string]string{"reason": "admin_only"},
			})
			s.writeError(w, http.StatusForbidden, "forbidden", "admin role required to reveal admin_only secret")
			return
		}
		plain := v
		if v.IsSecret {
			dec, err := s.store.GetEnvVar(r.Context(), ws.ID, envName, v.Scope, v.OwnerUserID, v.Key)
			if err != nil {
				status, code := mapDomainError(err)
				s.writeError(w, status, code, s.scrubErrMsg(err))
				return
			}
			plain = *dec
		}
		revealed = append(revealed, revealedEnvVarResponse{
			WorkspaceID: plain.WorkspaceID,
			EnvName:     plain.EnvName,
			Scope:       plain.Scope,
			OwnerUserID: plain.OwnerUserID,
			Key:         plain.Key,
			IsSecret:    plain.IsSecret,
			AdminOnly:   plain.AdminOnly,
			Value:       plain.PlainValue,
			Version:     plain.Version,
			UpdatedBy:   plain.UpdatedBy,
			UpdatedAt:   plain.UpdatedAt,
		})
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		EnvName:      envName,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       action,
		TargetType:   "env",
		TargetID:     envName,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary:      map[string]string{"count": strconv.Itoa(len(revealed))},
	})
	s.writeJSONRaw(w, http.StatusOK, map[string]interface{}{
		"workspace_id": ws.ID,
		"env_name":     envName,
		"vars":         revealed,
	})
}

type revealedEnvVarResponse struct {
	WorkspaceID string    `json:"workspace_id"`
	EnvName     string    `json:"env_name"`
	Scope       string    `json:"scope"`
	OwnerUserID string    `json:"owner_user_id,omitempty"`
	Key         string    `json:"key"`
	IsSecret    bool      `json:"is_secret"`
	AdminOnly   bool      `json:"admin_only,omitempty"`
	Value       string    `json:"value,omitempty"`
	Version     int64     `json:"version"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

type putSecretItem struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	IsSecret    *bool  `json:"is_secret,omitempty"`
	Scope       string `json:"scope,omitempty"`
	OwnerUserID string `json:"owner_user_id,omitempty"`
	AdminOnly   bool   `json:"admin_only,omitempty"`
	Version     int64  `json:"version,omitempty"`
}

type putSecretsRequest struct {
	Vars        []putSecretItem `json:"vars,omitempty"`
	Key         string          `json:"key,omitempty"`
	Value       string          `json:"value,omitempty"`
	IsSecret    *bool           `json:"is_secret,omitempty"`
	Scope       string          `json:"scope,omitempty"`
	OwnerUserID string          `json:"owner_user_id,omitempty"`
	AdminOnly   bool            `json:"admin_only,omitempty"`
	Version     int64           `json:"version,omitempty"`
}

type envVarBatchPutter interface {
	PutEnvVars(ctx context.Context, vars []domain.EnvVarRecord) error
}

func (s *Server) handlePutSecrets(w http.ResponseWriter, r *http.Request, wsIDOrSlug, envName string) {
	if envName == "*" {
		s.writeError(w, http.StatusBadRequest, "bad_request", "wildcard environment is not valid for secrets")
		return
	}
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	ws, err := s.store.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, envName, auth.PermSecretWrite)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      envName,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "secret.write",
			TargetType:   "env",
			TargetID:     envName,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	var req putSecretsRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	items := req.Vars
	if len(items) == 0 && strings.TrimSpace(req.Key) != "" {
		items = []putSecretItem{{
			Key:         req.Key,
			Value:       req.Value,
			IsSecret:    req.IsSecret,
			Scope:       req.Scope,
			OwnerUserID: req.OwnerUserID,
			AdminOnly:   req.AdminOnly,
			Version:     req.Version,
		}}
	}
	if len(items) == 0 {
		s.writeError(w, http.StatusBadRequest, "bad_request", "at least one secret variable is required")
		return
	}

	records := make([]domain.EnvVarRecord, 0, len(items))
	keys := make([]string, 0, len(items))
	for _, it := range items {
		key := strings.TrimSpace(it.Key)
		if key == "" {
			s.writeError(w, http.StatusBadRequest, "bad_request", "variable key is required")
			return
		}
		scope := strings.TrimSpace(it.Scope)
		if scope == "" {
			scope = domain.ScopeShared
		}
		ownerID := strings.TrimSpace(it.OwnerUserID)
		if scope == domain.ScopeUserOverride {
			if ownerID == "" {
				ownerID = actor.UserID
			} else if ownerID != actor.UserID && !auth.Allows(actor.Role, auth.PermAdminSecret) {
				s.writeError(w, http.StatusForbidden, "forbidden", "cannot write another user's override")
				return
			}
		} else if scope != domain.ScopeShared {
			s.writeError(w, http.StatusBadRequest, "bad_request", "invalid scope")
			return
		}

		if it.AdminOnly && !auth.Allows(actor.Role, auth.PermAdminSecret) {
			s.emitAudit(r.Context(), domain.AuditEvent{
				WorkspaceID:  ws.ID,
				EnvName:      envName,
				ActorUserID:  actor.UserID,
				ActorTokenID: actor.TokenID,
				Action:       "secret.write",
				TargetType:   "env_var",
				TargetID:     key,
				StatusCode:   http.StatusForbidden,
				RemoteIP:     s.clientIP(r),
				Outcome:      "denied",
				Summary:      map[string]string{"reason": "admin_only"},
			})
			s.writeError(w, http.StatusForbidden, "forbidden", "admin role required for admin_only secret")
			return
		}

		// Prevent an editor from overwriting an existing admin_only secret.
		if existing, getErr := s.store.GetEnvVar(r.Context(), ws.ID, envName, scope, ownerID, key); getErr == nil {
			if existing.AdminOnly && !auth.Allows(actor.Role, auth.PermAdminSecret) {
				s.emitAudit(r.Context(), domain.AuditEvent{
					WorkspaceID:  ws.ID,
					EnvName:      envName,
					ActorUserID:  actor.UserID,
					ActorTokenID: actor.TokenID,
					Action:       "secret.write",
					TargetType:   "env_var",
					TargetID:     key,
					StatusCode:   http.StatusForbidden,
					RemoteIP:     s.clientIP(r),
					Outcome:      "denied",
					Summary:      map[string]string{"reason": "admin_only"},
				})
				s.writeError(w, http.StatusForbidden, "forbidden", "admin role required to modify admin_only secret")
				return
			}
		}

		isSecret := true
		if it.IsSecret != nil {
			isSecret = *it.IsSecret
		}

		records = append(records, domain.EnvVarRecord{
			WorkspaceID: ws.ID,
			EnvName:     envName,
			Scope:       scope,
			OwnerUserID: ownerID,
			Key:         key,
			IsSecret:    isSecret,
			AdminOnly:   it.AdminOnly,
			PlainValue:  it.Value,
			Version:     it.Version,
			UpdatedBy:   actor.UserID,
			UpdatedAt:   time.Now().UTC(),
		})
		keys = append(keys, key)
	}

	if bp, ok := s.store.(envVarBatchPutter); ok {
		if err := bp.PutEnvVars(r.Context(), records); err != nil {
			status, code := mapDomainError(err)
			s.emitAudit(r.Context(), domain.AuditEvent{
				WorkspaceID:  ws.ID,
				EnvName:      envName,
				ActorUserID:  actor.UserID,
				ActorTokenID: actor.TokenID,
				Action:       "secret.write",
				TargetType:   "env_var",
				TargetID:     strings.Join(keys, ","),
				StatusCode:   status,
				RemoteIP:     s.clientIP(r),
				Outcome:      "error",
			})
			s.writeError(w, status, code, s.scrubErrMsg(err))
			return
		}
	} else {
		for _, rec := range records {
			if err := s.store.PutEnvVar(r.Context(), rec); err != nil {
				status, code := mapDomainError(err)
				s.emitAudit(r.Context(), domain.AuditEvent{
					WorkspaceID:  ws.ID,
					EnvName:      envName,
					ActorUserID:  actor.UserID,
					ActorTokenID: actor.TokenID,
					Action:       "secret.write",
					TargetType:   "env_var",
					TargetID:     rec.Key,
					StatusCode:   status,
					RemoteIP:     s.clientIP(r),
					Outcome:      "error",
				})
				s.writeError(w, status, code, s.scrubErrMsg(err))
				return
			}
		}
	}

	masked := make([]domain.MaskedEnvVar, 0, len(records))
	for _, rec := range records {
		masked = append(masked, maskEnvVar(rec, s.scrubber))
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		EnvName:      envName,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "secret.write",
		TargetType:   "env_var",
		TargetID:     strings.Join(keys, ","),
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary:      map[string]string{"count": strconv.Itoa(len(masked))},
	})
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"workspace_id": ws.ID,
		"env_name":     envName,
		"vars":         masked,
	})
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request, wsIDOrSlug, envName, keyName string) {
	if envName == "*" {
		s.writeError(w, http.StatusBadRequest, "bad_request", "wildcard environment is not valid for secrets")
		return
	}
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	ws, err := s.store.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, envName, auth.PermSecretWrite)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	if scope == "" {
		scope = domain.ScopeShared
	}
	ownerID := strings.TrimSpace(r.URL.Query().Get("owner_user_id"))
	if scope == domain.ScopeUserOverride && ownerID == "" {
		ownerID = actor.UserID
	}
	if scope == domain.ScopeUserOverride && ownerID != actor.UserID && !auth.Allows(actor.Role, auth.PermAdminSecret) {
		s.writeError(w, http.StatusForbidden, "forbidden", "cannot delete another user's override")
		return
	}

	existing, err := s.store.GetEnvVar(r.Context(), ws.ID, envName, scope, ownerID, keyName)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if existing.AdminOnly && !auth.Allows(actor.Role, auth.PermAdminSecret) {
		s.writeError(w, http.StatusForbidden, "forbidden", "admin role required to delete admin_only secret")
		return
	}

	var expectedVersion int64
	if vStr := strings.TrimSpace(r.URL.Query().Get("version")); vStr != "" {
		v, parseErr := strconv.ParseInt(vStr, 10, 64)
		if parseErr != nil || v < 0 {
			s.writeError(w, http.StatusBadRequest, "bad_request", "invalid version query parameter")
			return
		}
		expectedVersion = v
	}

	if err := s.store.DeleteEnvVar(r.Context(), ws.ID, envName, scope, ownerID, keyName, expectedVersion); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		EnvName:      envName,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "secret.delete",
		TargetType:   "env_var",
		TargetID:     keyName,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
	})
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "key": keyName})
}

// --- Execution Handler ---

type runHTTPRequest struct {
	CollectionID    string                     `json:"collection_id"`
	RequestID       string                     `json:"request_id"`
	EnvName         string                     `json:"env_name"`
	Stream          bool                       `json:"stream,omitempty"`
	Overrides       *domain.SafeOverrides      `json:"overrides,omitempty"`
	Mutators        *domain.PrivilegedMutators `json:"mutators,omitempty"`
	Method          *string                    `json:"method,omitempty"`
	URL             *string                    `json:"url,omitempty"`
	Headers         map[string]string          `json:"headers,omitempty"`
	Body            *string                    `json:"body,omitempty"`
	AllowedHosts    *string                    `json:"allowed_hosts,omitempty"`
	Env             *string                    `json:"env,omitempty"`
	Insecure        *bool                      `json:"insecure,omitempty"`
	CACert          *string                    `json:"cacert,omitempty"`
	FollowRedirects *bool                      `json:"follow_redirects,omitempty"`
	Capture         []string                   `json:"capture,omitempty"`
}

// hasPrivilegedMutators reports whether the caller included any request-altering override
// (either nested under Mutators or as top-level fields).
func (r runHTTPRequest) hasPrivilegedMutators() bool {
	return r.normalizedMutators() != nil
}

func (r runHTTPRequest) normalizedMutators() *domain.PrivilegedMutators {
	var out domain.PrivilegedMutators
	hasAny := false

	merge := func(src *domain.PrivilegedMutators) {
		if src == nil {
			return
		}
		if src.Method != nil {
			v := *src.Method
			out.Method = &v
			hasAny = true
		}
		if src.URL != nil {
			v := *src.URL
			out.URL = &v
			hasAny = true
		}
		if len(src.Headers) > 0 {
			if out.Headers == nil {
				out.Headers = make(map[string]string, len(src.Headers))
			}
			for k, v := range src.Headers {
				out.Headers[k] = v
			}
			hasAny = true
		}
		if src.Body != nil {
			v := *src.Body
			out.Body = &v
			hasAny = true
		}
		if src.AllowedHosts != nil {
			v := *src.AllowedHosts
			out.AllowedHosts = &v
			hasAny = true
		}
		if src.Env != nil {
			v := *src.Env
			out.Env = &v
			hasAny = true
		}
		if src.Insecure != nil {
			v := *src.Insecure
			out.Insecure = &v
			hasAny = true
		}
		if src.CACert != nil {
			v := *src.CACert
			out.CACert = &v
			hasAny = true
		}
		if src.FollowRedirects != nil {
			v := *src.FollowRedirects
			out.FollowRedirects = &v
			hasAny = true
		}
		if len(src.Capture) > 0 {
			out.Capture = append([]string(nil), src.Capture...)
			hasAny = true
		}
	}

	merge(r.Mutators)
	merge(&domain.PrivilegedMutators{
		Method:          r.Method,
		URL:             r.URL,
		Headers:         r.Headers,
		Body:            r.Body,
		AllowedHosts:    r.AllowedHosts,
		Env:             r.Env,
		Insecure:        r.Insecure,
		CACert:          r.CACert,
		FollowRedirects: r.FollowRedirects,
		Capture:         r.Capture,
	})
	if !hasAny {
		return nil
	}
	return &out
}

func (r runHTTPRequest) requestsForbiddenServerFlag() bool {
	if r.Insecure != nil && *r.Insecure {
		return true
	}
	if r.CACert != nil && strings.TrimSpace(*r.CACert) != "" {
		return true
	}
	if m := r.Mutators; m != nil {
		if m.Insecure != nil && *m.Insecure {
			return true
		}
		if m.CACert != nil && strings.TrimSpace(*m.CACert) != "" {
			return true
		}
	}
	return false
}

func (s *Server) handleRun(w http.ResponseWriter, r *http.Request, wsIDOrSlug string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	ws, err := s.store.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	var req runHTTPRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.CollectionID = strings.TrimSpace(req.CollectionID)
	req.RequestID = strings.TrimSpace(req.RequestID)
	req.EnvName = strings.TrimSpace(req.EnvName)
	if req.CollectionID == "" || req.RequestID == "" || req.EnvName == "" || req.EnvName == "*" {
		s.writeError(w, http.StatusBadRequest, "bad_request", "collection_id, request_id, and concrete env_name are required")
		return
	}

	vp, ok := s.authorizeEnvWithAudit(w, r, id, ws.ID, req.EnvName, auth.PermRun, "run.execute", "request", req.CollectionID+"/"+req.RequestID)
	if !ok {
		return
	}
	actor := vp.Actor()
	policy := vp.Policy()
	if req.hasPrivilegedMutators() && !policy.AllowPrivilegedMutators {
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      req.EnvName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "run.execute",
			TargetType:   "request",
			TargetID:     req.CollectionID + "/" + req.RequestID,
			StatusCode:   http.StatusForbidden,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
			Summary:      map[string]string{"reason": "privileged_mutators_forbidden"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "privileged mutators are not allowed for role "+actor.Role)
		return
	}
	if req.requestsForbiddenServerFlag() {
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      req.EnvName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "run.execute",
			TargetType:   "request",
			TargetID:     req.CollectionID + "/" + req.RequestID,
			StatusCode:   http.StatusForbidden,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
			Summary:      map[string]string{"reason": "server_tls_or_file_override_forbidden"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "insecure TLS and local file overrides are disabled in server mode")
		return
	}

	mutators := req.normalizedMutators()
	if mutators != nil && mutators.Env != nil && strings.TrimSpace(*mutators.Env) != "" &&
		!strings.EqualFold(strings.TrimSpace(*mutators.Env), req.EnvName) {
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      req.EnvName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "run.execute",
			TargetType:   "request",
			TargetID:     req.CollectionID + "/" + req.RequestID,
			StatusCode:   http.StatusForbidden,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
			Summary:      map[string]string{"reason": "cross_env_mutator_forbidden"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "mutator env override must match authorized env_name")
		return
	}

	if s.runner == nil {
		s.writeError(w, http.StatusServiceUnavailable, "runner_unavailable", "runner is not configured")
		return
	}

	wantStream := req.Stream || acceptsEventStream(r.Header.Get("Accept"))
	runReq := domain.RunRequest{
		WorkspaceID:  ws.ID,
		CollectionID: req.CollectionID,
		RequestID:    req.RequestID,
		EnvName:      req.EnvName,
		UserID:       actor.UserID,
		Stream:       wantStream,
		Overrides:    req.Overrides,
		Mutators:     mutators,
	}

	if !wantStream {
		res, err := s.runner.RunCollectionRequest(r.Context(), policy, runReq)
		if err != nil {
			status, code := mapExecutionError(err)
			s.emitAudit(r.Context(), domain.AuditEvent{
				WorkspaceID:  ws.ID,
				EnvName:      req.EnvName,
				ActorUserID:  actor.UserID,
				ActorTokenID: actor.TokenID,
				Action:       "run.execute",
				TargetType:   "request",
				TargetID:     req.CollectionID + "/" + req.RequestID,
				StatusCode:   status,
				RemoteIP:     s.clientIP(r),
				Outcome:      "error",
			})
			s.writeError(w, status, code, s.scrubErrMsg(err))
			return
		}
		scrubbed := redact.ScrubRunResult(res, s.scrubber)
		upstreamStatus := 0
		if scrubbed.Value() != nil {
			upstreamStatus = scrubbed.Value().StatusCode
		}
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      req.EnvName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "run.execute",
			TargetType:   "request",
			TargetID:     req.CollectionID + "/" + req.RequestID,
			StatusCode:   upstreamStatus,
			RemoteIP:     s.clientIP(r),
			Outcome:      "success",
		})
		s.writeJSON(w, http.StatusOK, scrubbed)
		return
	}

	s.handleRunStream(w, r, ws, actor, policy, runReq)
}

func (s *Server) handleRunStream(
	w http.ResponseWriter,
	r *http.Request,
	ws *domain.Workspace,
	actor *domain.Actor,
	policy domain.SecurityPolicy,
	runReq domain.RunRequest,
) {
	flusher, _ := w.(http.Flusher)
	started := false
	emittedSummary := false

	startStream := func() {
		if started {
			return
		}
		started = true
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
	}

	emit := func(chunk domain.StreamChunk) error {
		startStream()
		scrubbed := redact.ScrubStreamChunk(chunk, s.scrubber)
		if scrubbed.Value().Type == "summary" {
			emittedSummary = true
		}
		if err := writeSSEChunk(w, scrubbed); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}

	res, err := s.runner.StreamCollectionRequest(r.Context(), policy, runReq, emit)
	if err != nil {
		if !started {
			status, code := mapExecutionError(err)
			s.emitAudit(r.Context(), domain.AuditEvent{
				WorkspaceID:  ws.ID,
				EnvName:      runReq.EnvName,
				ActorUserID:  actor.UserID,
				ActorTokenID: actor.TokenID,
				Action:       "run.execute",
				TargetType:   "request",
				TargetID:     runReq.CollectionID + "/" + runReq.RequestID,
				StatusCode:   status,
				RemoteIP:     s.clientIP(r),
				Outcome:      "error",
				Summary:      map[string]string{"stream": "true"},
			})
			s.writeError(w, status, code, s.scrubErrMsg(err))
			return
		}
		_ = writeSSEChunk(w, redact.ScrubStreamChunk(domain.StreamChunk{
			Type:  "error",
			Event: "error",
			Err:   s.scrubErrMsg(err),
		}, s.scrubber))
		if flusher != nil {
			flusher.Flush()
		}
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      runReq.EnvName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "run.execute",
			TargetType:   "request",
			TargetID:     runReq.CollectionID + "/" + runReq.RequestID,
			StatusCode:   http.StatusBadGateway,
			RemoteIP:     s.clientIP(r),
			Outcome:      "error",
			Summary:      map[string]string{"stream": "true"},
		})
		return
	}

	startStream()
	scrubbedRes := redact.ScrubRunResult(res, s.scrubber)
	if !emittedSummary && scrubbedRes.Value() != nil {
		_ = writeSSEChunk(w, redact.ScrubStreamChunk(domain.StreamChunk{
			Type:    "summary",
			Event:   "summary",
			Summary: scrubbedRes.Value(),
		}, s.scrubber))
		if flusher != nil {
			flusher.Flush()
		}
	}

	upstreamStatus := http.StatusOK
	if scrubbedRes.Value() != nil && scrubbedRes.Value().StatusCode > 0 {
		upstreamStatus = scrubbedRes.Value().StatusCode
	}
	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		EnvName:      runReq.EnvName,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "run.execute",
		TargetType:   "request",
		TargetID:     runReq.CollectionID + "/" + runReq.RequestID,
		StatusCode:   upstreamStatus,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary:      map[string]string{"stream": "true"},
	})
}

// --- Audit Handler ---

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, wsIDOrSlug string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	ws, err := s.store.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	envFilter := strings.TrimSpace(r.URL.Query().Get("env"))
	checkEnv := envFilter
	if checkEnv == "" {
		checkEnv = "*"
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, checkEnv, auth.PermAuditRead)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      envFilter,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "audit.read",
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	limit := defaultAuditLim
	if limStr := strings.TrimSpace(r.URL.Query().Get("limit")); limStr != "" {
		n, parseErr := strconv.Atoi(limStr)
		if parseErr != nil || n < 0 {
			s.writeError(w, http.StatusBadRequest, "bad_request", "invalid limit parameter")
			return
		}
		if n > maxAuditLim {
			n = maxAuditLim
		}
		limit = n
	}

	fetchLim := limit
	if envFilter != "" {
		fetchLim = 0
	}
	events, err := s.store.ListAudit(r.Context(), ws.ID, fetchLim)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	if envFilter != "" {
		filtered := make([]domain.AuditEvent, 0, len(events))
		for _, ev := range events {
			if ev.EnvName == envFilter {
				filtered = append(filtered, ev)
				if limit > 0 && len(filtered) >= limit {
					break
				}
			}
		}
		events = filtered
	}
	if events == nil {
		events = []domain.AuditEvent{}
	}
	if s.scrubber != nil {
		for i := range events {
			events[i] = redact.ScrubAuditEvent(events[i], s.scrubber).Value()
		}
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		EnvName:      envFilter,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "audit.read",
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary:      map[string]string{"count": strconv.Itoa(len(events))},
	})
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"workspace_id": ws.ID,
		"events":       events,
	})
}

func (s *Server) handleWorkspaceMCP(w http.ResponseWriter, r *http.Request, wsIDOrSlug string) {
	// MCP HTTP endpoint is strictly Bearer/PAT authenticated (never BFF cookies).
	id, err := s.auth.AuthenticateBearer(r.Context(), r.Header.Get("Authorization"))
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	ws, err := s.store.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	if _, err := s.auth.HasWorkspacePermission(r.Context(), id, ws.ID, auth.PermCollectionRead); err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "mcp.access",
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	if r.Body == nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body is required")
		return
	}
	if s.bodyReadTimeout > 0 {
		rc := http.NewResponseController(w)
		if err := rc.SetReadDeadline(time.Now().Add(s.bodyReadTimeout)); err == nil {
			defer func() {
				_ = rc.SetReadDeadline(time.Time{})
			}()
		}
	}
	const maxMCPRPCBytes = 4 << 20
	r.Body = http.MaxBytesReader(w, r.Body, maxMCPRPCBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "failed to read MCP JSON-RPC body")
		return
	}

	var envelope struct {
		Method string `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				EnvName      string `json:"env_name"`
				CollectionID string `json:"collection_id"`
				RequestID    string `json:"request_id"`
			} `json:"arguments"`
		} `json:"params"`
	}
	_ = json.Unmarshal(rawBody, &envelope)

	opts := mcp.Options{
		WorkspaceID:          ws.ID,
		AllowCrossWorkspace:  false,
		UserID:               id.User.ID,
		MaxBufferedBodyBytes: s.basePolicy.MaxBufferedBodyBytes,
		AllowedHosts:         s.basePolicy.AllowedHosts,
		AllowedCIDRs:         s.basePolicy.AllowedCIDRs,
		ReadOnly:             s.basePolicy.ReadOnly,
	}

	isRunCall := strings.TrimSpace(envelope.Method) == "tools/call" && strings.TrimSpace(envelope.Params.Name) == "run_request"
	var runTarget, runEnv string
	if isRunCall {
		if s.runner == nil {
			s.writeError(w, http.StatusServiceUnavailable, "runner_unavailable", "request runner is not configured")
			return
		}
		runEnv = strings.TrimSpace(envelope.Params.Arguments.EnvName)
		if runEnv == "" {
			runEnv = strings.TrimSpace(r.URL.Query().Get("env"))
		}
		if runEnv == "" || runEnv == "*" || !validEnvNameRe.MatchString(runEnv) {
			s.writeError(w, http.StatusBadRequest, "bad_request", "concrete env_name is required for mcp run_request")
			return
		}
		runTarget = strings.TrimSpace(envelope.Params.Arguments.CollectionID) + "/" + strings.TrimSpace(envelope.Params.Arguments.RequestID)
		vp, ok := s.authorizeEnvWithAudit(w, r, id, ws.ID, runEnv, auth.PermRun, "mcp.run_request", "request", runTarget)
		if !ok {
			return
		}
		opts.UserID = vp.Actor().UserID
		opts.DefaultEnv = runEnv
	}

	// mcp.NewServer locks SecurityPolicy to RoleRunner + ModeMCP even for admins.
	mcpSrv := mcp.NewServer(s.store, s.runner, s.scrubber, opts)
	respPayload, hasResp := mcpSrv.HandleStatelessMessage(r.Context(), rawBody)

	if isRunCall {
		outcome := "success"
		auditStatus := http.StatusOK
		if !hasResp || bytes.Contains(respPayload, []byte(`"isError":true`)) || bytes.Contains(respPayload, []byte(`"error":{`)) {
			outcome = "error"
		}
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      runEnv,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "mcp.run_request",
			TargetType:   "request",
			TargetID:     runTarget,
			StatusCode:   auditStatus,
			RemoteIP:     s.clientIP(r),
			Outcome:      outcome,
		})
	}

	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if s.scrubber != nil {
		respPayload = s.scrubber.ScrubBytes(respPayload)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respPayload)
}

// --- Helpers ---

func (s *Server) decodeJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	if s.bodyReadTimeout > 0 {
		rc := http.NewResponseController(w)
		if err := rc.SetReadDeadline(time.Now().Add(s.bodyReadTimeout)); err == nil {
			defer func() {
				_ = rc.SetReadDeadline(time.Time{})
			}()
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	scrubbed, err := redact.ScrubJSONPayload(payload, s.scrubber)
	if err != nil {
		http.Error(w, `{"error":"internal marshal error","code":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(scrubbed.Value())
}

func (s *Server) writeJSONRaw(w http.ResponseWriter, status int, payload interface{}) {
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, `{"error":"internal marshal error","code":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (s *Server) writeError(w http.ResponseWriter, status int, code, msg string) {
	if s.scrubber != nil {
		msg = s.scrubber.ScrubString(msg)
	}
	s.writeJSON(w, status, map[string]string{
		"error": msg,
		"code":  code,
	})
}

func (s *Server) methodNotAllowed(w http.ResponseWriter, allowed ...string) {
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
}

func (s *Server) scrubErrMsg(err error) string {
	if err == nil {
		return ""
	}
	if s.scrubber != nil {
		err = s.scrubber.ScrubError(err)
	}
	return err.Error()
}

type syncAuditAppender interface {
	AppendSync(ctx context.Context, ev domain.AuditEvent) error
}

type auditLoggerProvider interface {
	AuditLogger() *store.AuditLogger
}

func isCriticalServerAuditAction(action string) bool {
	lower := strings.ToLower(strings.TrimSpace(action))
	for _, prefix := range []string{
		"auth.",
		"token.",
		"secret.",
		"user.",
		"workspace.",
		"membership.",
		"collection.",
		"connection.",
		"mcp.",
		"vault.",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func (s *Server) emitAudit(ctx context.Context, ev domain.AuditEvent) {
	if s.store == nil {
		return
	}
	if s.scrubber != nil {
		ev = redact.ScrubAuditEvent(ev, s.scrubber).Value()
	}
	if isCriticalServerAuditAction(ev.Action) {
		if p, ok := s.store.(auditLoggerProvider); ok {
			if al := p.AuditLogger(); al != nil {
				_ = al.AppendSync(ctx, ev)
				return
			}
		}
		if sa, ok := s.store.(syncAuditAppender); ok {
			_ = sa.AppendSync(ctx, ev)
			return
		}
	}
	_ = s.store.AppendAudit(ctx, ev)
}

func (s *Server) allowAuthRequest(w http.ResponseWriter, r *http.Request, action string) bool {
	if s.authLimiter == nil {
		return true
	}
	ip := s.clientIP(r)
	allowed, retryAfter := s.authLimiter.allow(ip)
	if allowed {
		return true
	}
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	s.emitAudit(r.Context(), domain.AuditEvent{
		Action:     action,
		StatusCode: http.StatusTooManyRequests,
		RemoteIP:   ip,
		Outcome:    "denied",
		Summary:    map[string]string{"reason": "rate_limited"},
	})
	s.writeError(w, http.StatusTooManyRequests, "too_many_requests", "rate limit exceeded")
	return false
}

func (s *Server) authenticateRequest(r *http.Request) (*auth.AuthIdentity, error) {
	if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); authHdr != "" {
		return s.auth.AuthenticateBearer(r.Context(), authHdr)
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, domain.ErrUnauthorized
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		if csrfErr := validateSameOriginCSRF(r); csrfErr != nil {
			return nil, csrfErr
		}
	}
	tok, err := s.auth.OpenSessionCookie(c.Value)
	if err != nil {
		return nil, domain.ErrUnauthorized
	}
	return s.auth.AuthenticateBearer(r.Context(), "Bearer "+tok)
}

func validateSameOriginCSRF(r *http.Request) error {
	secFetch := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if secFetch != "" && secFetch != "same-origin" {
		return &domain.PolicyError{
			Code: "CSRF_REJECTED",
			Err:  fmt.Errorf("cross-site cookie request rejected (Sec-Fetch-Site=%s)", secFetch),
		}
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if strings.EqualFold(origin, "null") {
			return &domain.PolicyError{
				Code: "CSRF_REJECTED",
				Err:  errors.New("null Origin cookie request rejected"),
			}
		}
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || (r.Host != "" && !strings.EqualFold(u.Host, r.Host)) {
			return &domain.PolicyError{
				Code: "CSRF_REJECTED",
				Err:  errors.New("mismatched Origin cookie request rejected"),
			}
		}
		return nil
	}
	if secFetch == "same-origin" {
		return nil
	}
	referer := strings.TrimSpace(r.Header.Get("Referer"))
	if referer != "" {
		u, err := url.Parse(referer)
		if err == nil && u.Host != "" && r.Host != "" && strings.EqualFold(u.Host, r.Host) {
			return nil
		}
	}
	return &domain.PolicyError{
		Code: "CSRF_REJECTED",
		Err:  errors.New("missing same-origin header for cookie-authenticated unsafe request"),
	}
}

func (s *Server) authorizeEnvWithAudit(
	w http.ResponseWriter,
	r *http.Request,
	id *auth.AuthIdentity,
	wsID, envName string,
	perm auth.Permission,
	auditAction, auditTargetType, auditTargetID string,
) (auth.VerifiedPolicy, bool) {
	vp, err := s.auth.AuthorizeEnvPolicy(r.Context(), id, wsID, envName, perm, s.basePolicy)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  wsID,
			EnvName:      envName,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       auditAction,
			TargetType:   auditTargetType,
			TargetID:     auditTargetID,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return auth.VerifiedPolicy{}, false
	}
	return vp, true
}

func (s *Server) withEnvAuth(
	w http.ResponseWriter,
	r *http.Request,
	wsIDOrSlug, envName string,
	perm auth.Permission,
	auditAction, auditTargetType, auditTargetID string,
	fn func(ws *domain.Workspace, vp auth.VerifiedPolicy, id *auth.AuthIdentity),
) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	ws, err := s.store.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	vp, ok := s.authorizeEnvWithAudit(w, r, id, ws.ID, envName, perm, auditAction, auditTargetType, auditTargetID)
	if !ok {
		return
	}
	fn(ws, vp, id)
}

func (s *Server) isPeerTrustedProxy(r *http.Request) bool {
	if !s.trustProxy && len(s.trustedProxyCIDRs) == 0 {
		return false
	}
	if len(s.trustedProxyCIDRs) == 0 {
		return true
	}
	peerRaw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(peerRaw); err == nil && host != "" {
		peerRaw = host
	}
	peerAddr, peerOK := parseIPAddr(peerRaw)
	return peerOK && ipInPrefixes(peerAddr, s.trustedProxyCIDRs)
}

func (s *Server) isHTTPS(r *http.Request) bool {
	if s.TLSEnabled() || s.forceSecureCookies || r.TLS != nil {
		return true
	}
	if !s.isPeerTrustedProxy(r) {
		return false
	}
	if xfp := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); xfp != "" {
		first, _, _ := strings.Cut(xfp, ",")
		if strings.EqualFold(strings.TrimSpace(first), "https") {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	peerRaw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(peerRaw); err == nil && host != "" {
		peerRaw = host
	}
	peerAddr, peerOK := parseIPAddr(peerRaw)

	if len(s.trustedProxyCIDRs) > 0 {
		if !peerOK || !ipInPrefixes(peerAddr, s.trustedProxyCIDRs) {
			if peerOK {
				return peerAddr.String()
			}
			return peerRaw
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				ip, ok := parseForwardedIP(parts[i])
				if !ok {
					// Stop walking left if any untrusted/malformed entry is encountered.
					break
				}
				if !ipInPrefixes(ip, s.trustedProxyCIDRs) {
					return ip.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip, ok := parseForwardedIP(xri); ok && !ipInPrefixes(ip, s.trustedProxyCIDRs) {
				return ip.String()
			}
		}
		return peerAddr.String()
	}

	if s.trustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if len(parts) > 0 {
				if ip, ok := parseForwardedIP(parts[len(parts)-1]); ok {
					return ip.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip, ok := parseForwardedIP(xri); ok {
				return ip.String()
			}
		}
	}

	if peerOK {
		return peerAddr.String()
	}
	return peerRaw
}

func parseIPAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "[]")
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func parseForwardedIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"`)
	if s == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	return parseIPAddr(s)
}

func ipInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

type ipBucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

type ipRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	maxIPs  int
	now     func() time.Time
	entries map[string]*ipBucket
}

func newIPRateLimiter(limit int, window time.Duration, maxIPs int, now func() time.Time) *ipRateLimiter {
	return &ipRateLimiter{
		limit:   limit,
		window:  window,
		maxIPs:  maxIPs,
		now:     now,
		entries: make(map[string]*ipBucket),
	}
}

func (l *ipRateLimiter) allow(ip string) (allowed bool, retryAfterSec int) {
	now := l.now()
	ratePerSec := float64(l.limit) / l.window.Seconds()
	maxTokens := float64(l.limit)

	l.mu.Lock()
	defer l.mu.Unlock()

	b, exists := l.entries[ip]
	if !exists {
		if len(l.entries) >= l.maxIPs {
			l.evictLocked(now)
		}
		b = &ipBucket{
			tokens:     maxTokens,
			lastRefill: now,
			lastSeen:   now,
		}
		l.entries[ip] = b
	} else {
		elapsed := now.Sub(b.lastRefill).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * ratePerSec
			if b.tokens > maxTokens {
				b.tokens = maxTokens
			}
			b.lastRefill = now
		}
		b.lastSeen = now
	}

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}
	needed := 1.0 - b.tokens
	waitSec := 1
	if ratePerSec > 0 {
		waitSec = int(math.Ceil(needed / ratePerSec))
		if waitSec < 1 {
			waitSec = 1
		}
	}
	return false, waitSec
}

func (l *ipRateLimiter) evictLocked(now time.Time) {
	staleCutoff := l.window
	if staleCutoff < 5*time.Minute {
		staleCutoff = 5 * time.Minute
	}
	for k, b := range l.entries {
		if now.Sub(b.lastSeen) > staleCutoff {
			delete(l.entries, k)
		}
	}
	for len(l.entries) >= l.maxIPs {
		var oldestKey string
		var oldestTime time.Time
		for k, b := range l.entries {
			if oldestKey == "" || b.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = b.lastSeen
			}
		}
		if oldestKey == "" {
			break
		}
		delete(l.entries, oldestKey)
	}
}

func actorTokenID(id *auth.AuthIdentity) string {
	if id != nil && id.IsPAT && id.Token != nil {
		return id.Token.ID
	}
	return ""
}

func mapDomainError(err error) (status int, code string) {
	switch {
	case errors.Is(err, domain.ErrUnauthorized):
		return http.StatusUnauthorized, "unauthorized"
	case errors.Is(err, domain.ErrForbidden):
		return http.StatusForbidden, "forbidden"
	case errors.Is(err, domain.ErrNotFound):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, domain.ErrConflict):
		return http.StatusConflict, "conflict"
	case errors.Is(err, auth.ErrOIDCStateCapacity), errors.Is(err, auth.ErrAuthCapacity):
		return http.StatusTooManyRequests, "too_many_requests"
	case errors.Is(err, domain.ErrValidation):
		return http.StatusBadRequest, "bad_request"
	default:
		var polErr *domain.PolicyError
		if errors.As(err, &polErr) {
			return http.StatusForbidden, "policy_violation"
		}
		return http.StatusInternalServerError, "internal_error"
	}
}

func mapExecutionError(err error) (status int, code string) {
	var polErr *domain.PolicyError
	if errors.As(err, &polErr) || errors.Is(err, domain.ErrForbidden) {
		return http.StatusForbidden, "policy_violation"
	}
	if errors.Is(err, domain.ErrNotFound) {
		return http.StatusNotFound, "not_found"
	}
	if errors.Is(err, domain.ErrValidation) {
		return http.StatusBadRequest, "bad_request"
	}
	return http.StatusBadGateway, "execution_failed"
}

func acceptsEventStream(accept string) bool {
	for _, part := range strings.Split(strings.ToLower(accept), ",") {
		media, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.TrimSpace(media) == "text/event-stream" {
			return true
		}
	}
	return false
}

func maskEnvVar(v domain.EnvVarRecord, scrubber domain.SecretScrubber) domain.MaskedEnvVar {
	return redact.ScrubMaskedEnvVar(v, scrubber).Value()
}

func writeSSEChunk(w io.Writer, scrubbed redact.Scrubbed[domain.StreamChunk]) error {
	chunk := scrubbed.Value()
	var buf bytes.Buffer
	eventName := sanitizeSSEField(chunk.Event)
	if eventName == "" && (chunk.Type == "summary" || chunk.Type == "error") {
		eventName = chunk.Type
	}
	if eventName != "" {
		buf.WriteString("event: ")
		buf.WriteString(eventName)
		buf.WriteByte('\n')
	}
	if id := sanitizeSSEField(chunk.ID); id != "" {
		buf.WriteString("id: ")
		buf.WriteString(id)
		buf.WriteByte('\n')
	}

	switch chunk.Type {
	case "summary":
		payload, err := json.Marshal(chunk.Summary)
		if err != nil {
			return err
		}
		buf.WriteString("data: ")
		buf.Write(payload)
		buf.WriteByte('\n')
	case "error":
		payload, err := json.Marshal(map[string]string{"error": chunk.Err})
		if err != nil {
			return err
		}
		buf.WriteString("data: ")
		buf.Write(payload)
		buf.WriteByte('\n')
	default:
		lines := bytes.Split(bytes.TrimRight(chunk.Data, "\r\n"), []byte("\n"))
		for _, line := range lines {
			line = bytes.TrimSuffix(line, []byte("\r"))
			buf.WriteString("data: ")
			buf.Write(line)
			buf.WriteByte('\n')
		}
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}

func sanitizeSSEField(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return s
}

type multiCloser []io.Closer

func (m multiCloser) Close() error {
	var firstErr error
	for _, c := range m {
		if c == nil {
			continue
		}
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// --- Management DTO Projections & Helpers ---

// UserSummary is an API-safe projection of domain.User with no password hash.
type UserSummary struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	Email       string     `json:"email,omitempty"`
	DisplayName string     `json:"display_name,omitempty"`
	OIDCIssuer  string     `json:"oidc_issuer,omitempty"`
	OIDCSubject string     `json:"oidc_subject,omitempty"`
	SystemRole  string     `json:"system_role"`
	DisabledAt  *time.Time `json:"disabled_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// WorkspaceSummary is an API-safe projection of domain.Workspace with no wrapped DEK.
type WorkspaceSummary struct {
	ID         string    `json:"id"`
	Slug       string    `json:"slug"`
	Name       string    `json:"name"`
	KEKVersion int       `json:"kek_version"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func toUserSummary(u domain.User) UserSummary {
	return UserSummary{
		ID:          u.ID,
		Username:    u.Username,
		Email:       u.Email,
		DisplayName: u.DisplayName,
		OIDCIssuer:  u.OIDCIssuer,
		OIDCSubject: u.OIDCSubject,
		SystemRole:  u.SystemRole,
		DisabledAt:  u.DisabledAt,
		CreatedAt:   u.CreatedAt,
		UpdatedAt:   u.UpdatedAt,
	}
}

func toWorkspaceSummary(w domain.Workspace) WorkspaceSummary {
	return WorkspaceSummary{
		ID:         w.ID,
		Slug:       w.Slug,
		Name:       w.Name,
		KEKVersion: w.KEKVersion,
		CreatedAt:  w.CreatedAt,
		UpdatedAt:  w.UpdatedAt,
	}
}

func (s *Server) mgmtStore(w http.ResponseWriter) (domain.ManagementStore, bool) {
	mgmt, ok := s.store.(domain.ManagementStore)
	if !ok {
		s.writeError(w, http.StatusNotImplemented, "not_implemented", "management store is not supported")
		return nil, false
	}
	return mgmt, true
}

func isValidPathSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || len(seg) > 128 {
		return false
	}
	if strings.Contains(seg, "..") || strings.ContainsAny(seg, "/\\\r\n\t \x00") {
		return false
	}
	return true
}

func isValidMembershipEnv(env string) bool {
	if env == "*" {
		return true
	}
	return validEnvNameRe.MatchString(env)
}

// --- Workspace & User Management Handlers ---

func (s *Server) handleListWorkspaces(w http.ResponseWriter, r *http.Request) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}

	var list []domain.Workspace
	if auth.RequireGlobalSystemAdmin(id) == nil {
		list, err = mgmt.ListWorkspaces(r.Context())
	} else {
		list, err = mgmt.ListUserWorkspaces(r.Context(), id.User.ID)
		if err == nil && id.IsPAT {
			filtered := make([]domain.Workspace, 0, 1)
			for _, ws := range list {
				if id.Token != nil && ws.ID == id.Token.WorkspaceID {
					filtered = append(filtered, ws)
				}
			}
			list = filtered
		}
	}
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	out := make([]WorkspaceSummary, 0, len(list))
	for _, ws := range list {
		out = append(out, toWorkspaceSummary(ws))
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"workspaces": out,
	})
}

type createWorkspaceRequest struct {
	Slug string `json:"slug"`
	Name string `json:"name,omitempty"`
}

func (s *Server) handleCreateWorkspace(w http.ResponseWriter, r *http.Request) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if err := auth.RequireGlobalSystemAdmin(id); err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "workspace.create",
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}

	var req createWorkspaceRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	slug := strings.TrimSpace(req.Slug)
	if !validWorkspaceSlugRe.MatchString(slug) {
		s.writeError(w, http.StatusBadRequest, "bad_request", "workspace slug must match ^[a-z0-9][a-z0-9_-]{0,62}$")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = slug
	}

	now := time.Now().UTC()
	ws := domain.Workspace{
		Slug:      slug,
		Name:      name,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := mgmt.CreateWorkspace(r.Context(), ws); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	created, err := mgmt.GetWorkspace(r.Context(), slug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	// Grant creator wildcard membership capped strictly to their own global SystemRole.
	_ = mgmt.SetEnvMembership(r.Context(), domain.EnvMembership{
		WorkspaceID: created.ID,
		UserID:      id.User.ID,
		EnvName:     "*",
		Role:        id.User.SystemRole,
		CreatedAt:   now,
		UpdatedAt:   now,
	})

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID: created.ID,
		ActorUserID: id.User.ID,
		Action:      "workspace.create",
		TargetType:  "workspace",
		TargetID:    created.ID,
		StatusCode:  http.StatusCreated,
		RemoteIP:    s.clientIP(r),
		Outcome:     "success",
		Summary:     map[string]string{"slug": created.Slug},
	})
	s.writeJSON(w, http.StatusCreated, toWorkspaceSummary(*created))
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if err := auth.RequireGlobalSystemAdmin(id); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}

	users, err := mgmt.ListUsers(r.Context())
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	out := make([]UserSummary, 0, len(users))
	for _, u := range users {
		out = append(out, toUserSummary(u))
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"users": out,
	})
}

type createUserRequest struct {
	Username    string `json:"username"`
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Password    string `json:"password"`
	SystemRole  string `json:"system_role,omitempty"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if err := auth.RequireGlobalSystemAdmin(id); err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "user.create",
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}

	var req createUserRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	username := strings.TrimSpace(req.Username)
	if !validUsernameRe.MatchString(username) {
		s.writeError(w, http.StatusBadRequest, "bad_request", "username must match ^[A-Za-z0-9._-]{1,64}$")
		return
	}
	if req.Password == "" {
		s.writeError(w, http.StatusBadRequest, "bad_request", "password is required")
		return
	}
	role := strings.TrimSpace(req.SystemRole)
	if role == "" {
		role = domain.RoleViewer
	}
	if !auth.IsValidRole(role) {
		s.writeError(w, http.StatusBadRequest, "bad_request", "invalid system_role")
		return
	}
	if auth.RoleRank(role) > auth.RoleRank(id.User.SystemRole) {
		s.emitAudit(r.Context(), domain.AuditEvent{
			ActorUserID: id.User.ID,
			Action:      "user.create",
			TargetType:  "user",
			TargetID:    username,
			StatusCode:  http.StatusForbidden,
			RemoteIP:    s.clientIP(r),
			Outcome:     "denied",
			Summary:     map[string]string{"reason": "role_escalation"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "cannot create user with system_role higher than caller")
		return
	}

	pwHash, err := s.auth.HashPasswordContext(r.Context(), req.Password)
	if err != nil {
		status, code := mapDomainError(err)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
		}
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	now := time.Now().UTC()
	u := domain.User{
		Username:     username,
		Email:        strings.TrimSpace(req.Email),
		DisplayName:  strings.TrimSpace(req.DisplayName),
		PasswordHash: pwHash,
		SystemRole:   role,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := mgmt.CreateUser(r.Context(), u); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	created, err := mgmt.GetUserByUsername(r.Context(), username)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		ActorUserID: id.User.ID,
		Action:      "user.create",
		TargetType:  "user",
		TargetID:    created.ID,
		StatusCode:  http.StatusCreated,
		RemoteIP:    s.clientIP(r),
		Outcome:     "success",
		Summary:     map[string]string{"username": created.Username, "system_role": created.SystemRole},
	})
	s.writeJSON(w, http.StatusCreated, toUserSummary(*created))
}

type patchUserRequest struct {
	Disabled *bool `json:"disabled"`
}

func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request, targetUserID string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if err := auth.RequireGlobalSystemAdmin(id); err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "user.disable",
			TargetType:   "user",
			TargetID:     targetUserID,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}

	var req patchUserRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Disabled == nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "disabled boolean field is required")
		return
	}

	target, err := mgmt.GetUserByID(r.Context(), targetUserID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	action := "user.enable"
	if *req.Disabled {
		action = "user.disable"
	}

	if *req.Disabled && target.ID == id.User.ID {
		s.writeError(w, http.StatusBadRequest, "bad_request", "cannot disable own account")
		return
	}
	if auth.RoleRank(target.SystemRole) > auth.RoleRank(id.User.SystemRole) {
		s.emitAudit(r.Context(), domain.AuditEvent{
			ActorUserID: id.User.ID,
			Action:      action,
			TargetType:  "user",
			TargetID:    target.ID,
			StatusCode:  http.StatusForbidden,
			RemoteIP:    s.clientIP(r),
			Outcome:     "denied",
			Summary:     map[string]string{"reason": "higher_system_role"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "cannot modify user with higher system role")
		return
	}

	if err := mgmt.SetUserDisabled(r.Context(), target.ID, *req.Disabled); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	updated, err := mgmt.GetUserByID(r.Context(), target.ID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		ActorUserID: id.User.ID,
		Action:      action,
		TargetType:  "user",
		TargetID:    updated.ID,
		StatusCode:  http.StatusOK,
		RemoteIP:    s.clientIP(r),
		Outcome:     "success",
	})
	s.writeJSON(w, http.StatusOK, toUserSummary(*updated))
}

// --- Membership Management Handlers ---

func (s *Server) handleListMemberships(w http.ResponseWriter, r *http.Request, wsIDOrSlug string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if _, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, "*", auth.PermMembershipManage); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	memberships, err := mgmt.ListEnvMemberships(r.Context(), ws.ID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if envFilter := strings.TrimSpace(r.URL.Query().Get("env")); envFilter != "" {
		filtered := make([]domain.EnvMembership, 0, len(memberships))
		for _, m := range memberships {
			if m.EnvName == envFilter {
				filtered = append(filtered, m)
			}
		}
		memberships = filtered
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"workspace_id": ws.ID,
		"memberships":  memberships,
	})
}

type putMembershipRequest struct {
	User    string `json:"user"`
	UserID  string `json:"user_id,omitempty"`
	EnvName string `json:"env_name"`
	Role    string `json:"role"`
}

func (s *Server) handlePutMembership(w http.ResponseWriter, r *http.Request, wsIDOrSlug string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	var req putMembershipRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	userRef := strings.TrimSpace(req.User)
	if userRef == "" {
		userRef = strings.TrimSpace(req.UserID)
	}
	envName := strings.TrimSpace(req.EnvName)
	role := strings.TrimSpace(req.Role)
	if userRef == "" || !isValidMembershipEnv(envName) || !auth.IsValidRole(role) {
		s.writeError(w, http.StatusBadRequest, "bad_request", "valid user, env_name ('*' or ^[A-Za-z0-9_-]+$), and role are required")
		return
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, envName, auth.PermMembershipManage)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      envName,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "membership.set",
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	target, err := mgmt.GetUserByID(r.Context(), userRef)
	if errors.Is(err, domain.ErrNotFound) {
		target, err = mgmt.GetUserByUsername(r.Context(), userRef)
	}
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	// Anti-escalation: cannot assign role higher than own, cannot self-escalate, cannot modify higher-ranked existing target.
	if auth.RoleRank(role) > auth.RoleRank(actor.Role) || (target.ID == actor.UserID && auth.RoleRank(role) > auth.RoleRank(actor.Role)) {
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      envName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "membership.set",
			TargetType:   "membership",
			TargetID:     target.ID + ":" + envName,
			StatusCode:   http.StatusForbidden,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
			Summary:      map[string]string{"reason": "role_escalation"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "cannot grant membership role higher than caller's role")
		return
	}
	if existingRole, gErr := mgmt.GetEnvRole(r.Context(), ws.ID, target.ID, envName); gErr == nil {
		if auth.RoleRank(existingRole) > auth.RoleRank(actor.Role) {
			s.emitAudit(r.Context(), domain.AuditEvent{
				WorkspaceID:  ws.ID,
				EnvName:      envName,
				ActorUserID:  actor.UserID,
				ActorTokenID: actor.TokenID,
				Action:       "membership.set",
				TargetType:   "membership",
				TargetID:     target.ID + ":" + envName,
				StatusCode:   http.StatusForbidden,
				RemoteIP:     s.clientIP(r),
				Outcome:      "denied",
				Summary:      map[string]string{"reason": "modify_higher_role"},
			})
			s.writeError(w, http.StatusForbidden, "forbidden", "cannot modify membership higher than caller's role")
			return
		}
	}

	// Prevent downgrading the workspace's last remaining "*" owner.
	if envName == "*" && role != domain.RoleOwner {
		memberships, mErr := mgmt.ListEnvMemberships(r.Context(), ws.ID)
		if mErr != nil {
			status, code := mapDomainError(mErr)
			s.writeError(w, status, code, s.scrubErrMsg(mErr))
			return
		}
		if isLastStarOwner(memberships, target.ID) {
			s.writeError(w, http.StatusConflict, "conflict", "cannot downgrade the last workspace owner")
			return
		}
	}

	now := time.Now().UTC()
	m := domain.EnvMembership{
		WorkspaceID: ws.ID,
		UserID:      target.ID,
		EnvName:     envName,
		Role:        role,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := mgmt.SetEnvMembership(r.Context(), m); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		EnvName:      envName,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "membership.set",
		TargetType:   "membership",
		TargetID:     target.ID + ":" + envName,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary:      map[string]string{"role": role},
	})
	s.writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleDeleteMembership(w http.ResponseWriter, r *http.Request, wsIDOrSlug, targetUserID, envName string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, envName, auth.PermMembershipManage)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      envName,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "membership.delete",
			TargetType:   "membership",
			TargetID:     targetUserID + ":" + envName,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	memberships, err := mgmt.ListEnvMemberships(r.Context(), ws.ID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	var existing *domain.EnvMembership
	for i := range memberships {
		if memberships[i].UserID == targetUserID && memberships[i].EnvName == envName {
			existing = &memberships[i]
			break
		}
	}
	if existing == nil {
		s.writeError(w, http.StatusNotFound, "not_found", "membership not found")
		return
	}
	if auth.RoleRank(existing.Role) > auth.RoleRank(actor.Role) {
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      envName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "membership.delete",
			TargetType:   "membership",
			TargetID:     targetUserID + ":" + envName,
			StatusCode:   http.StatusForbidden,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
			Summary:      map[string]string{"reason": "delete_higher_role"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "cannot delete membership higher than caller's role")
		return
	}
	if envName == "*" && existing.Role == domain.RoleOwner && isLastStarOwner(memberships, targetUserID) {
		s.writeError(w, http.StatusConflict, "conflict", "cannot remove the last workspace owner")
		return
	}

	if err := mgmt.DeleteEnvMembership(r.Context(), ws.ID, targetUserID, envName); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		EnvName:      envName,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "membership.delete",
		TargetType:   "membership",
		TargetID:     targetUserID + ":" + envName,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
	})
	s.writeJSON(w, http.StatusOK, map[string]string{
		"status":   "deleted",
		"user_id":  targetUserID,
		"env_name": envName,
	})
}

func isLastStarOwner(memberships []domain.EnvMembership, targetUserID string) bool {
	starOwners := 0
	targetIsStarOwner := false
	for _, m := range memberships {
		if m.EnvName == "*" && m.Role == domain.RoleOwner {
			starOwners++
			if m.UserID == targetUserID {
				targetIsStarOwner = true
			}
		}
	}
	return targetIsStarOwner && starOwners <= 1
}

// --- Collection Management Handlers ---

func (s *Server) handleListCollections(w http.ResponseWriter, r *http.Request, wsIDOrSlug string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if _, err := s.auth.HasWorkspacePermission(r.Context(), id, ws.ID, auth.PermCollectionRead); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	cols, err := mgmt.ListCollections(r.Context(), ws.ID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"workspace_id": ws.ID,
		"collections":  cols,
	})
}

func (s *Server) handleGetCollectionRequest(w http.ResponseWriter, r *http.Request, wsIDOrSlug, colID, reqID string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if _, err := s.auth.HasWorkspacePermission(r.Context(), id, ws.ID, auth.PermCollectionRead); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	rd, err := mgmt.GetCollectionRequest(r.Context(), ws.ID, colID, reqID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	rd.URL = config.SanitizeURL(rd.URL)
	s.writeJSON(w, http.StatusOK, rd)
}

func (s *Server) handlePutCollectionRequest(w http.ResponseWriter, r *http.Request, wsIDOrSlug, colID, reqID string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, "*", auth.PermCollectionWrite)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "collection.put",
			TargetType:   "collection_request",
			TargetID:     colID + "/" + reqID,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	var rd domain.RequestData
	if err := s.decodeJSONBody(w, r, &rd); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validateCollectionRequestPayload(&rd); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := collections.ValidateNoLiteralSecrets(rd); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(rd.OwnerID) == "" {
		rd.OwnerID = actor.UserID
	}
	rd.UpdatedBy = actor.UserID

	if err := mgmt.PutCollectionRequest(r.Context(), ws.ID, colID, reqID, rd); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	saved, err := mgmt.GetCollectionRequest(r.Context(), ws.ID, colID, reqID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "collection.put",
		TargetType:   "collection_request",
		TargetID:     colID + "/" + reqID,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary:      map[string]string{"version": strconv.FormatInt(saved.Version, 10)},
	})
	s.writeJSON(w, http.StatusOK, saved)
}

func validateCollectionRequestPayload(rd *domain.RequestData) error {
	rd.Method = strings.ToUpper(strings.TrimSpace(rd.Method))
	if rd.Method == "" || !validHTTPMethodRe.MatchString(rd.Method) {
		return fmt.Errorf("valid HTTP method is required")
	}
	rd.URL = strings.TrimSpace(rd.URL)
	if rd.URL == "" || strings.ContainsAny(rd.URL, "\r\n\x00") {
		return fmt.Errorf("valid URL template is required")
	}
	if rd.Retry < 0 || rd.RetryDelay < 0 {
		return fmt.Errorf("retry and retry_delay must be non-negative")
	}
	if ts := strings.TrimSpace(rd.TimeoutStr); ts != "" {
		d, err := time.ParseDuration(ts)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid timeout duration %q", ts)
		}
	}
	if its := strings.TrimSpace(rd.IdleTimeoutStr); its != "" {
		d, err := time.ParseDuration(its)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid idle_timeout duration %q", its)
		}
	}
	for _, expr := range rd.Assert {
		if err := config.ValidateAssertExpr(expr); err != nil {
			return err
		}
	}
	for _, spec := range rd.Capture {
		if _, _, err := config.ParseCaptureSpec(spec); err != nil {
			return err
		}
	}
	if strings.TrimSpace(rd.Usage) != "" {
		if _, err := config.ParseUsageSpec(rd.Usage); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleDeleteCollectionRequest(w http.ResponseWriter, r *http.Request, wsIDOrSlug, colID, reqID string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, "*", auth.PermCollectionWrite)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "collection.delete",
			TargetType:   "collection_request",
			TargetID:     colID + "/" + reqID,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	if err := mgmt.DeleteCollectionRequest(r.Context(), ws.ID, colID, reqID); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "collection.delete",
		TargetType:   "collection_request",
		TargetID:     colID + "/" + reqID,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
	})
	s.writeJSON(w, http.StatusOK, map[string]string{
		"status":        "deleted",
		"collection_id": colID,
		"request_id":    reqID,
	})
}

// --- Connection Management Handlers ---

func (s *Server) handleListConnections(w http.ResponseWriter, r *http.Request, wsIDOrSlug string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if _, err := s.auth.HasWorkspacePermission(r.Context(), id, ws.ID, auth.PermCollectionRead); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	conns, err := mgmt.ListConnections(r.Context(), ws.ID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"workspace_id": ws.ID,
		"connections":  conns,
	})
}

func (s *Server) handleGetConnection(w http.ResponseWriter, r *http.Request, wsIDOrSlug, connName string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	if _, err := s.auth.HasWorkspacePermission(r.Context(), id, ws.ID, auth.PermCollectionRead); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	prof, err := mgmt.GetConnection(r.Context(), ws.ID, connName)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	prof.ProxyURL = config.SanitizeURL(prof.ProxyURL)
	s.writeJSON(w, http.StatusOK, prof)
}

func (s *Server) handlePutConnection(w http.ResponseWriter, r *http.Request, wsIDOrSlug, connName string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, "*", auth.PermCollectionWrite)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "connection.put",
			TargetType:   "connection",
			TargetID:     connName,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	var prof domain.ConnectionProfile
	if err := s.decodeJSONBody(w, r, &prof); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(prof.Name) == "" {
		prof.Name = connName
	} else if !strings.EqualFold(strings.TrimSpace(prof.Name), connName) {
		s.writeError(w, http.StatusBadRequest, "bad_request", "connection profile name does not match URL path")
		return
	}

	if err := validateConnectionPayload(prof); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if prof.AllowLocalDev && !auth.Allows(actor.Role, auth.PermAdminSecret) {
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "connection.put",
			TargetType:   "connection",
			TargetID:     prof.Name,
			StatusCode:   http.StatusForbidden,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
			Summary:      map[string]string{"reason": "allow_local_dev_requires_admin"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "allow_local_dev requires wildcard admin or owner role")
		return
	}

	if err := mgmt.PutConnection(r.Context(), ws.ID, prof); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	saved, err := mgmt.GetConnection(r.Context(), ws.ID, prof.Name)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "connection.put",
		TargetType:   "connection",
		TargetID:     saved.Name,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary:      map[string]string{"version": strconv.FormatInt(saved.Version, 10)},
	})
	s.writeJSON(w, http.StatusOK, saved)
}

func validateConnectionPayload(prof domain.ConnectionProfile) error {
	if err := conn.ValidateProfile(prof); err != nil {
		return err
	}
	if defEnv := strings.TrimSpace(prof.DefaultEnv); defEnv != "" && !validEnvNameRe.MatchString(defEnv) {
		return fmt.Errorf("default_env %q must match ^[A-Za-z0-9_-]+$", defEnv)
	}
	if ts := strings.TrimSpace(prof.Timeout); ts != "" {
		d, err := time.ParseDuration(ts)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid timeout duration %q", ts)
		}
	}
	if its := strings.TrimSpace(prof.IdleTimeout); its != "" {
		d, err := time.ParseDuration(its)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid idle_timeout duration %q", its)
		}
	}
	if err := collections.ValidateNoLiteralSecrets(domain.RequestData{Headers: prof.Headers}); err != nil {
		return err
	}
	if proxy := strings.TrimSpace(prof.ProxyURL); proxy != "" {
		pu, err := url.Parse(proxy)
		if err != nil || pu.Scheme == "" || pu.Host == "" {
			return fmt.Errorf("invalid proxy_url %q", proxy)
		}
		if pu.User != nil {
			return fmt.Errorf("proxy_url credentials are not allowed")
		}
	}
	if prof.TLS != nil {
		if strings.TrimSpace(prof.TLS.CACert) != "" ||
			strings.TrimSpace(prof.TLS.ClientCert) != "" ||
			strings.TrimSpace(prof.TLS.ClientKey) != "" {
			return fmt.Errorf("local TLS file paths (cacert, client_cert, client_key) are not allowed on server connections; use inline cacert_pem")
		}
		if prof.TLS.Insecure {
			return fmt.Errorf("tls.insecure is not allowed on server connections")
		}
	}
	return nil
}

func (s *Server) handleDeleteConnection(w http.ResponseWriter, r *http.Request, wsIDOrSlug, connName string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, "*", auth.PermCollectionWrite)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "connection.delete",
			TargetType:   "connection",
			TargetID:     connName,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	if err := mgmt.DeleteConnection(r.Context(), ws.ID, connName); err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "connection.delete",
		TargetType:   "connection",
		TargetID:     connName,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
	})
	s.writeJSON(w, http.StatusOK, map[string]string{
		"status": "deleted",
		"name":   connName,
	})
}

type batchStepRunner interface {
	RunBatchStep(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest, captures map[string]domain.CapturedVar) (*domain.BatchStepOutcome, error)
}

type runAllHTTPRequest struct {
	Prefix          string                     `json:"prefix,omitempty"`
	EnvName         string                     `json:"env_name"`
	FailFast        bool                       `json:"fail_fast,omitempty"`
	Overrides       *domain.SafeOverrides      `json:"overrides,omitempty"`
	Mutators        *domain.PrivilegedMutators `json:"mutators,omitempty"`
	Method          *string                    `json:"method,omitempty"`
	URL             *string                    `json:"url,omitempty"`
	Headers         map[string]string          `json:"headers,omitempty"`
	Body            *string                    `json:"body,omitempty"`
	AllowedHosts    *string                    `json:"allowed_hosts,omitempty"`
	Env             *string                    `json:"env,omitempty"`
	Insecure        *bool                      `json:"insecure,omitempty"`
	CACert          *string                    `json:"cacert,omitempty"`
	FollowRedirects *bool                      `json:"follow_redirects,omitempty"`
	Capture         []string                   `json:"capture,omitempty"`
}

func (r runAllHTTPRequest) asRunRequest() runHTTPRequest {
	return runHTTPRequest{
		EnvName:         r.EnvName,
		Overrides:       r.Overrides,
		Mutators:        r.Mutators,
		Method:          r.Method,
		URL:             r.URL,
		Headers:         r.Headers,
		Body:            r.Body,
		AllowedHosts:    r.AllowedHosts,
		Env:             r.Env,
		Insecure:        r.Insecure,
		CACert:          r.CACert,
		FollowRedirects: r.FollowRedirects,
		Capture:         r.Capture,
	}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	authType := "jwt"
	var tokenWorkspaceID string
	var tokenEnvRoles map[string]string
	if id.IsPAT {
		authType = "pat"
		if id.Token != nil {
			tokenWorkspaceID = id.Token.WorkspaceID
			tokenEnvRoles = id.Token.EnvRoles
		}
	}

	var workspaces []WorkspaceSummary
	memberships := make([]domain.EnvMembership, 0)
	envsByWorkspace := make(map[string][]string)

	if mgmt, ok := s.store.(domain.ManagementStore); ok {
		var wsList []domain.Workspace
		if auth.RequireGlobalSystemAdmin(id) == nil {
			wsList, _ = mgmt.ListWorkspaces(r.Context())
		} else {
			wsList, _ = mgmt.ListUserWorkspaces(r.Context(), id.User.ID)
			if id.IsPAT && id.Token != nil {
				filtered := wsList[:0]
				for _, item := range wsList {
					if item.ID == id.Token.WorkspaceID {
						filtered = append(filtered, item)
					}
				}
				wsList = filtered
			}
		}

		for _, ws := range wsList {
			workspaces = append(workspaces, toWorkspaceSummary(ws))
			envSet := make(map[string]struct{})
			ms, mErr := mgmt.ListEnvMemberships(r.Context(), ws.ID)
			if mErr == nil {
				for _, m := range ms {
					if m.UserID != id.User.ID {
						continue
					}
					if id.IsPAT && id.Token != nil && m.WorkspaceID != id.Token.WorkspaceID {
						continue
					}
					memberships = append(memberships, m)
					if m.EnvName != "" && m.EnvName != "*" {
						envSet[m.EnvName] = struct{}{}
					}
				}
			}
			if id.IsPAT && id.Token != nil && id.Token.WorkspaceID == ws.ID {
				for envName := range id.Token.EnvRoles {
					if envName != "" && envName != "*" {
						envSet[envName] = struct{}{}
					}
				}
			}
			if len(envSet) > 0 {
				names := make([]string, 0, len(envSet))
				for n := range envSet {
					names = append(names, n)
				}
				envsByWorkspace[ws.ID] = names
			}
		}
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"user":                   toUserSummary(id.User),
		"auth_type":              authType,
		"token_workspace_id":     tokenWorkspaceID,
		"token_env_roles":        tokenEnvRoles,
		"workspaces":             workspaces,
		"memberships":            memberships,
		"env_names_by_workspace": envsByWorkspace,
	})
}

func (s *Server) handleRunAll(w http.ResponseWriter, r *http.Request, wsIDOrSlug string) {
	id, err := s.authenticateRequest(r)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
	mgmt, ok := s.mgmtStore(w)
	if !ok {
		return
	}
	ws, err := mgmt.GetWorkspace(r.Context(), wsIDOrSlug)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	var req runAllHTTPRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.EnvName = strings.TrimSpace(req.EnvName)
	req.Prefix = strings.TrimSpace(req.Prefix)
	if req.EnvName == "" || req.EnvName == "*" {
		s.writeError(w, http.StatusBadRequest, "bad_request", "concrete env_name is required")
		return
	}
	if !validEnvNameRe.MatchString(req.EnvName) {
		s.writeError(w, http.StatusBadRequest, "bad_request", "env_name must match ^[A-Za-z0-9_-]+$")
		return
	}

	vp, ok := s.authorizeEnvWithAudit(w, r, id, ws.ID, req.EnvName, auth.PermRun, "run.batch", "collection", req.Prefix)
	if !ok {
		return
	}
	actor := vp.Actor()
	policy := vp.Policy()
	checkReq := req.asRunRequest()
	if checkReq.hasPrivilegedMutators() && !policy.AllowPrivilegedMutators {
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      req.EnvName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "run.batch",
			StatusCode:   http.StatusForbidden,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
			Summary:      map[string]string{"reason": "privileged_mutators_forbidden"},
		})
		s.writeError(w, http.StatusForbidden, "forbidden", "privileged mutators are not allowed for role "+actor.Role)
		return
	}
	if checkReq.requestsForbiddenServerFlag() {
		s.writeError(w, http.StatusForbidden, "forbidden", "insecure TLS and local file overrides are disabled in server mode")
		return
	}
	mutators := checkReq.normalizedMutators()
	if mutators != nil && mutators.Env != nil && strings.TrimSpace(*mutators.Env) != "" &&
		!strings.EqualFold(strings.TrimSpace(*mutators.Env), req.EnvName) {
		s.writeError(w, http.StatusForbidden, "forbidden", "mutator env override must match authorized env_name")
		return
	}

	if s.runner == nil {
		s.writeError(w, http.StatusServiceUnavailable, "runner_unavailable", "runner is not configured")
		return
	}

	cols, err := mgmt.ListCollections(r.Context(), ws.ID)
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	storageSnap := domain.CollectionStorage{Requests: make(map[string]domain.RequestData)}
	var targets []string
	prefixLower := strings.ToLower(req.Prefix)
	for _, col := range cols {
		for _, rs := range col.Requests {
			fullName := col.ID + "/" + rs.RequestID
			if prefixLower != "" &&
				!strings.HasPrefix(strings.ToLower(fullName), prefixLower) &&
				!(col.ID == "default" && strings.HasPrefix(strings.ToLower(rs.RequestID), prefixLower)) {
				continue
			}
			rd, gErr := mgmt.GetCollectionRequest(r.Context(), ws.ID, col.ID, rs.RequestID)
			if gErr != nil || rd == nil {
				continue
			}
			storageSnap.Requests[fullName] = *rd
			targets = append(targets, fullName)
		}
	}

	if len(targets) == 0 {
		s.writeJSON(w, http.StatusOK, domain.RunAllResult{
			WorkspaceID: ws.ID,
			EnvName:     req.EnvName,
			Results:     []domain.RunAllStepResult{},
		})
		return
	}

	ordered, err := collections.ResolveExecutionOrderForStorage(storageSnap, targets)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", s.scrubErrMsg(err))
		return
	}

	batchRunner, hasBatchRunner := s.runner.(batchStepRunner)
	captures := make(map[string]domain.CapturedVar)
	batchStart := time.Now()
	out := domain.RunAllResult{
		WorkspaceID: ws.ID,
		EnvName:     req.EnvName,
		Results:     make([]domain.RunAllStepResult, 0, len(ordered)),
	}

	for _, fullName := range ordered {
		colID, reqID, hasSlash := strings.Cut(fullName, "/")
		if !hasSlash || reqID == "" {
			continue
		}
		rd := storageSnap.Requests[fullName]
		stepReq := domain.RunRequest{
			WorkspaceID:  ws.ID,
			CollectionID: colID,
			RequestID:    reqID,
			EnvName:      req.EnvName,
			UserID:       actor.UserID,
			Overrides:    req.Overrides,
			Mutators:     mutators,
		}

		step := domain.RunAllStepResult{
			Name:   fullName,
			Method: rd.Method,
			URL:    config.SanitizeURL(rd.URL),
		}
		if s.scrubber != nil {
			step.URL = s.scrubber.ScrubString(step.URL)
		}

		var res *domain.RunResult
		var assertionErr string
		var execErr error
		if hasBatchRunner {
			var outcome *domain.BatchStepOutcome
			outcome, execErr = batchRunner.RunBatchStep(r.Context(), policy, stepReq, captures)
			if outcome != nil {
				res = outcome.Result
				assertionErr = outcome.AssertionError
				if outcome.Method != "" {
					step.Method = outcome.Method
				}
				if outcome.ResolvedURL != "" {
					step.URL = outcome.ResolvedURL
				}
				if execErr == nil && assertionErr == "" && outcome.Captures != nil &&
					!(req.FailFast && res != nil && res.StatusCode >= 400) {
					captures = outcome.Captures
				}
			}
		} else {
			res, execErr = s.runner.RunCollectionRequest(r.Context(), policy, stepReq)
		}

		if res != nil {
			scrubbed := redact.ScrubRunResult(res, s.scrubber).Value()
			step.StatusCode = scrubbed.StatusCode
			step.DurationMs = scrubbed.Metrics.DurationMs
			step.StreamMode = scrubbed.Metrics.StreamMode
			step.TTFEMs = scrubbed.Metrics.TTFEMs
			step.TTFTMs = scrubbed.Metrics.TTFTMs
			step.Events = scrubbed.Metrics.Events
			step.Termination = scrubbed.Metrics.Termination
			step.InputTokens = scrubbed.Metrics.InputTokens
			step.OutputTokens = scrubbed.Metrics.OutputTokens
			step.TokensPerSec = scrubbed.Metrics.TokensPerSec
		}

		auditOutcome := "success"
		auditStatus := step.StatusCode
		if execErr != nil {
			step.Error = s.scrubErrMsg(execErr)
			out.Failed++
			auditOutcome = "error"
			auditStatus, _ = mapExecutionError(execErr)
		} else if assertionErr != "" {
			step.Error = assertionErr
			out.Failed++
			auditOutcome = "error"
		} else if step.StatusCode >= 400 {
			out.Failed++
		} else {
			out.Passed++
		}

		out.Results = append(out.Results, step)
		out.Total++
		out.DurationMs += step.DurationMs

		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      req.EnvName,
			ActorUserID:  actor.UserID,
			ActorTokenID: actor.TokenID,
			Action:       "run.execute",
			TargetType:   "request",
			TargetID:     fullName,
			StatusCode:   auditStatus,
			RemoteIP:     s.clientIP(r),
			Outcome:      auditOutcome,
			Summary:      map[string]string{"batch": "true"},
		})

		if req.FailFast && (execErr != nil || assertionErr != "" || step.StatusCode >= 400) {
			out.StoppedOnFailure = true
			break
		}
	}

	if out.DurationMs == 0 {
		out.DurationMs = time.Since(batchStart).Milliseconds()
	}

	s.emitAudit(r.Context(), domain.AuditEvent{
		WorkspaceID:  ws.ID,
		EnvName:      req.EnvName,
		ActorUserID:  actor.UserID,
		ActorTokenID: actor.TokenID,
		Action:       "run.batch",
		TargetType:   "collection",
		TargetID:     req.Prefix,
		StatusCode:   http.StatusOK,
		RemoteIP:     s.clientIP(r),
		Outcome:      "success",
		Summary: map[string]string{
			"total":  strconv.Itoa(out.Total),
			"passed": strconv.Itoa(out.Passed),
			"failed": strconv.Itoa(out.Failed),
		},
	})
	s.writeJSON(w, http.StatusOK, out)
}
