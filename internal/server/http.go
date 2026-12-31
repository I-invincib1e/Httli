// Package server implements the self-hosted Httli HTTP/SSE API server
// enforcing per-environment RBAC, vault startup guards, secret scrubbing, and audit logging.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/I-invincib1e/httli/internal/auth"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/store"
)

const (
	maxJSONBodyBytes = 1 * 1024 * 1024
	defaultAuditLim  = 100
	maxAuditLim      = 1000
)

// Config configures a Server with explicitly injected dependencies.
type Config struct {
	Store             domain.WorkspaceStore
	Auth              *auth.Service
	Runner            domain.Runner
	Scrubber          domain.SecretScrubber
	BasePolicy        domain.SecurityPolicy
	TrustProxyHeaders bool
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
}

// Server serves the /v1 HTTP and SSE API.
type Server struct {
	store      domain.WorkspaceStore
	auth       *auth.Service
	runner     domain.Runner
	scrubber   domain.SecretScrubber
	basePolicy domain.SecurityPolicy
	trustProxy bool
	closer     io.Closer
}

// NewServer constructs a Server from validated Store and Auth dependencies.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store is required", domain.ErrValidation)
	}
	if cfg.Auth == nil {
		return nil, fmt.Errorf("%w: auth service is required", domain.ErrValidation)
	}
	base := cfg.BasePolicy
	base.Mode = domain.ModeServer
	base.AllowLocalFiles = false
	base.AllowProcessEnv = false
	base.AllowInsecureTLS = false
	base.SSRFMode = domain.SSRFModeStrict

	return &Server{
		store:      cfg.Store,
		auth:       cfg.Auth,
		runner:     cfg.Runner,
		scrubber:   cfg.Scrubber,
		basePolicy: base,
		trustProxy: cfg.TrustProxyHeaders,
	}, nil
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

// ListenAndServe starts the HTTP server with safe timeouts and graceful shutdown on ctx cancellation.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		err := httpSrv.ListenAndServe()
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

// ServeHTTP dispatches all /v1 routes using Go 1.21-compatible path routing.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch path {
	case "/v1/health":
		if r.Method != http.MethodGet {
			s.methodNotAllowed(w, http.MethodGet)
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return

	case "/v1/auth/login":
		if r.Method != http.MethodPost {
			s.methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleLogin(w, r)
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

	case "audit":
		if len(parts) == 2 {
			if r.Method != http.MethodGet {
				s.methodNotAllowed(w, http.MethodGet)
				return
			}
			s.handleAudit(w, r, wsID)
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
	var req loginRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	res, err := s.auth.LoginPassword(r.Context(), req.Username, req.Password)
	if err != nil {
		status, code := mapDomainError(err)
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

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.OIDCEnabled() {
		s.writeError(w, http.StatusNotImplemented, "oidc_disabled", "OIDC is not configured")
		return
	}
	authURL, state, err := s.auth.StartOIDCLogin(r.Context())
	if err != nil {
		status, code := mapDomainError(err)
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}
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
	if !s.auth.OIDCEnabled() {
		s.writeError(w, http.StatusNotImplemented, "oidc_disabled", "OIDC is not configured")
		return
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

	res, err := s.auth.CompleteOIDCCallback(r.Context(), q.Get("code"), q.Get("state"))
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
	id, err := s.auth.AuthenticateBearer(r.Context(), r.Header.Get("Authorization"))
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
	id, err := s.auth.AuthenticateBearer(r.Context(), r.Header.Get("Authorization"))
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

	revealed := make([]domain.EnvVarRecord, 0, len(visible))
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
		if v.IsSecret {
			dec, err := s.store.GetEnvVar(r.Context(), ws.ID, envName, v.Scope, v.OwnerUserID, v.Key)
			if err != nil {
				status, code := mapDomainError(err)
				s.writeError(w, status, code, s.scrubErrMsg(err))
				return
			}
			revealed = append(revealed, *dec)
		} else {
			revealed = append(revealed, v)
		}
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

	actor, err := s.auth.AuthorizeEnv(r.Context(), id, ws.ID, req.EnvName, auth.PermRun)
	if err != nil {
		status, code := mapDomainError(err)
		s.emitAudit(r.Context(), domain.AuditEvent{
			WorkspaceID:  ws.ID,
			EnvName:      req.EnvName,
			ActorUserID:  id.User.ID,
			ActorTokenID: actorTokenID(id),
			Action:       "run.execute",
			TargetType:   "request",
			TargetID:     req.CollectionID + "/" + req.RequestID,
			StatusCode:   status,
			RemoteIP:     s.clientIP(r),
			Outcome:      "denied",
		})
		s.writeError(w, status, code, s.scrubErrMsg(err))
		return
	}

	policy := auth.SecurityPolicyForRole(actor.Role, s.basePolicy)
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
		scrubbed := scrubRunResult(res, s.scrubber)
		upstreamStatus := 0
		if scrubbed != nil {
			upstreamStatus = scrubbed.StatusCode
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
		scrubbed := scrubStreamChunk(chunk, s.scrubber)
		if scrubbed.Type == "summary" {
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
		_ = writeSSEChunk(w, domain.StreamChunk{
			Type:  "error",
			Event: "error",
			Err:   s.scrubErrMsg(err),
		})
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
	scrubbedRes := scrubRunResult(res, s.scrubber)
	if !emittedSummary && scrubbedRes != nil {
		_ = writeSSEChunk(w, domain.StreamChunk{
			Type:    "summary",
			Event:   "summary",
			Summary: scrubbedRes,
		})
		if flusher != nil {
			flusher.Flush()
		}
	}

	upstreamStatus := http.StatusOK
	if scrubbedRes != nil && scrubbedRes.StatusCode > 0 {
		upstreamStatus = scrubbedRes.StatusCode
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
			events[i] = scrubAuditEvent(events[i], s.scrubber)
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

// --- Helpers ---

func (s *Server) decodeJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, `{"error":"internal marshal error","code":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if s.scrubber != nil {
		data = s.scrubber.ScrubBytes(data)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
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

func (s *Server) emitAudit(ctx context.Context, ev domain.AuditEvent) {
	if s.store == nil {
		return
	}
	if s.scrubber != nil {
		ev = scrubAuditEvent(ev, s.scrubber)
	}
	_ = s.store.AppendAudit(ctx, ev)
}

func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if first, _, _ := strings.Cut(xff, ","); strings.TrimSpace(first) != "" {
				return strings.TrimSpace(first)
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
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
	case errors.Is(err, auth.ErrOIDCStateCapacity):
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
	maskedVal := "***"
	if !v.IsSecret {
		maskedVal = v.PlainValue
		if scrubber != nil {
			maskedVal = scrubber.ScrubString(maskedVal)
		}
	}
	return domain.MaskedEnvVar{
		Key:       v.Key,
		EnvName:   v.EnvName,
		Scope:     v.Scope,
		IsSecret:  v.IsSecret,
		AdminOnly: v.AdminOnly,
		Masked:    maskedVal,
		Version:   v.Version,
		UpdatedBy: v.UpdatedBy,
		UpdatedAt: v.UpdatedAt,
	}
}

func scrubRunResult(res *domain.RunResult, scrubber domain.SecretScrubber) *domain.RunResult {
	if res == nil {
		return nil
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
	return &cp
}

func scrubStreamChunk(chunk domain.StreamChunk, scrubber domain.SecretScrubber) domain.StreamChunk {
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
		out.Summary = scrubRunResult(chunk.Summary, scrubber)
	}
	return out
}

func scrubAuditEvent(ev domain.AuditEvent, scrubber domain.SecretScrubber) domain.AuditEvent {
	out := ev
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
	return out
}

func writeSSEChunk(w io.Writer, chunk domain.StreamChunk) error {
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
