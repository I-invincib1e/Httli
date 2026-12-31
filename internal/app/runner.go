package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/workspace"
)

// SessionBackendAdapter adapts workspace.SessionStore to conn.SessionBackend.
type SessionBackendAdapter struct {
	Store *workspace.SessionStore
}

// GetSession retrieves an encrypted session record keyed by (workspace, env, user, conn, origin).
func (a *SessionBackendAdapter) GetSession(_ context.Context, key domain.SessionKey) (*domain.SessionRecord, error) {
	if a == nil || a.Store == nil {
		return nil, domain.ErrNotFound
	}
	return a.Store.Get(key)
}

// PutSession persists an encrypted session record keyed by (workspace, env, user, conn, origin).
func (a *SessionBackendAdapter) PutSession(_ context.Context, rec domain.SessionRecord) error {
	if a == nil || a.Store == nil {
		return nil
	}
	return a.Store.Put(rec)
}

// PrepareSessionStore opens a workspace SessionStore that persists to sessions.enc only when
// HTTLI_MASTER_KEY is present, falling back strictly to in-memory storage otherwise ([C3]).
func PrepareSessionStore(ws *workspace.Workspace) (*workspace.SessionStore, error) {
	if ws == nil {
		return nil, fmt.Errorf("workspace is required")
	}
	return workspace.OpenSessionStore(workspace.SessionStoreOptions{
		Workspace: ws,
	})
}

// RunnerConfig configures CollectionRunner dependencies.
type RunnerConfig struct {
	Store        RequestStore
	Pool         *client.TransportPool
	SessionStore *workspace.SessionStore
	Refresh      *conn.RefreshCoordinator
}

// CollectionRunner executes immutable saved collection requests under an enforced SecurityPolicy,
// wiring env scoping, origin-locked connection profiles, singleflight 401 refresh, netguard SSRF
// dial checks, TransportPool reuse, body size caps, and exact-value secret scrubbing.
type CollectionRunner struct {
	store   RequestStore
	pool    *client.TransportPool
	refresh *conn.RefreshCoordinator
}

var _ domain.Runner = (*CollectionRunner)(nil)

// NewCollectionRunner constructs a CollectionRunner backed by cfg.
func NewCollectionRunner(cfg RunnerConfig) (*CollectionRunner, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: runner store is required", domain.ErrValidation)
	}
	pool := cfg.Pool
	if pool == nil {
		pool = client.DefaultTransportPool()
	}
	rc := cfg.Refresh
	if rc == nil {
		var backend conn.SessionBackend
		if cfg.SessionStore != nil {
			backend = &SessionBackendAdapter{Store: cfg.SessionStore}
		}
		rc = conn.NewRefreshCoordinator(conn.RefreshCoordinatorOptions{
			Backend: backend,
		})
	}
	return &CollectionRunner{
		store:   cfg.Store,
		pool:    pool,
		refresh: rc,
	}, nil
}

// RunCollectionRequest executes an immutable saved collection request without caller-supplied mutators.
func (r *CollectionRunner) RunCollectionRequest(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest) (*domain.RunResult, error) {
	return r.execute(ctx, policy, req, nil)
}

// StreamCollectionRequest executes an immutable saved collection request and forwards scrubbed
// SSE/NDJSON/raw chunks plus final metrics to emit.
func (r *CollectionRunner) StreamCollectionRequest(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest, emit func(domain.StreamChunk) error) (*domain.RunResult, error) {
	req.Stream = true
	return r.execute(ctx, policy, req, emit)
}

func (r *CollectionRunner) execute(
	ctx context.Context,
	policy domain.SecurityPolicy,
	req domain.RunRequest,
	emit func(domain.StreamChunk) error,
) (*domain.RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	collectionID := strings.TrimSpace(req.CollectionID)
	requestID := strings.TrimSpace(req.RequestID)
	envName := strings.TrimSpace(req.EnvName)
	if collectionID == "" || requestID == "" || envName == "" || envName == "*" {
		return nil, fmt.Errorf("%w: collection_id, request_id, and concrete env_name are required", domain.ErrValidation)
	}

	wsID := strings.TrimSpace(req.WorkspaceID)
	if ws, err := r.store.GetWorkspace(ctx, wsID); err == nil && ws != nil && strings.TrimSpace(ws.ID) != "" {
		wsID = ws.ID
	}

	// Enforce server/MCP fail-closed posture whenever AllowPrivilegedMutators is false.
	rd, err := r.store.GetCollectionRequest(ctx, wsID, collectionID, requestID)
	if err != nil {
		return nil, err
	}
	if rd == nil {
		return nil, domain.ErrNotFound
	}

	cfg, err := runtime.ConfigFromRequestData(*rd)
	if err != nil {
		return nil, err
	}
	if err := runtime.ApplySafeOverrides(cfg, req.Overrides); err != nil {
		return nil, err
	}
	if req.Stream {
		cfg.Stream = true
	}

	if (policy.ReadOnly || cfg.ReadOnly) && !config.IsReadOnlyMethod(cfg.Method) {
		return nil, &domain.PolicyError{
			Code: "READ_ONLY_DENIED",
			Err:  fmt.Errorf("blocked by read-only policy: method %s is not permitted", cfg.Method),
		}
	}

	envScope, err := r.loadEnvScope(ctx, wsID, envName, req.UserID, policy)
	if err != nil {
		return nil, err
	}

	extraSecrets := collectRequestLiteralSecrets(cfg)
	buildScrubber := func() *redact.Scrubber {
		return redact.NewScrubber(envScope, redact.WithStaticSecrets(extraSecrets...))
	}

	scrubber := buildScrubber()
	rtCtx := runtime.NewContext(
		runtime.WithStdout(io.Discard),
		runtime.WithStderr(io.Discard),
		runtime.WithStdin(strings.NewReader("")),
		runtime.WithPolicy(policy),
		runtime.WithActor(domain.Actor{UserID: req.UserID, Role: policy.Role}),
		runtime.WithEnv(envScope),
		runtime.WithScrubber(scrubber),
		runtime.WithWorkspaceID(wsID),
	)

	resolver, err := r.loadConnectionResolver(ctx, wsID)
	if err != nil {
		return nil, scrubber.ScrubError(err)
	}

	// Pre-interpolate URL/target if connection hint isn't using @conn syntax so exact origin matching sees concrete URL.
	rawTarget := cfg.URL
	if !strings.HasPrefix(strings.TrimSpace(rawTarget), "@") && strings.Contains(rawTarget, "{{") {
		if interpURL, iErr := envScope.Interpolate(rawTarget, cfg.IgnoreMissingEnv); iErr == nil {
			rawTarget = interpURL
		}
	}

	resolvedConn, err := resolver.Resolve(ctx, conn.ResolveInput{
		Target:      rawTarget,
		ProfileHint: cfg.Conn,
		Env:         envName,
		Policy:      policy,
		Stderr:      nil,
	})
	if err != nil {
		return nil, scrubber.ScrubError(err)
	}

	var connTLS *domain.TLSProfile
	var connProxy string
	var connResolve map[string]string
	var sessKey domain.SessionKey
	var hasSessionKey bool
	var initialSessionToken string

	if resolvedConn != nil {
		prof := resolvedConn.Profile
		if _, _, isAt, _ := conn.ParseConnTarget(cfg.URL); isAt {
			cfg.URL = resolvedConn.TargetURL
		} else if !strings.Contains(cfg.URL, "{{") {
			cfg.URL = resolvedConn.TargetURL
		}

		// Merge connection defaults below saved request values.
		if prof.ReadOnly {
			cfg.ReadOnly = true
		}
		if strings.TrimSpace(cfg.Usage) == "" && strings.TrimSpace(prof.Usage) != "" {
			cfg.Usage = prof.Usage
		}
		if cfg.Timeout == 0 && prof.Timeout != "" {
			if d, pErr := time.ParseDuration(prof.Timeout); pErr == nil && d > 0 {
				cfg.Timeout = d
			}
		}
		if cfg.IdleTimeout == 0 && prof.IdleTimeout != "" {
			if d, pErr := time.ParseDuration(prof.IdleTimeout); pErr == nil && d > 0 {
				cfg.IdleTimeout = d
			}
		}
		if strings.TrimSpace(prof.AllowedHosts) != "" {
			if err := config.CheckRequestPolicy(&config.Config{Method: cfg.Method, AllowedHosts: prof.AllowedHosts}, resolvedConn.TargetURL); err != nil {
				return nil, scrubber.ScrubError(&domain.PolicyError{Code: "HOST_NOT_ALLOWED", Err: err})
			}
		}

		connTLS = prof.TLS
		connProxy = prof.ProxyURL
		connResolve = prof.Resolve

		if prof.Auth != nil {
			for _, ref := range []string{prof.Auth.TokenRef, prof.Auth.BasicRef, prof.Auth.ClientIDRef, prof.Auth.ClientSecretRef} {
				if trimmedRef := strings.TrimSpace(ref); trimmedRef != "" {
					envScope.MarkSecret(trimmedRef)
				}
			}
		}

		envKey := strings.TrimSpace(envName)
		if envKey == "" {
			envKey = "default"
		}
		uid := strings.TrimSpace(req.UserID)
		if uid == "" {
			uid = "local"
		}
		sessKey = domain.SessionKey{
			WorkspaceID:    wsID,
			EnvName:        envKey,
			UserID:         uid,
			ConnectionName: prof.Name,
			Origin:         resolvedConn.Origin,
		}
		hasSessionKey = true

		var cachedSess *domain.SessionRecord
		if prof.Auth != nil {
			if cached, ok := r.refresh.GetCachedToken(ctx, sessKey); ok {
				cachedSess = cached
				initialSessionToken = cached.AccessToken
				extraSecrets = append(extraSecrets, cached.AccessToken)
			}
		}

		connHeaders, authErr := conn.BuildAuthHeaders(prof, cachedSess, envScope.Lookup)
		if authErr != nil {
			// When 401 refresh is configured for collection_login/oauth2_cc and session is empty,
			// pre-authenticate before failing if no static token is present.
			if prof.Auth != nil && prof.Auth.RefreshOn401 && cachedSess == nil &&
				(strings.EqualFold(prof.Auth.Type, "oauth2_cc") || strings.EqualFold(prof.Auth.Type, "collection_login")) {
				refreshed, _, refErr := r.refreshConnectionSession(ctx, wsID, envName, req.UserID, policy, prof, sessKey, "", envScope, extraSecrets)
				if refErr != nil {
					return nil, scrubber.ScrubError(refErr)
				}
				initialSessionToken = refreshed.AccessToken
				extraSecrets = append(extraSecrets, refreshed.AccessToken)
				connHeaders, authErr = conn.BuildAuthHeaders(prof, refreshed, envScope.Lookup)
			}
			if authErr != nil {
				return nil, scrubber.ScrubError(authErr)
			}
		}

		if len(connHeaders) > 0 {
			if cfg.Headers == nil {
				cfg.Headers = make(map[string]string, len(connHeaders))
			}
			for hk, hv := range connHeaders {
				if !hasHeaderCI(cfg.Headers, hk) {
					if strings.EqualFold(hk, "authorization") && (cfg.BearerToken != "" || cfg.BasicAuth != "") {
						continue
					}
					cfg.Headers[hk] = hv
				}
			}
		}
	}

	if err := envScope.InterpolateConfig(cfg); err != nil {
		return nil, scrubber.ScrubError(err)
	}
	scrubber = buildScrubber()
	rtCtx.Scrubber = scrubber

	// Re-verify resolved target origin against ConnectionResolver if URL came from templates.
	if resolvedConn != nil && strings.Contains(rd.URL, "{{") {
		if _, rErr := resolver.Resolve(ctx, conn.ResolveInput{
			Target:       cfg.URL,
			ExplicitConn: "",
			ProfileHint:  resolvedConn.Profile.Name,
			Env:          envName,
			Policy:       policy,
		}); rErr != nil {
			return nil, scrubber.ScrubError(rErr)
		}
	}

	if err := runtime.ValidateRuntimePolicy(rtCtx, cfg); err != nil {
		return nil, scrubber.ScrubError(err)
	}

	maxBytes := policy.MaxBufferedBodyBytes
	if cfg.MaxBytes > 0 && (maxBytes <= 0 || int64(cfg.MaxBytes) < maxBytes) {
		maxBytes = int64(cfg.MaxBytes)
	}

	executeAttempt := func(attemptScrubber *redact.Scrubber, authOverride string) (*client.Response, *output.UsageStats, bool, error) {
		attemptCfg := runtime.CloneConfig(cfg)
		if authOverride != "" && resolvedConn != nil && resolvedConn.Profile.Auth != nil {
			if attemptCfg.Headers == nil {
				attemptCfg.Headers = make(map[string]string)
			}
			headerName := strings.TrimSpace(resolvedConn.Profile.Auth.HeaderName)
			if headerName == "" {
				config.SetHeaderCaseInsensitive(attemptCfg.Headers, "Authorization", "Bearer "+authOverride)
			} else {
				config.SetHeaderCaseInsensitive(attemptCfg.Headers, headerName, authOverride)
			}
			attemptCfg.BearerToken = ""
			attemptCfg.BasicAuth = ""
		}

		var crossed atomic.Bool
		execOpts := client.ExecutionOptions{
			Policy:       policy,
			HasPolicy:    true,
			Pool:         r.pool,
			TLS:          connTLS,
			ProxyURL:     connProxy,
			Resolve:      connResolve,
			Scrubber:     attemptScrubber,
			SecretValues: append(envScope.SecretValues(), extraSecrets...),
			MaxBodyBytes: maxBytes,
			Stderr:       io.Discard,
			OnCrossOriginRedirect: func(_, _ *url.URL) {
				crossed.Store(true)
			},
		}

		if emit == nil {
			resp, _, stats, execErr := output.ExecuteRequestCollectedWithOptions(ctx, attemptCfg, execOpts)
			return resp, stats, crossed.Load(), execErr
		}

		tracker := output.NewStreamUsageTracker(attemptCfg)
		execOpts.StreamCallbacks = &client.StreamCallbacks{
			OnEvent: func(ev client.StreamEvent) (bool, error) {
				emittedToken := tracker.Observe(ev)
				chunk := domain.StreamChunk{
					Type:      "event",
					Event:     ev.Event,
					ID:        ev.ID,
					ElapsedMs: ev.At.Milliseconds(),
					Data:      attemptScrubber.ScrubBytes(ev.Data),
				}
				if err := emit(chunk); err != nil {
					return emittedToken, err
				}
				return emittedToken, nil
			},
		}
		resp, execErr := client.ExecuteRequestWithOptions(ctx, attemptCfg, execOpts)
		if execErr != nil {
			var aborted *client.StreamAbortedError
			if errors.As(execErr, &aborted) && aborted.Resp != nil {
				stats := tracker.Finalize(aborted.Resp)
				return aborted.Resp, stats, crossed.Load(), execErr
			}
			return nil, nil, crossed.Load(), execErr
		}
		return resp, tracker.Finalize(resp), crossed.Load(), nil
	}

	resp, usageStats, crossedOrigin, execErr := executeAttempt(scrubber, "")
	if execErr == nil && resp != nil && resp.StatusCode == http.StatusUnauthorized &&
		emit == nil && !crossedOrigin && hasSessionKey &&
		resolvedConn != nil && resolvedConn.Profile.Auth != nil && resolvedConn.Profile.Auth.RefreshOn401 {
		refreshed, _, refErr := r.refreshConnectionSession(ctx, wsID, envName, req.UserID, policy, resolvedConn.Profile, sessKey, initialSessionToken, envScope, extraSecrets)
		if refErr != nil {
			return nil, scrubber.ScrubError(refErr)
		}
		extraSecrets = append(extraSecrets, refreshed.AccessToken)
		scrubber = buildScrubber()
		resp, usageStats, _, execErr = executeAttempt(scrubber, refreshed.AccessToken)
	}

	if execErr != nil {
		return nil, scrubber.ScrubError(execErr)
	}
	if resp == nil {
		return nil, fmt.Errorf("request returned empty response")
	}

	result := buildScrubbedRunResult(resp, usageStats, maxBytes, scrubber)
	if emit != nil {
		_ = emit(domain.StreamChunk{
			Type:    "summary",
			Event:   "summary",
			Summary: result,
		})
	}
	return result, nil
}

func refreshConnectionWithLoader(
	ctx context.Context,
	pool *client.TransportPool,
	rc *conn.RefreshCoordinator,
	policy domain.SecurityPolicy,
	prof domain.ConnectionProfile,
	sessKey domain.SessionKey,
	failedToken string,
	envScope *runtime.EnvScope,
	loadLogin func(ctx context.Context, name string) (*config.Config, error),
) (*domain.SessionRecord, bool, error) {
	httpClient, err := pool.NewHTTPClient(client.TransportOptions{
		Policy:   policy,
		TLS:      prof.TLS,
		ProxyURL: prof.ProxyURL,
		Resolve:  prof.Resolve,
	}, client.RedirectPolicy{
		FollowRedirects: false,
		Policy:          &policy,
	}, 30*time.Second)
	if err != nil {
		return nil, false, err
	}

	coord := conn.NewRefreshCoordinator(conn.RefreshCoordinatorOptions{
		HTTPClient:   httpClient,
		SecretLookup: envScope.Lookup,
	})
	if cached, ok := rc.GetCachedToken(ctx, sessKey); ok && cached.AccessToken != failedToken {
		return cached, true, nil
	}

	var refresher conn.TokenRefresher
	if prof.Auth != nil && strings.EqualFold(strings.TrimSpace(prof.Auth.Type), "collection_login") {
		loginName := strings.TrimSpace(prof.Auth.LoginCollection)
		if loginName == "" {
			return nil, false, fmt.Errorf("connection %q collection_login requires login_collection", prof.Name)
		}
		refresher = func(rCtx context.Context, key domain.SessionKey, profile domain.ConnectionProfile) (*domain.SessionRecord, error) {
			lcfg, lErr := loadLogin(rCtx, loginName)
			if lErr != nil {
				return nil, fmt.Errorf("load login_collection %q: %w", loginName, lErr)
			}
			lScope := envScope.Clone()
			if iErr := lScope.InterpolateConfig(lcfg); iErr != nil {
				return nil, iErr
			}
			lCtx := runtime.NewContext(runtime.WithPolicy(policy), runtime.WithEnv(lScope))
			if vErr := runtime.ValidateRuntimePolicy(lCtx, lcfg); vErr != nil {
				return nil, vErr
			}
			lResp, execErr := client.ExecuteRequestWithOptions(rCtx, lcfg, client.ExecutionOptions{
				Policy:    policy,
				HasPolicy: true,
				Pool:      pool,
				TLS:       prof.TLS,
				ProxyURL:  prof.ProxyURL,
				Resolve:   prof.Resolve,
			})
			if execErr != nil {
				return nil, execErr
			}
			if lResp.StatusCode >= 400 {
				return nil, fmt.Errorf("login_collection %q returned HTTP %s", loginName, lResp.Status)
			}
			captureExpr := strings.TrimSpace(profile.Auth.CaptureTokenVar)
			if captureExpr == "" {
				captureExpr = ".access_token"
			}
			if !strings.HasPrefix(captureExpr, ".") {
				if idx := strings.Index(captureExpr, "="); idx >= 0 {
					captureExpr = strings.TrimSpace(captureExpr[idx+1:])
				} else {
					captureExpr = "." + captureExpr
				}
			}
			val, exErr := output.ExtractValue(lResp.Body, captureExpr)
			if exErr != nil && strings.TrimSpace(profile.Auth.CaptureTokenVar) == "" {
				val, exErr = output.ExtractValue(lResp.Body, ".token")
			}
			if exErr != nil {
				return nil, fmt.Errorf("extract token from login_collection %q: %w", loginName, exErr)
			}
			tokStr, fmtErr := output.FormatExtractedValue(val)
			if fmtErr != nil || strings.TrimSpace(tokStr) == "" {
				return nil, fmt.Errorf("login_collection %q yielded empty access token", loginName)
			}
			return &domain.SessionRecord{
				Key:         key,
				AccessToken: tokStr,
				UpdatedAt:   time.Now().UTC(),
			}, nil
		}
	} else {
		refresher = func(rCtx context.Context, key domain.SessionKey, profile domain.ConnectionProfile) (*domain.SessionRecord, error) {
			rec, _, err := coord.Refresh(rCtx, key, profile, failedToken, nil)
			return rec, err
		}
	}

	return rc.Refresh(ctx, sessKey, prof, failedToken, refresher)
}

func (r *CollectionRunner) refreshConnectionSession(
	ctx context.Context,
	wsID, _, _ string,
	policy domain.SecurityPolicy,
	prof domain.ConnectionProfile,
	sessKey domain.SessionKey,
	failedToken string,
	envScope *runtime.EnvScope,
	_ []string,
) (*domain.SessionRecord, bool, error) {
	return refreshConnectionWithLoader(ctx, r.pool, r.refresh, policy, prof, sessKey, failedToken, envScope, func(rCtx context.Context, name string) (*config.Config, error) {
		lCol, lReq := SplitCollectionRequestName(name)
		lrd, lErr := r.store.GetCollectionRequest(rCtx, wsID, lCol, lReq)
		if lErr != nil {
			return nil, lErr
		}
		return runtime.ConfigFromRequestData(*lrd)
	})
}

func (r *CollectionRunner) loadEnvScope(ctx context.Context, wsID, envName, userID string, policy domain.SecurityPolicy) (*runtime.EnvScope, error) {
	scope := runtime.NewEnvScope(policy)

	// Load optional workspace defaults ("*") if present cleanly.
	if defVars, err := r.store.ListEnvVars(ctx, wsID, "*"); err == nil && len(defVars) > 0 {
		resolvedDef, dErr := r.resolveEnvVarPlaintexts(ctx, wsID, userID, defVars)
		if dErr != nil {
			return nil, dErr
		}
		scope.LoadRecords(resolvedDef, userID)
	}

	vars, err := r.store.ListEnvVars(ctx, wsID, envName)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return scope, nil
		}
		return nil, err
	}
	resolved, err := r.resolveEnvVarPlaintexts(ctx, wsID, userID, vars)
	if err != nil {
		return nil, err
	}
	scope.LoadRecords(resolved, userID)
	return scope, nil
}

func (r *CollectionRunner) resolveEnvVarPlaintexts(ctx context.Context, wsID, userID string, vars []domain.EnvVarRecord) ([]domain.EnvVarRecord, error) {
	out := make([]domain.EnvVarRecord, 0, len(vars))
	for _, v := range vars {
		if v.Scope == domain.ScopeUserOverride && v.OwnerUserID != "" && v.OwnerUserID != userID {
			continue
		}
		if v.IsSecret && v.PlainValue == "" {
			dec, err := r.store.GetEnvVar(ctx, wsID, v.EnvName, v.Scope, v.OwnerUserID, v.Key)
			if err != nil {
				return nil, err
			}
			out = append(out, *dec)
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

func (r *CollectionRunner) loadConnectionResolver(ctx context.Context, wsID string) (*conn.ConnectionResolver, error) {
	cf := &domain.ConnectionsFile{Connections: make(map[string]domain.ConnectionProfile)}
	summaries, err := r.store.ListConnections(ctx, wsID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return conn.NewConnectionResolver(cf), nil
		}
		return nil, err
	}
	for _, sum := range summaries {
		prof, gErr := r.store.GetConnection(ctx, wsID, sum.Name)
		if gErr != nil {
			continue
		}
		cf.Connections[prof.Name] = *prof
	}
	return conn.NewConnectionResolver(cf), nil
}

func buildScrubbedRunResult(resp *client.Response, usage *output.UsageStats, maxBytes int64, scrubber *redact.Scrubber) *domain.RunResult {
	body := scrubber.ScrubBytes(resp.Body)
	truncated := resp.Truncated
	if maxBytes > 0 && int64(len(body)) > maxBytes {
		body = body[:maxBytes]
		truncated = true
	}

	headers := scrubber.ScrubHeaders(resp.Headers)
	metrics := domain.ExecutionMetrics{
		DurationMs: resp.Duration.Milliseconds(),
		ReusedConn: resp.ReusedConn,
		TTFBMs:     resp.TTFB.Milliseconds(),
		Events:     resp.EventCount,
	}
	if resp.HasConnectTime {
		v := resp.ConnectTime.Milliseconds()
		metrics.ConnectMs = &v
	}
	if resp.HasTTFE {
		v := resp.TTFE.Milliseconds()
		metrics.TTFEMs = &v
	}
	if resp.HasTTFT {
		v := resp.TTFT.Milliseconds()
		metrics.TTFTMs = &v
	}
	if resp.StreamDiag != nil {
		metrics.LongestStallMs = resp.StreamDiag.LongestStall.Milliseconds()
		metrics.Termination = scrubber.ScrubString(resp.StreamDiag.Termination)
	}
	if usage != nil {
		metrics.InputTokens = usage.InputTokens
		metrics.OutputTokens = usage.OutputTokens
		metrics.TokensPerSec = usage.TokensPerSec
	}

	return &domain.RunResult{
		StatusCode: resp.StatusCode,
		Status:     scrubber.ScrubString(resp.Status),
		Headers:    headers,
		Body:       body,
		Truncated:  truncated,
		Metrics:    metrics,
	}
}

func collectRequestLiteralSecrets(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	var out []string
	if strings.TrimSpace(cfg.BearerToken) != "" && !config.IsPlaceholderOnly(cfg.BearerToken) {
		out = append(out, cfg.BearerToken)
	}
	if strings.TrimSpace(cfg.BasicAuth) != "" && !config.IsPlaceholderOnly(cfg.BasicAuth) {
		out = append(out, cfg.BasicAuth)
	}
	for k, v := range cfg.Headers {
		if v != "" && redact.IsSensitiveHeader(k) && !config.IsPlaceholderOnly(v) {
			out = append(out, v)
		}
	}
	if u, err := url.Parse(cfg.URL); err == nil {
		if u.User != nil {
			if p, hasP := u.User.Password(); hasP && p != "" && !config.IsPlaceholderOnly(p) {
				out = append(out, p)
			}
		}
		for k, vals := range u.Query() {
			if redact.IsSensitiveParam(k) {
				for _, val := range vals {
					if val != "" && !config.IsPlaceholderOnly(val) {
						out = append(out, val)
					}
				}
			}
		}
	}
	return out
}

func hasHeaderCI(headers map[string]string, name string) bool {
	for k := range headers {
		if strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(name)) {
			return true
		}
	}
	return false
}
