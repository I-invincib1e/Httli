package app

import (
	"bytes"
	"context"
	"encoding/json"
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
	out, err := r.executeWithBatch(ctx, policy, req, false, nil, nil)
	if err != nil {
		return nil, err
	}
	return out.Result, nil
}

// StreamCollectionRequest executes an immutable saved collection request and forwards scrubbed
// SSE/NDJSON/raw chunks plus final metrics to emit.
func (r *CollectionRunner) StreamCollectionRequest(ctx context.Context, policy domain.SecurityPolicy, req domain.RunRequest, emit func(domain.StreamChunk) error) (*domain.RunResult, error) {
	req.Stream = true
	out, err := r.executeWithBatch(ctx, policy, req, false, nil, emit)
	if err != nil {
		return nil, err
	}
	return out.Result, nil
}

// RunBatchStep executes one step of a server/remote batch run, evaluating assertions and
// propagating in-memory captures without exposing secret capture values over HTTP responses.
func (r *CollectionRunner) RunBatchStep(
	ctx context.Context,
	policy domain.SecurityPolicy,
	req domain.RunRequest,
	captures map[string]domain.CapturedVar,
) (*domain.BatchStepOutcome, error) {
	return r.executeWithBatch(ctx, policy, req, true, captures, nil)
}

func (r *CollectionRunner) executeWithBatch(
	ctx context.Context,
	policy domain.SecurityPolicy,
	req domain.RunRequest,
	batchMode bool,
	seedCaptures map[string]domain.CapturedVar,
	emit func(domain.StreamChunk) error,
) (*domain.BatchStepOutcome, error) {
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

	hasMutators := runtime.HasPrivilegedMutators(req.Mutators)
	if hasMutators {
		if policy.Role == domain.RoleRunner || policy.Role == domain.RoleViewer {
			return nil, &domain.PolicyError{
				Code: "PRIVILEGED_MUTATOR_DENIED",
				Err:  fmt.Errorf("privileged mutators are not allowed for role %q", policy.Role),
			}
		}
		if !policy.AllowPrivilegedMutators {
			return nil, &domain.PolicyError{
				Code: "PRIVILEGED_MUTATOR_DENIED",
				Err:  fmt.Errorf("privileged mutators are disabled by security policy"),
			}
		}
	}

	resolver, err := r.loadConnectionResolver(ctx, wsID)
	if err != nil {
		return nil, err
	}

	referencedKeys := collectRunnerReferencedKeys(ctx, r.store, wsID, rd, req.Mutators, resolver)
	rejectAdminOnly := hasMutators && !isAdminOrOwnerRole(policy.Role)
	envScope, adminKeys, err := r.loadEnvScope(ctx, wsID, envName, req.UserID, policy, referencedKeys, rejectAdminOnly)
	if err != nil {
		return nil, err
	}

	var extraSecrets []string
	if batchMode {
		for k, cv := range seedCaptures {
			if adminKeys[k] {
				continue
			}
			if !policy.AllowLocalFiles && k == "HTTLI_LAST_BODY_PATH" {
				continue
			}
			isSec := cv.IsSecret || config.IsSensitiveEnvKey(k)
			envScope.SetCapture(k, cv.Value, isSec)
			if isSec && cv.Value != "" {
				extraSecrets = appendUniqueSecrets(extraSecrets, cv.Value)
			}
		}
	}

	if hasMutators {
		if err := runtime.ApplyPrivilegedMutators(cfg, policy, envScope, req.Mutators); err != nil {
			return nil, err
		}
	}

	markRequestCredentialPlaceholders(cfg, envScope)
	extraSecrets = appendUniqueSecrets(extraSecrets, collectRequestLiteralSecrets(cfg)...)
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
	var connAllowedHosts string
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
		if !cfg.HasFlag("timeout") && prof.Timeout != "" {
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
			connAllowedHosts = strings.TrimSpace(prof.AllowedHosts)
			if err := config.CheckRequestPolicy(&config.Config{Method: cfg.Method, AllowedHosts: connAllowedHosts}, resolvedConn.TargetURL); err != nil {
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
				extraSecrets = append(extraSecrets, cached.AccessToken, cached.RefreshToken)
			} else if prof.Auth.RefreshOn401 &&
				(strings.EqualFold(prof.Auth.Type, "oauth2_cc") || strings.EqualFold(prof.Auth.Type, "collection_login")) {
				// Pre-authenticate on cold start when RefreshOn401 is enabled so we don't waste an unauthenticated round trip.
				refreshed, _, refErr := r.refreshConnectionSession(ctx, wsID, envName, req.UserID, policy, prof, resolver, sessKey, "", envScope, buildScrubber())
				if refErr != nil {
					return nil, scrubber.ScrubError(refErr)
				}
				cachedSess = refreshed
				initialSessionToken = refreshed.AccessToken
				extraSecrets = append(extraSecrets, refreshed.AccessToken, refreshed.RefreshToken)
			}
		}

		connHeaders, authErr := conn.BuildAuthHeaders(prof, cachedSess, envScope.Lookup)
		if authErr != nil {
			return nil, scrubber.ScrubError(authErr)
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

	markRequestCredentialPlaceholders(cfg, envScope)
	if err := envScope.InterpolateConfig(cfg); err != nil {
		return nil, scrubber.ScrubError(err)
	}
	extraSecrets = appendUniqueSecrets(extraSecrets, collectRequestLiteralSecrets(cfg)...)
	scrubber = buildScrubber()
	rtCtx.Scrubber = scrubber

	// Re-verify resolved target origin against ConnectionResolver if URL came from templates.
	hasDynamicURL := strings.Contains(rd.URL, "{{") || (req.Mutators != nil && req.Mutators.URL != nil && strings.Contains(*req.Mutators.URL, "{{"))
	if resolvedConn != nil && hasDynamicURL {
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
	if err := runtime.ValidateProfileTLS(rtCtx, cfg, connTLS); err != nil {
		return nil, scrubber.ScrubError(err)
	}
	cfg.Timeout = clampNonCLITimeout(policy, cfg.Timeout)

	maxBytes := policy.MaxBufferedBodyBytes
	if cfg.MaxBytes > 0 && (maxBytes <= 0 || int64(cfg.MaxBytes) < maxBytes) {
		maxBytes = int64(cfg.MaxBytes)
	}
	readCap := maxBytes
	if cfg.Shape || strings.TrimSpace(cfg.Extract) != "" {
		readCap = policy.MaxBufferedBodyBytes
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
			MaxBodyBytes: readCap,
			AllowedHosts: connAllowedHosts,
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
		var streamBuf bytes.Buffer
		streamScrubber := attemptScrubber.WrapStreamWriter(&streamBuf)
		execOpts.StreamCallbacks = &client.StreamCallbacks{
			OnEvent: func(ev client.StreamEvent) (bool, error) {
				emittedToken := tracker.Observe(ev)
				var scrubbedData []byte
				if len(ev.Data) > 0 {
					_, _ = streamScrubber.Write(ev.Data)
					if streamBuf.Len() > 0 {
						scrubbedData = append([]byte(nil), streamBuf.Bytes()...)
						streamBuf.Reset()
					}
				}
				if len(scrubbedData) > 0 || ev.Event != "" || ev.ID != "" {
					chunk := domain.StreamChunk{
						Type:      "event",
						Event:     ev.Event,
						ID:        ev.ID,
						ElapsedMs: ev.At.Milliseconds(),
						Data:      scrubbedData,
					}
					if err := emit(chunk); err != nil {
						return emittedToken, err
					}
				}
				return emittedToken, nil
			},
		}
		resp, execErr := client.ExecuteRequestWithOptions(ctx, attemptCfg, execOpts)
		_ = streamScrubber.Close()
		if streamBuf.Len() > 0 && execErr == nil {
			_ = emit(domain.StreamChunk{
				Type: "event",
				Data: append([]byte(nil), streamBuf.Bytes()...),
			})
			streamBuf.Reset()
		}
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
		refreshed, _, refErr := r.refreshConnectionSession(ctx, wsID, envName, req.UserID, policy, resolvedConn.Profile, resolver, sessKey, initialSessionToken, envScope, scrubber)
		if refErr != nil {
			return nil, scrubber.ScrubError(refErr)
		}
		extraSecrets = append(extraSecrets, refreshed.AccessToken, refreshed.RefreshToken)
		scrubber = buildScrubber()
		resp, usageStats, _, execErr = executeAttempt(scrubber, refreshed.AccessToken)
	}

	if execErr != nil {
		return nil, scrubber.ScrubError(execErr)
	}
	if resp == nil {
		return nil, fmt.Errorf("request returned empty response")
	}

	result, resErr := buildScrubbedRunResult(resp, usageStats, cfg, maxBytes, scrubber)
	if resErr != nil {
		return nil, scrubber.ScrubError(resErr)
	}
	if emit != nil {
		_ = emit(domain.StreamChunk{
			Type:    "summary",
			Event:   "summary",
			Summary: result,
		})
	}

	outcome := &domain.BatchStepOutcome{
		Result:      result,
		ResolvedURL: scrubber.ScrubString(config.SanitizeURL(cfg.URL)),
		Method:      cfg.Method,
	}
	if batchMode {
		nextCaptures := make(map[string]domain.CapturedVar, len(seedCaptures)+len(cfg.Capture)+2)
		for k, cv := range seedCaptures {
			nextCaptures[k] = cv
		}
		if len(cfg.Assert) > 0 {
			if aErr := output.EvaluateAssertionsWithUsage(resp, usageStats, cfg.Assert); aErr != nil {
				outcome.AssertionError = "assertion failed: " + scrubber.ScrubString(aErr.Error())
				outcome.Captures = nextCaptures
				return outcome, nil
			}
		}
		nextCaptures["HTTLI_LAST_STATUS"] = domain.CapturedVar{Value: fmt.Sprintf("%d", resp.StatusCode)}
		if len(resp.Body) > 0 && len(resp.Body) <= 32768 && json.Valid(resp.Body) {
			nextCaptures["HTTLI_LAST_JSON"] = domain.CapturedVar{Value: string(resp.Body)}
		} else {
			nextCaptures["HTTLI_LAST_JSON"] = domain.CapturedVar{Value: ""}
		}
		if len(cfg.Capture) > 0 {
			captured, cErr := output.ExtractCaptures(resp, cfg.Capture)
			if cErr != nil {
				outcome.AssertionError = "capture failed: " + scrubber.ScrubString(cErr.Error())
				outcome.Captures = nextCaptures
				return outcome, nil
			}
			for k, v := range captured {
				if adminKeys[k] {
					continue
				}
				nextCaptures[k] = domain.CapturedVar{
					Value:    v,
					IsSecret: config.IsSensitiveEnvKey(k),
				}
			}
		}
		outcome.Captures = nextCaptures
	}
	return outcome, nil
}

const maxNonCLITimeout = 2 * time.Minute

func clampNonCLITimeout(policy domain.SecurityPolicy, d time.Duration) time.Duration {
	if policy.Mode != domain.ModeServer && policy.Mode != domain.ModeMCP {
		return d
	}
	if d <= 0 {
		return 30 * time.Second
	}
	if d > maxNonCLITimeout {
		return maxNonCLITimeout
	}
	return d
}

func refreshConnectionWithLoader(
	ctx context.Context,
	pool *client.TransportPool,
	rc *conn.RefreshCoordinator,
	policy domain.SecurityPolicy,
	prof domain.ConnectionProfile,
	resolver *conn.ConnectionResolver,
	envName string,
	sessKey domain.SessionKey,
	failedToken string,
	envScope *runtime.EnvScope,
	scrubber domain.SecretScrubber,
	maxBodyBytes int64,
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
			markRequestCredentialPlaceholders(lcfg, lScope)
			var loginTLS = prof.TLS
			var loginProxy = prof.ProxyURL
			var loginResolve = prof.Resolve
			var loginAllowedHosts = strings.TrimSpace(prof.AllowedHosts)

			if resolver != nil {
				rawTarget := lcfg.URL
				if !strings.HasPrefix(strings.TrimSpace(rawTarget), "@") && strings.Contains(rawTarget, "{{") {
					if interp, iErr := lScope.Interpolate(rawTarget, lcfg.IgnoreMissingEnv); iErr == nil {
						rawTarget = interp
					}
				}
				if lConn, rErr := resolver.Resolve(rCtx, conn.ResolveInput{
					Target:      rawTarget,
					ProfileHint: lcfg.Conn,
					Env:         envName,
					Policy:      policy,
				}); rErr != nil {
					return nil, rErr
				} else if lConn != nil {
					if _, _, isAt, _ := conn.ParseConnTarget(lcfg.URL); isAt || !strings.Contains(lcfg.URL, "{{") {
						lcfg.URL = lConn.TargetURL
					}
					if lConn.Profile.TLS != nil {
						loginTLS = lConn.Profile.TLS
					}
					if lConn.Profile.ProxyURL != "" {
						loginProxy = lConn.Profile.ProxyURL
					}
					if len(lConn.Profile.Resolve) > 0 {
						loginResolve = lConn.Profile.Resolve
					}
					if strings.TrimSpace(lConn.Profile.AllowedHosts) != "" {
						loginAllowedHosts = strings.TrimSpace(lConn.Profile.AllowedHosts)
					}
				}
			}

			markRequestCredentialPlaceholders(lcfg, lScope)
			if iErr := lScope.InterpolateConfig(lcfg); iErr != nil {
				return nil, iErr
			}
			loginLiteralSecrets := collectRequestLiteralSecrets(lcfg)
			loginSecrets := appendUniqueSecrets(lScope.SecretValues(), loginLiteralSecrets...)
			loginScrubber := newCompositeScrubber(
				redact.NewScrubber(lScope, redact.WithHeuristic(false), redact.WithStaticSecrets(loginLiteralSecrets...)),
				scrubber,
			)
			lcfg.Timeout = clampNonCLITimeout(policy, lcfg.Timeout)
			lCtx := runtime.NewContext(runtime.WithPolicy(policy), runtime.WithEnv(lScope), runtime.WithScrubber(loginScrubber))
			if vErr := runtime.ValidateRuntimePolicy(lCtx, lcfg); vErr != nil {
				return nil, loginScrubber.ScrubError(vErr)
			}
			if vErr := runtime.ValidateProfileTLS(lCtx, lcfg, loginTLS); vErr != nil {
				return nil, loginScrubber.ScrubError(vErr)
			}
			capBytes := maxBodyBytes
			if capBytes <= 0 {
				capBytes = 1 << 20
			}
			lResp, execErr := client.ExecuteRequestWithOptions(rCtx, lcfg, client.ExecutionOptions{
				Policy:       policy,
				HasPolicy:    true,
				Pool:         pool,
				TLS:          loginTLS,
				ProxyURL:     loginProxy,
				Resolve:      loginResolve,
				Scrubber:     loginScrubber,
				SecretValues: loginSecrets,
				MaxBodyBytes: capBytes,
				AllowedHosts: loginAllowedHosts,
				Stderr:       io.Discard,
			})
			if execErr != nil {
				return nil, loginScrubber.ScrubError(execErr)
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
	wsID, envName, _ string,
	policy domain.SecurityPolicy,
	prof domain.ConnectionProfile,
	resolver *conn.ConnectionResolver,
	sessKey domain.SessionKey,
	failedToken string,
	envScope *runtime.EnvScope,
	scrubber domain.SecretScrubber,
) (*domain.SessionRecord, bool, error) {
	return refreshConnectionWithLoader(ctx, r.pool, r.refresh, policy, prof, resolver, envName, sessKey, failedToken, envScope, scrubber, policy.MaxBufferedBodyBytes, func(rCtx context.Context, name string) (*config.Config, error) {
		lCol, lReq := SplitCollectionRequestName(name)
		lrd, lErr := r.store.GetCollectionRequest(rCtx, wsID, lCol, lReq)
		if lErr != nil {
			return nil, lErr
		}
		return runtime.ConfigFromRequestData(*lrd)
	})
}

func isAdminOrOwnerRole(role string) bool {
	r := strings.ToLower(strings.TrimSpace(role))
	return r == domain.RoleAdmin || r == domain.RoleOwner
}

func collectRunnerReferencedKeys(ctx context.Context, store RequestStore, wsID string, rd *domain.RequestData, mutators *domain.PrivilegedMutators, resolver *conn.ConnectionResolver) map[string]struct{} {
	keys := make(map[string]struct{})
	addReq := func(r *domain.RequestData) {
		if r == nil {
			return
		}
		extractPlaceholders(r.URL, keys)
		for _, q := range r.Query {
			extractPlaceholders(q, keys)
		}
		extractPlaceholders(r.Body, keys)
		extractPlaceholders(r.BearerToken, keys)
		extractPlaceholders(r.BasicAuth, keys)
		for _, v := range r.Headers {
			extractPlaceholders(v, keys)
		}
	}
	addReq(rd)
	if mutators != nil {
		if mutators.URL != nil {
			extractPlaceholders(*mutators.URL, keys)
		}
		if mutators.Body != nil {
			extractPlaceholders(*mutators.Body, keys)
		}
		for _, v := range mutators.Headers {
			extractPlaceholders(v, keys)
		}
	}
	if resolver != nil {
		for _, sum := range resolver.Summaries() {
			if prof, ok := resolver.Get(sum.Name); ok {
				if prof.Auth != nil {
					for _, ref := range []string{prof.Auth.TokenRef, prof.Auth.BasicRef, prof.Auth.ClientIDRef, prof.Auth.ClientSecretRef} {
						if tr := strings.TrimSpace(ref); tr != "" {
							keys[tr] = struct{}{}
						}
					}
					if strings.EqualFold(strings.TrimSpace(prof.Auth.Type), "collection_login") && strings.TrimSpace(prof.Auth.LoginCollection) != "" {
						lCol, lReq := SplitCollectionRequestName(prof.Auth.LoginCollection)
						if lrd, err := store.GetCollectionRequest(ctx, wsID, lCol, lReq); err == nil {
							addReq(lrd)
						}
					}
				}
				for _, v := range prof.Headers {
					extractPlaceholders(v, keys)
				}
			}
		}
	}
	return keys
}

func (r *CollectionRunner) loadEnvScope(ctx context.Context, wsID, envName, userID string, policy domain.SecurityPolicy, referencedKeys map[string]struct{}, rejectAdminOnly bool) (*runtime.EnvScope, map[string]bool, error) {
	scope := runtime.NewEnvScope(policy)
	adminKeys := make(map[string]bool)

	// Load optional workspace defaults ("*") if present cleanly.
	if defVars, err := r.store.ListEnvVars(ctx, wsID, "*"); err == nil && len(defVars) > 0 {
		for _, v := range defVars {
			if v.AdminOnly && v.Scope == domain.ScopeShared {
				adminKeys[v.Key] = true
			}
		}
		resolvedDef, dErr := r.resolveEnvVarPlaintexts(ctx, wsID, userID, defVars, referencedKeys, rejectAdminOnly)
		if dErr != nil {
			return nil, nil, dErr
		}
		scope.LoadRecords(resolvedDef, userID)
	}

	vars, err := r.store.ListEnvVars(ctx, wsID, envName)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return scope, adminKeys, nil
		}
		return nil, nil, err
	}
	for _, v := range vars {
		if v.AdminOnly && v.Scope == domain.ScopeShared {
			adminKeys[v.Key] = true
		}
	}
	resolved, err := r.resolveEnvVarPlaintexts(ctx, wsID, userID, vars, referencedKeys, rejectAdminOnly)
	if err != nil {
		return nil, nil, err
	}
	scope.LoadRecords(resolved, userID)
	return scope, adminKeys, nil
}

func (r *CollectionRunner) resolveEnvVarPlaintexts(ctx context.Context, wsID, userID string, vars []domain.EnvVarRecord, referencedKeys map[string]struct{}, rejectAdminOnly bool) ([]domain.EnvVarRecord, error) {
	out := make([]domain.EnvVarRecord, 0, len(vars))
	for _, v := range vars {
		if v.Scope == domain.ScopeUserOverride && v.OwnerUserID != "" && v.OwnerUserID != userID {
			continue
		}
		if referencedKeys != nil {
			if _, needed := referencedKeys[v.Key]; !needed {
				continue
			}
		}
		if v.AdminOnly {
			if v.Scope != domain.ScopeShared {
				continue
			}
			if rejectAdminOnly {
				return nil, &domain.PolicyError{
					Code: "ADMIN_ONLY_SECRET_DENIED",
					Err:  fmt.Errorf("admin role required to execute request with mutators and admin_only secret %q", v.Key),
				}
			}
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

func buildScrubbedRunResult(resp *client.Response, usage *output.UsageStats, cfg *config.Config, maxBytes int64, scrubber *redact.Scrubber) (*domain.RunResult, error) {
	body := scrubber.ScrubBytes(resp.Body)
	headers := scrubber.ScrubHeaders(resp.Headers)
	truncated := resp.Truncated

	if cfg != nil {
		switch {
		case cfg.Shape:
			shaped := output.SummarizeShape(http.Header(headers), body)
			body = scrubber.ScrubBytes([]byte(shaped))
		case strings.TrimSpace(cfg.Extract) != "":
			val, err := output.ExtractValue(body, strings.TrimSpace(cfg.Extract))
			if err != nil {
				return nil, fmt.Errorf("%w: %v", domain.ErrValidation, err)
			}
			formatted, err := output.FormatExtractedValue(val)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", domain.ErrValidation, err)
			}
			body = scrubber.ScrubBytes([]byte(formatted))
		}
	}

	if maxBytes > 0 && int64(len(body)) > maxBytes {
		body = body[:maxBytes]
		truncated = true
	}
	metrics := domain.ExecutionMetrics{
		DurationMs: resp.Duration.Milliseconds(),
		ReusedConn: resp.ReusedConn,
		TTFBMs:     resp.TTFB.Milliseconds(),
		Events:     resp.EventCount,
	}
	if resp.Streamed {
		metrics.StreamMode = string(resp.StreamMode)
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
	}, nil
}

// markRequestCredentialPlaceholders scans {{VAR}} placeholders inside credential-bearing fields
// of cfg (BearerToken, BasicAuth, sensitive headers, URL password userinfo, and sensitive query params)
// and marks each referenced variable as secret on scope prior to interpolation.
func markRequestCredentialPlaceholders(cfg *config.Config, scope *runtime.EnvScope) {
	if cfg == nil || scope == nil {
		return
	}
	keys := make(map[string]struct{})
	extractPlaceholders(cfg.BearerToken, keys)
	extractPlaceholders(cfg.BasicAuth, keys)
	for k, v := range cfg.Headers {
		if redact.IsSensitiveHeader(k) || config.IsSensitiveHeader(k) {
			extractPlaceholders(v, keys)
		}
	}
	for _, val := range collectURLCredentialFields(cfg.URL) {
		extractPlaceholders(val, keys)
	}
	for _, q := range cfg.Query {
		if k, v, ok := strings.Cut(q, "="); ok && (redact.IsSensitiveParam(k) || config.IsSensitiveParam(k)) {
			extractPlaceholders(v, keys)
		}
	}
	for varName := range keys {
		scope.MarkSecret(varName)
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
		if _, pass, hasColon := strings.Cut(cfg.BasicAuth, ":"); hasColon && strings.TrimSpace(pass) != "" && !config.IsPlaceholderOnly(pass) {
			out = append(out, pass)
		}
	}
	for k, v := range cfg.Headers {
		if v != "" && (redact.IsSensitiveHeader(k) || config.IsSensitiveHeader(k)) && !config.IsPlaceholderOnly(v) {
			out = append(out, v)
			if fields := strings.Fields(v); len(fields) == 2 &&
				(strings.EqualFold(fields[0], "bearer") || strings.EqualFold(fields[0], "basic")) &&
				!config.IsPlaceholderOnly(fields[1]) {
				out = append(out, fields[1])
			}
		}
	}
	for _, val := range collectURLCredentialFields(cfg.URL) {
		if val != "" && !config.IsPlaceholderOnly(val) {
			out = append(out, val)
		}
	}
	for _, q := range cfg.Query {
		if k, v, ok := strings.Cut(q, "="); ok && v != "" && !config.IsPlaceholderOnly(v) && (redact.IsSensitiveParam(k) || config.IsSensitiveParam(k)) {
			out = append(out, v)
		}
	}
	return appendUniqueSecrets(nil, out...)
}

func collectURLCredentialFields(rawURL string) []string {
	if strings.TrimSpace(rawURL) == "" {
		return nil
	}
	var fields []string
	if u, err := url.Parse(rawURL); err == nil {
		if u.User != nil {
			if p, hasP := u.User.Password(); hasP && p != "" {
				fields = append(fields, p)
			}
		}
		for k, vals := range u.Query() {
			if redact.IsSensitiveParam(k) || config.IsSensitiveParam(k) {
				for _, val := range vals {
					if val != "" {
						fields = append(fields, val)
					}
				}
			}
		}
		return fields
	}

	// Fallback when URL contains {{VAR}} placeholders in authority/userinfo that url.Parse rejects.
	rest := rawURL
	if fragIdx := strings.IndexByte(rest, '#'); fragIdx >= 0 {
		rest = rest[:fragIdx]
	}
	basePart, rawQuery, hasQuery := strings.Cut(rest, "?")
	if schemeIdx := strings.Index(basePart, "://"); schemeIdx >= 0 {
		afterScheme := basePart[schemeIdx+3:]
		authority := afterScheme
		if slashIdx := strings.IndexByte(afterScheme, '/'); slashIdx >= 0 {
			authority = afterScheme[:slashIdx]
		}
		if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
			userinfo := authority[:atIdx]
			if _, pass, hasColon := strings.Cut(userinfo, ":"); hasColon && pass != "" {
				fields = append(fields, pass)
			}
		}
	}
	if hasQuery {
		for _, pair := range strings.Split(rawQuery, "&") {
			k, v, hasEq := strings.Cut(pair, "=")
			if !hasEq || v == "" {
				continue
			}
			if decK, err := url.QueryUnescape(k); err == nil {
				k = decK
			}
			if redact.IsSensitiveParam(k) || config.IsSensitiveParam(k) {
				if decV, err := url.QueryUnescape(v); err == nil && decV != "" {
					fields = append(fields, decV)
				} else {
					fields = append(fields, v)
				}
			}
		}
	}
	return fields
}

func appendUniqueSecrets(dst []string, items ...string) []string {
	if len(items) == 0 {
		return dst
	}
	seen := make(map[string]struct{}, len(dst)+len(items))
	out := make([]string, 0, len(dst)+len(items))
	for _, s := range dst {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range items {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

type compositeScrubber struct {
	scrubbers []domain.SecretScrubber
}

func newCompositeScrubber(scrubbers ...domain.SecretScrubber) domain.SecretScrubber {
	var active []domain.SecretScrubber
	for _, sc := range scrubbers {
		if sc != nil {
			active = append(active, sc)
		}
	}
	switch len(active) {
	case 0:
		return nil
	case 1:
		return active[0]
	default:
		return &compositeScrubber{scrubbers: active}
	}
}

func (c *compositeScrubber) ScrubString(s string) string {
	out := s
	for _, sc := range c.scrubbers {
		out = sc.ScrubString(out)
	}
	return out
}

func (c *compositeScrubber) ScrubBytes(b []byte) []byte {
	out := b
	for _, sc := range c.scrubbers {
		out = sc.ScrubBytes(out)
	}
	return out
}

func (c *compositeScrubber) ScrubError(err error) error {
	out := err
	for _, sc := range c.scrubbers {
		out = sc.ScrubError(out)
	}
	return out
}

func (c *compositeScrubber) WrapWriter(w io.Writer) io.Writer {
	out := w
	for _, sc := range c.scrubbers {
		out = sc.WrapWriter(out)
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
