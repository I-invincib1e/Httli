package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/history"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/styles"
	"github.com/I-invincib1e/httli/internal/workspace"
)

// DefaultCLIRole reads any explicit role downgrade configured via HTTLI_ROLE, defaulting to Owner for CLI.
func DefaultCLIRole() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("HTTLI_ROLE"))) {
	case domain.RoleViewer:
		return domain.RoleViewer
	case domain.RoleRunner:
		return domain.RoleRunner
	case domain.RoleEditor:
		return domain.RoleEditor
	case domain.RoleAdmin:
		return domain.RoleAdmin
	default:
		return domain.RoleOwner
	}
}

// DefaultCLISecurityPolicy builds the CLI execution SecurityPolicy derived from role.
func DefaultCLISecurityPolicy(role string) domain.SecurityPolicy {
	if role == "" {
		role = DefaultCLIRole()
	}
	privileged := role == domain.RoleOwner || role == domain.RoleAdmin || role == domain.RoleEditor
	return domain.SecurityPolicy{
		Mode:                    domain.ModeCLI,
		Role:                    role,
		AllowPrivilegedMutators: privileged,
		AllowLocalFiles:         true,
		AllowProcessEnv:         true,
		AllowInsecureTLS:        privileged,
		SSRFMode:                domain.SSRFModeOff,
	}
}

// CLIWorkDirForWorkspace determines the directory from which .env* files should be read for ws.
func CLIWorkDirForWorkspace(ws *workspace.Workspace) string {
	if ws != nil {
		if ws.Source == workspace.SourceFlag || ws.Source == workspace.SourceLocal {
			if filepath.Base(ws.Root) == ".httli" {
				return filepath.Dir(ws.Root)
			}
			return ws.Root
		}
	}
	return "."
}

// NewCLIRuntime constructs an isolated runtime.Context backed by a layered non-mutating EnvScope,
// secret scrubber, and resolved workspace without mutating process env vars.
func NewCLIRuntime(stdout, stderr io.Writer, stdin io.Reader, envName string, policy domain.SecurityPolicy) (*runtime.Context, *workspace.Workspace, error) {
	ws, err := storage.ResolveWorkspace()
	if err != nil {
		return nil, nil, err
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	if stdin == nil {
		stdin = os.Stdin
	}
	if envName == "" {
		envName = runtime.NewContext(runtime.WithPolicy(policy)).DefaultEnv()
	}

	workDir := CLIWorkDirForWorkspace(ws)
	envScope := runtime.NewEnvScope(policy, runtime.WithEnvWorkDir(workDir))
	if err := envScope.LoadDotEnv(envName); err != nil {
		return nil, nil, err
	}
	scrubber := redact.NewScrubber(envScope, redact.WithHeuristic(false))

	rtCtx := runtime.NewContext(
		runtime.WithStdout(stdout),
		runtime.WithStderr(stderr),
		runtime.WithStdin(stdin),
		runtime.WithPolicy(policy),
		runtime.WithActor(domain.Actor{UserID: "local", Role: policy.Role}),
		runtime.WithEnv(envScope),
		runtime.WithScrubber(scrubber),
		runtime.WithWorkspaceID(ws.ID),
		runtime.WithWorkDir(workDir),
	)
	return rtCtx, ws, nil
}

// CLIExecuteOptions customizes shared CLI request execution across request send, collection run,
// collection run-all, diff, and rerun.
type CLIExecuteOptions struct {
	Workspace     *workspace.Workspace
	Pool          *client.TransportPool
	SessionStore  *workspace.SessionStore
	Refresh       *conn.RefreshCoordinator
	ExplicitEnv   string
	SuppressWrite bool // skip stdout response rendering (used by diff/run-all)
}

// CLIExecutionOutcome holds the resolved response, usage stats, captured variables, and exit code.
type CLIExecutionOutcome struct {
	Resp         *client.Response
	Collector    *output.StreamCollector
	Usage        *output.UsageStats
	Captured     map[string]string
	ResolvedConn *conn.ResolvedConnection
	Scrubber     domain.SecretScrubber
	ExitCode     int
}

// ExecuteCLIRequest prepares connection profiles, interpolates templates via runtime.EnvScope,
// enforces runtime security policies, executes the HTTP request via TransportPool + netguard
// (with singleflight 401 refresh if enabled), renders output via scrubbed writers, records history,
// checks assertions, and extracts captures without mutating process env.
func ExecuteCLIRequest(ctx context.Context, rtCtx *runtime.Context, cfg *config.Config, opts CLIExecuteOptions) (*CLIExecutionOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return nil, fmt.Errorf("request config is required")
	}
	if strings.EqualFold(strings.TrimSpace(rtCtx.Policy.Role), domain.RoleViewer) {
		return nil, &domain.PolicyError{
			Code: "VIEWER_EXECUTION_DENIED",
			Err:  fmt.Errorf("role viewer is not permitted to execute HTTP requests"),
		}
	}
	ws := opts.Workspace
	if ws == nil {
		var err error
		ws, err = storage.ResolveWorkspace()
		if err != nil {
			return nil, err
		}
	}
	pool := opts.Pool
	if pool == nil {
		pool = client.DefaultTransportPool()
	}
	sessStore := opts.SessionStore
	if sessStore == nil {
		var err error
		sessStore, err = PrepareSessionStore(ws)
		if err != nil {
			sessStore = nil
		}
	}
	rc := opts.Refresh
	if rc == nil {
		var backend conn.SessionBackend
		if sessStore != nil {
			backend = &SessionBackendAdapter{Store: sessStore}
		}
		rc = conn.NewRefreshCoordinator(conn.RefreshCoordinatorOptions{
			Backend:      backend,
			SecretLookup: rtCtx.Env.Lookup,
		})
	}

	reqScope := rtCtx.Env.Clone()
	reqCtx := rtCtx.Clone()
	reqCtx.Env = reqScope

	workCfg := runtime.CloneConfig(cfg)
	markRequestCredentialPlaceholders(workCfg, reqScope)
	extraSecrets := collectRequestLiteralSecrets(workCfg)
	refreshScrubber := func() *redact.Scrubber {
		// In CLI mode, scrub exact resolved secret variants without altering non-secret upstream JSON response bodies via heuristics;
		// request displays, headers, and errors still apply full masking/heuristic redaction.
		sc := redact.NewScrubber(reqScope, redact.WithHeuristic(false), redact.WithStaticSecrets(extraSecrets...))
		reqCtx.Scrubber = sc
		return sc
	}
	scrubber := refreshScrubber()

	// Load .httli/connections.json if present.
	cf, cfErr := conn.LoadConnectionsFile(ws.ConnectionsPath())
	if cfErr != nil {
		if !os.IsNotExist(cfErr) {
			return nil, scrubber.ScrubError(cfErr)
		}
		cf = &domain.ConnectionsFile{Connections: make(map[string]domain.ConnectionProfile)}
	}
	resolver := conn.NewConnectionResolver(cf)

	// Interpolate URL template before auto-origin matching unless target uses @conn/path or --conn with empty URL.
	rawTarget := strings.TrimSpace(workCfg.URL)
	if !strings.HasPrefix(rawTarget, "@") && strings.Contains(rawTarget, "{{") {
		if interpURL, iErr := reqScope.Interpolate(rawTarget, workCfg.IgnoreMissingEnv); iErr == nil {
			rawTarget = interpURL
		}
	}

	explicitEnv := strings.TrimSpace(opts.ExplicitEnv)
	if explicitEnv == "" {
		explicitEnv = strings.TrimSpace(workCfg.Env)
	}

	profileHint := ""
	explicitConn := ""
	if workCfg.HasFlag("conn") || (workCfg.Conn != "" && rawTarget == "") {
		explicitConn = workCfg.Conn
	} else {
		profileHint = workCfg.Conn
	}

	resolvedConn, connErr := resolver.Resolve(ctx, conn.ResolveInput{
		Target:       rawTarget,
		ExplicitConn: explicitConn,
		ProfileHint:  profileHint,
		Env:          explicitEnv,
		Policy:       reqCtx.Policy,
		Stderr:       reqCtx.Err(),
	})
	if connErr != nil {
		return nil, scrubber.ScrubError(connErr)
	}

	var connTLS *domain.TLSProfile
	var connProxy string
	var connResolve map[string]string
	var sessKey domain.SessionKey
	var hasSessionKey bool
	var initialSessionToken string

	if resolvedConn != nil {
		prof := resolvedConn.Profile
		// If connection supplied a default environment and caller did not select one explicitly, load it.
		if explicitEnv == "" && resolvedConn.EffectiveEnv != "" && resolvedConn.EffectiveEnv != "default" {
			_ = reqScope.LoadDotEnv(resolvedConn.EffectiveEnv)
		}

		if _, _, isAt, _ := conn.ParseConnTarget(workCfg.URL); isAt || rawTarget == "" {
			workCfg.URL = resolvedConn.TargetURL
		} else if !strings.Contains(workCfg.URL, "{{") {
			workCfg.URL = resolvedConn.TargetURL
		}

		if prof.ReadOnly {
			workCfg.ReadOnly = true
		}
		if strings.TrimSpace(workCfg.Usage) == "" && strings.TrimSpace(prof.Usage) != "" {
			workCfg.Usage = prof.Usage
		}
		if !workCfg.HasFlag("timeout") && prof.Timeout != "" {
			if d, pErr := time.ParseDuration(prof.Timeout); pErr == nil && d > 0 {
				workCfg.Timeout = d
			}
		}
		if workCfg.IdleTimeout == 0 && prof.IdleTimeout != "" {
			if d, pErr := time.ParseDuration(prof.IdleTimeout); pErr == nil && d > 0 {
				workCfg.IdleTimeout = d
			}
		}
		if strings.TrimSpace(prof.AllowedHosts) != "" && strings.TrimSpace(workCfg.AllowedHosts) == "" {
			workCfg.AllowedHosts = prof.AllowedHosts
		}

		connTLS = prof.TLS
		connProxy = prof.ProxyURL
		connResolve = prof.Resolve

		if prof.Auth != nil {
			for _, ref := range []string{prof.Auth.TokenRef, prof.Auth.BasicRef, prof.Auth.ClientIDRef, prof.Auth.ClientSecretRef} {
				if trimmedRef := strings.TrimSpace(ref); trimmedRef != "" {
					reqScope.MarkSecret(trimmedRef)
				}
			}
		}

		envKey := explicitEnv
		if envKey == "" {
			envKey = resolvedConn.EffectiveEnv
		}
		if envKey == "" {
			envKey = "default"
		}
		uid := strings.TrimSpace(reqCtx.Actor.UserID)
		if uid == "" {
			uid = "local"
		}
		sessKey = domain.SessionKey{
			WorkspaceID:    ws.ID,
			EnvName:        envKey,
			UserID:         uid,
			ConnectionName: prof.Name,
			Origin:         resolvedConn.Origin,
		}
		hasSessionKey = true

		var cachedSess *domain.SessionRecord
		if prof.Auth != nil {
			if cached, ok := rc.GetCachedToken(ctx, sessKey); ok {
				cachedSess = cached
				initialSessionToken = cached.AccessToken
				extraSecrets = append(extraSecrets, cached.AccessToken, cached.RefreshToken)
			} else if prof.Auth.RefreshOn401 &&
				(strings.EqualFold(prof.Auth.Type, "oauth2_cc") || strings.EqualFold(prof.Auth.Type, "collection_login")) {
				refreshed, _, refErr := refreshCLISession(ctx, ws, pool, rc, reqCtx.Policy, prof, resolver, envKey, sessKey, "", reqScope, scrubber)
				if refErr != nil {
					return nil, scrubber.ScrubError(refErr)
				}
				cachedSess = refreshed
				initialSessionToken = refreshed.AccessToken
				extraSecrets = append(extraSecrets, refreshed.AccessToken, refreshed.RefreshToken)
			}
		}

		connHeaders, authErr := conn.BuildAuthHeaders(prof, cachedSess, reqScope.Lookup)
		if authErr != nil {
			return nil, scrubber.ScrubError(authErr)
		}
		if len(connHeaders) > 0 {
			if workCfg.Headers == nil {
				workCfg.Headers = make(map[string]string, len(connHeaders))
			}
			for hk, hv := range connHeaders {
				if !hasHeaderCI(workCfg.Headers, hk) {
					if strings.EqualFold(hk, "authorization") && (workCfg.BearerToken != "" || workCfg.BasicAuth != "") {
						continue
					}
					workCfg.Headers[hk] = hv
				}
			}
		}
	}

	markRequestCredentialPlaceholders(workCfg, reqScope)
	if err := reqScope.InterpolateConfig(workCfg); err != nil {
		return nil, scrubber.ScrubError(err)
	}
	if err := workCfg.ResolveQueryParams(false); err != nil {
		return nil, scrubber.ScrubError(err)
	}
	extraSecrets = appendUniqueSecrets(extraSecrets, collectRequestLiteralSecrets(workCfg)...)
	scrubber = refreshScrubber()

	if err := runtime.ValidateRuntimePolicy(reqCtx, workCfg); err != nil {
		return nil, scrubber.ScrubError(err)
	}
	if err := runtime.ValidateProfileTLS(reqCtx, workCfg, connTLS); err != nil {
		return nil, scrubber.ScrubError(err)
	}
	if err := config.CheckRequestPolicy(workCfg, workCfg.URL); err != nil {
		return nil, scrubber.ScrubError(err)
	}

	outW := reqCtx.Out()
	errW := reqCtx.Err()
	st := styles.NewForWriter(outW)
	sinks := output.Sinks{Stdout: reqCtx.Stdout, Stderr: reqCtx.Stderr, Scrubber: scrubber}

	if !opts.SuppressWrite {
		output.DisplayRequestTo(sinks, workCfg, st)
		if workCfg.DryRun {
			if !workCfg.Silent {
				fmt.Fprintln(outW, "\n[Dry Run] Request fully interpolated, no network call made.")
			}
			return &CLIExecutionOutcome{ResolvedConn: resolvedConn, ExitCode: 0}, nil
		}
	}

	runAttempt := func(attemptScrubber *redact.Scrubber, authOverride string, cb *client.StreamCallbacks) (*client.Response, bool, error) {
		attemptCfg := runtime.CloneConfig(workCfg)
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
			Policy:          reqCtx.Policy,
			HasPolicy:       true,
			Pool:            pool,
			TLS:             connTLS,
			ProxyURL:        connProxy,
			Resolve:         connResolve,
			StreamCallbacks: cb,
			Scrubber:        attemptScrubber,
			SecretValues:    append(reqScope.SecretValues(), extraSecrets...),
			MaxBodyBytes:    reqCtx.Policy.MaxBufferedBodyBytes,
			AllowedHosts:    reqCtx.EffectiveAllowedHosts(attemptCfg),
			Stderr:          errW,
			OnCrossOriginRedirect: func(_, _ *url.URL) {
				crossed.Store(true)
			},
		}
		resp, err := client.ExecuteRequestWithOptions(ctx, attemptCfg, execOpts)
		return resp, crossed.Load(), err
	}

	if opts.SuppressWrite {
		sc, cb := output.NewStreamCollector(workCfg)
		resp, crossed, err := runAttempt(scrubber, "", cb)
		if err == nil && resp != nil && resp.StatusCode == http.StatusUnauthorized &&
			!crossed && hasSessionKey && resolvedConn != nil && resolvedConn.Profile.Auth != nil && resolvedConn.Profile.Auth.RefreshOn401 {
			refreshed, _, refErr := refreshCLISession(ctx, ws, pool, rc, reqCtx.Policy, resolvedConn.Profile, resolver, explicitEnv, sessKey, initialSessionToken, reqScope, scrubber)
			if refErr != nil {
				return nil, scrubber.ScrubError(refErr)
			}
			extraSecrets = append(extraSecrets, refreshed.AccessToken, refreshed.RefreshToken)
			scrubber = refreshScrubber()
			errW = reqCtx.Err()
			sinks.Scrubber = scrubber
			sc, cb = output.NewStreamCollector(workCfg)
			resp, _, err = runAttempt(scrubber, refreshed.AccessToken, cb)
		}
		if err != nil {
			var aborted *client.StreamAbortedError
			if errors.As(err, &aborted) && aborted.Resp != nil {
				usage := sc.Finalize(aborted.Resp)
				history.RecordWithScrubber(workCfg, aborted.Resp.StatusCode, aborted.Resp.Duration.Milliseconds(), scrubber)
				return &CLIExecutionOutcome{Resp: aborted.Resp, Collector: sc, Usage: usage, ResolvedConn: resolvedConn, Scrubber: scrubber, ExitCode: 1}, scrubber.ScrubError(err)
			}
			return &CLIExecutionOutcome{Collector: sc, ResolvedConn: resolvedConn, Scrubber: scrubber, ExitCode: 1}, scrubber.ScrubError(err)
		}
		history.RecordWithScrubber(workCfg, resp.StatusCode, resp.Duration.Milliseconds(), scrubber)
		usage := sc.Finalize(resp)
		return &CLIExecutionOutcome{
			Resp:         resp,
			Collector:    sc,
			Usage:        usage,
			ResolvedConn: resolvedConn,
			Scrubber:     scrubber,
			ExitCode:     0,
		}, nil
	}

	renderer, streamCB := output.NewStreamRendererTo(workCfg, st, sinks)
	resp, crossed, err := runAttempt(scrubber, "", streamCB)
	if err == nil && resp != nil && resp.StatusCode == http.StatusUnauthorized &&
		!resp.Streamed && !crossed && hasSessionKey && resolvedConn != nil && resolvedConn.Profile.Auth != nil && resolvedConn.Profile.Auth.RefreshOn401 {
		refreshed, _, refErr := refreshCLISession(ctx, ws, pool, rc, reqCtx.Policy, resolvedConn.Profile, resolver, explicitEnv, sessKey, initialSessionToken, reqScope, scrubber)
		if refErr != nil {
			renderer.Close()
			return nil, scrubber.ScrubError(refErr)
		}
		extraSecrets = append(extraSecrets, refreshed.AccessToken, refreshed.RefreshToken)
		scrubber = refreshScrubber()
		outW = reqCtx.Out()
		errW = reqCtx.Err()
		sinks.Scrubber = scrubber
		renderer, streamCB = output.NewStreamRendererTo(workCfg, st, sinks)
		resp, _, err = runAttempt(scrubber, refreshed.AccessToken, streamCB)
	}
	if err != nil {
		var aborted *client.StreamAbortedError
		if errors.As(err, &aborted) && aborted.Resp != nil {
			history.RecordWithScrubber(workCfg, aborted.Resp.StatusCode, aborted.Resp.Duration.Milliseconds(), scrubber)
			renderer.FinishAborted(aborted.Resp, scrubber.ScrubError(aborted.Err))
		} else {
			renderer.Close()
		}
		fmt.Fprintf(errW, "Error executing request: %v\n", scrubber.ScrubError(err))
		return &CLIExecutionOutcome{ResolvedConn: resolvedConn, Scrubber: scrubber, ExitCode: 1}, nil
	}

	history.RecordWithScrubber(workCfg, resp.StatusCode, resp.Duration.Milliseconds(), scrubber)

	var usageStats *output.UsageStats
	if resp.Streamed {
		usageStats = renderer.UsageStats(resp)
		if fErr := renderer.Finish(resp); fErr != nil {
			fmt.Fprintf(errW, "Error finalizing stream output: %v\n", scrubber.ScrubError(fErr))
			return &CLIExecutionOutcome{Resp: resp, Usage: usageStats, ResolvedConn: resolvedConn, ExitCode: 1}, nil
		}
	} else {
		if ue, uErr := output.NewUsageExtractor(workCfg.Usage); uErr == nil && ue != nil {
			ue.ObserveJSON(resp.Body)
			usageStats = ue.Finalize(resp)
		}
		if workCfg.Diag && !workCfg.Verbose && workCfg.Format != "json" && workCfg.Extract == "" && !workCfg.Quiet && !workCfg.Silent {
			if workCfg.OutputFile != "" {
				if _, statErr := os.Stat(filepath.Dir(workCfg.OutputFile)); statErr != nil {
					fmt.Fprintf(errW, "Error saving file: %v\n", statErr)
					return &CLIExecutionOutcome{Resp: resp, Usage: usageStats, ResolvedConn: resolvedConn, ExitCode: 1}, nil
				}
				if wErr := workspace.WriteOutputFile(workCfg.OutputFile, resp.Body); wErr != nil {
					fmt.Fprintf(errW, "Error saving file: %v\n", wErr)
					return &CLIExecutionOutcome{Resp: resp, Usage: usageStats, ResolvedConn: resolvedConn, ExitCode: 1}, nil
				}
			}
			output.DisplayDiagnosticsReport(outW, workCfg, resp, usageStats, nil, st)
		} else {
			if dErr := output.DisplayResponseTo(sinks, workCfg, resp, st); dErr != nil {
				fmt.Fprintf(errW, "Error displaying response: %v\n", scrubber.ScrubError(dErr))
				return &CLIExecutionOutcome{Resp: resp, Usage: usageStats, ResolvedConn: resolvedConn, ExitCode: 1}, nil
			}
			if workCfg.Diag && workCfg.Format != "json" && !workCfg.Silent && !workCfg.StatusOnly && !(workCfg.Raw && workCfg.Extract == "") {
				targetW := errW
				if workCfg.Extract == "" {
					targetW = outW
				}
				output.DisplayDiagnosticsReport(targetW, workCfg, resp, usageStats, nil, st)
			}
		}
	}

	if len(workCfg.Assert) > 0 {
		if aErr := output.EvaluateAssertionsWithUsage(resp, usageStats, workCfg.Assert); aErr != nil {
			fmt.Fprintf(errW, "Assertion failed: %v\n", scrubber.ScrubError(aErr))
			return &CLIExecutionOutcome{Resp: resp, Usage: usageStats, ResolvedConn: resolvedConn, ExitCode: 1}, nil
		}
	}

	var captured map[string]string
	if len(workCfg.Capture) > 0 {
		var cErr error
		captured, cErr = output.ExtractCaptures(resp, workCfg.Capture)
		if cErr != nil {
			fmt.Fprintf(errW, "Error capturing variable: %v\n", scrubber.ScrubError(cErr))
			return &CLIExecutionOutcome{Resp: resp, Usage: usageStats, ResolvedConn: resolvedConn, ExitCode: 1}, nil
		}
		for k, v := range captured {
			rtCtx.Env.SetCapture(k, v, config.IsSensitiveEnvKey(k))
			if workCfg.Verbose && !workCfg.Silent {
				fmt.Fprintf(errW, "Captured variable: %s\n", k)
			}
		}
	}

	exitCode := 0
	if workCfg.Fail && resp.StatusCode >= 400 {
		exitCode = 22
	}
	if resp != nil && resp.Streamed && resp.StreamDiag != nil && resp.StreamDiag.ErrorEvents > 0 {
		if !workCfg.Silent && !workCfg.Diag && workCfg.Format != "json" && !workCfg.StatusOnly {
			fmt.Fprintf(errW, "Stream error (%d error event(s)): %s\n", resp.StreamDiag.ErrorEvents, scrubber.ScrubString(resp.StreamDiag.LastError))
		}
		exitCode = 1
	}
	return &CLIExecutionOutcome{
		Resp:         resp,
		Usage:        usageStats,
		Captured:     captured,
		ResolvedConn: resolvedConn,
		Scrubber:     scrubber,
		ExitCode:     exitCode,
	}, nil
}

func refreshCLISession(
	ctx context.Context,
	ws *workspace.Workspace,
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
) (*domain.SessionRecord, bool, error) {
	return refreshConnectionWithLoader(ctx, pool, rc, policy, prof, resolver, envName, sessKey, failedToken, envScope, scrubber, policy.MaxBufferedBodyBytes, func(_ context.Context, name string) (*config.Config, error) {
		return collections.GetRequestInWorkspace(ws, name)
	})
}
