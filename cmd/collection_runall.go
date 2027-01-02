package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/styles"
	"github.com/I-invincib1e/httli/internal/workspace"
)

var CollectionRunAllCmd = &Command{
	Use:   "run-all",
	Short: "Run multiple saved requests sequentially",
	Long: `Run all saved requests matching an optional prefix (e.g. 'auth/').

Ordering contract:
  1. Requests with explicit --order <N> (or "order" in collections.json) run first in
     ascending numeric order (ties broken alphabetically by name), followed by
     unordered requests sorted alphabetically by name.
  2. Within a batch, --capture producers automatically run before requests whose
     {{VAR}} placeholders depend on them.

Supports passing state between requests via --capture, HTTLI_LAST_STATUS,
HTTLI_LAST_BODY_PATH, and HTTLI_LAST_JSON.

Examples:
  httli col run-all              # runs everything in resolved order
  httli col run-all auth         # runs auth/*
  httli col run-all --fail-fast  # stop on first error and exit nonzero
  httli col run-all --report-junit report.xml  # write JUnit XML report
  httli col run-all --remote -e prod --fail-fast  # run remotely via httli serve`,
	RunE: func(args []string) error {
		if code := runCollectionAll(args); code != 0 {
			return runtime.NewExitError(code, nil)
		}
		return nil
	},
}

func writeJUnitReportFile(path string, cases []output.JUnitCase) error {
	var buf strings.Builder
	if err := output.WriteJUnitReport(&buf, "httli run-all", cases); err != nil {
		return err
	}
	target, err := junitReportTarget(path)
	if err != nil {
		return err
	}
	return workspace.WriteOutputFile(target, []byte(buf.String()))
}

// Follow final-component links even when the report has yet to be created.
func junitReportTarget(path string) (string, error) {
	const maxLinks = 40
	for links := 0; ; links++ {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode().IsRegular() {
			return path, nil
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return "", fmt.Errorf("JUnit report path %q is not a regular file", path)
		}
		if links >= maxLinks {
			return "", fmt.Errorf("too many symbolic links resolving JUnit report %q", path)
		}
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			dir, _ := filepath.Split(path)
			target = dir + target
		}
		path = target
	}
}

func scrubOutcome(rtCtx *runtime.Context, outcome *app.CLIExecutionOutcome, s string) string {
	if outcome != nil && outcome.Scrubber != nil {
		s = outcome.Scrubber.ScrubString(s)
	}
	return rtCtx.ScrubString(s)
}

func runCollectionAll(args []string) int {
	remoteOpts, remArgs, rErr := extractRemoteFlags(args)
	if rErr != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", rErr)
		return 1
	}
	prefix, flagArgs := config.SplitPositionalAndFlags(remArgs)

	policy := app.DefaultCLISecurityPolicy(app.DefaultCLIRole())
	if strings.EqualFold(policy.Role, domain.RoleViewer) && !remoteOpts.Remote {
		fmt.Fprintln(os.Stderr, "Error: role viewer cannot execute HTTP requests")
		return 1
	}
	if !policy.AllowLocalFiles && !remoteOpts.Remote {
		if err := checkLocalFileArgsBlocked(flagArgs); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
	}

	runCfg, err := config.ParseCollectionRunFlags(flagArgs, remoteOpts.Remote)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	if err := runtime.ValidateEnvName(runCfg.Env); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	if runCfg.ReportJUnit != "" && (strings.EqualFold(policy.Role, domain.RoleRunner) || strings.EqualFold(policy.Role, domain.RoleViewer) || !policy.AllowLocalFiles) {
		fmt.Fprintln(os.Stderr, "Error: --report-junit is blocked for runner/viewer roles (local file write)")
		return 1
	}
	if remoteOpts.Remote && runCfg.ReportJUnit != "" {
		fmt.Fprintln(os.Stderr, "Error: --report-junit is not supported with --remote")
		return 1
	}
	if remoteOpts.Remote {
		if err := runRemoteCollectionAll(prefix, runCfg, remoteOpts); err != nil {
			var exitErr *runtime.ExitError
			if errors.As(err, &exitErr) {
				if exitErr.Err != nil {
					fmt.Fprintf(os.Stderr, "Error: %v\n", exitErr.Err)
				}
				return exitErr.Code
			}
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		return 0
	}

	rtCtx, ws, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, runCfg.Env, policy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	outW := rtCtx.Out()
	errW := rtCtx.Err()

	if ws.Source == workspace.SourceFlag {
		if info, err := os.Stat(ws.Root); err != nil || !info.IsDir() {
			fmt.Fprintf(errW, "Error: workspace %q does not exist\n", ws.Root)
			return 1
		}
	}

	allNames, err := collections.ListAllNamesInWorkspace(ws)
	// A fresh workspace has no collection store yet. Still replace a stale CI report.
	missingStore := runCfg.ReportJUnit != "" && errors.Is(err, os.ErrNotExist)
	if err != nil && !missingStore {
		fmt.Fprintf(errW, "Error: %v\n", err)
		return 1
	}

	// Filter by prefix
	var targets []string
	for _, name := range allNames {
		if prefix == "" || strings.HasPrefix(name, prefix) {
			targets = append(targets, name)
		}
	}

	if len(targets) == 0 {
		if runCfg.ReportJUnit != "" {
			if err := writeJUnitReportFile(runCfg.ReportJUnit, nil); err != nil {
				fmt.Fprintf(errW, "Error writing JUnit report: %v\n", err)
				return 1
			}
		}
		if !runCfg.Silent {
			if len(allNames) == 0 {
				fmt.Fprintln(outW, "No collections found to run.")
			} else {
				fmt.Fprintf(outW, "No collections found matching prefix '%s'\n", prefix)
			}
		}
		return 0
	}

	targets, err = collections.ResolveExecutionOrderInWorkspace(ws, targets)
	if err != nil {
		fmt.Fprintf(errW, "Error: %v\n", err)
		return 1
	}

	type runResult struct {
		Name        string             `json:"name"`
		Method      string             `json:"method"`
		URL         string             `json:"url"`
		StatusCode  int                `json:"status_code"`
		DurationMs  int64              `json:"duration_ms"`
		StreamMode  string             `json:"stream_mode,omitempty"`
		TTFEMs      *int64             `json:"ttfe_ms,omitempty"`
		TTFTMs      *int64             `json:"ttft_ms,omitempty"`
		Events      int                `json:"events,omitempty"`
		Termination string             `json:"termination,omitempty"`
		Usage       *output.UsageStats `json:"usage,omitempty"`
		Error       string             `json:"error,omitempty"`
	}
	var results []runResult

	st := styles.NewForWriter(outW)
	if !runCfg.Silent && runCfg.Format != "json" {
		fmt.Fprintf(outW, "Running %d requests...\n\n", len(targets))
	}

	// Private per-run temporary directory (0700) for HTTLI_LAST_BODY_PATH; state stays isolated in rtCtx.Env (never os.Setenv).
	runTmpDir, err := os.MkdirTemp("", "httli-run-*")
	if err != nil {
		fmt.Fprintf(errW, "Error creating temporary directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(runTmpDir)

	pool := client.DefaultTransportPool()
	sessStore, _ := app.PrepareSessionStore(ws)
	var backend conn.SessionBackend
	if sessStore != nil {
		backend = &app.SessionBackendAdapter{Store: sessStore}
	}
	rc := conn.NewRefreshCoordinator(conn.RefreshCoordinatorOptions{
		Backend:      backend,
		SecretLookup: rtCtx.Env.Lookup,
	})

	tmpBodyPath := filepath.Join(runTmpDir, "last_body.json")
	stoppedOnFailure := false
	hasAssertionFailure := false

	for i, name := range targets {
		if !runCfg.Silent && runCfg.Format != "json" {
			fmt.Fprintf(outW, "[%d/%d] %s...\n", i+1, len(targets), name)
		}

		cfg, err := collections.GetRequestInWorkspace(ws, name)
		if err != nil {
			res := runResult{Name: name, Error: rtCtx.ScrubString(err.Error())}
			results = append(results, res)
			if runCfg.FailFast {
				stoppedOnFailure = true
				break
			}
			continue
		}

		if err := runtime.ApplyConfigOverrides(rtCtx, cfg, runCfg); err != nil {
			res := runResult{Name: name, Method: cfg.Method, URL: config.SanitizeURL(cfg.URL), Error: rtCtx.ScrubString(err.Error())}
			results = append(results, res)
			if runCfg.FailFast {
				stoppedOnFailure = true
				break
			}
			continue
		}

		// Capture prior step's HTTLI_LAST_BODY_PATH only up through this step's interpolation, then clear before execution.
		outcome, execErr := app.ExecuteCLIRequest(context.Background(), rtCtx, cfg, app.CLIExecuteOptions{
			Workspace:     ws,
			Pool:          pool,
			SessionStore:  sessStore,
			Refresh:       rc,
			ExplicitEnv:   runCfg.Env,
			SuppressWrite: true,
		})
		_ = os.Remove(tmpBodyPath)

		var resp *client.Response
		var usageStats *output.UsageStats
		if outcome != nil {
			resp = outcome.Resp
			usageStats = outcome.Usage
		}

		if execErr != nil {
			targetURL := config.SanitizeURL(cfg.URL)
			if outcome != nil && outcome.ResolvedConn != nil {
				targetURL = config.SanitizeURL(outcome.ResolvedConn.TargetURL)
			}
			res := runResult{Name: name, Method: cfg.Method, URL: targetURL, Error: scrubOutcome(rtCtx, outcome, execErr.Error())}
			if resp != nil {
				res.StatusCode = resp.StatusCode
				res.DurationMs = resp.Duration.Milliseconds()
				if resp.Streamed {
					res.StreamMode = string(resp.StreamMode)
					res.Events = resp.EventCount
					if resp.StreamDiag != nil {
						res.Termination = resp.StreamDiag.Termination
					}
					res.Usage = usageStats
				}
			}
			results = append(results, res)
			if runCfg.FailFast {
				stoppedOnFailure = true
				break
			}
			continue
		}

		duration := resp.Duration.Milliseconds()
		targetURL := config.SanitizeURL(cfg.URL)
		if outcome != nil && outcome.ResolvedConn != nil {
			targetURL = config.SanitizeURL(outcome.ResolvedConn.TargetURL)
		}

		res := runResult{
			Name:       name,
			Method:     cfg.Method,
			URL:        targetURL,
			StatusCode: resp.StatusCode,
			DurationMs: duration,
		}
		if resp.Streamed {
			res.StreamMode = string(resp.StreamMode)
			res.Events = resp.EventCount
			res.Usage = usageStats
			if resp.HasTTFE {
				v := resp.TTFE.Milliseconds()
				res.TTFEMs = &v
			}
			if resp.HasTTFT {
				v := resp.TTFT.Milliseconds()
				res.TTFTMs = &v
			}
			if resp.StreamDiag != nil {
				res.Termination = resp.StreamDiag.Termination
			}
		}

		if len(cfg.Assert) > 0 {
			if aErr := output.EvaluateAssertionsWithUsage(resp, usageStats, cfg.Assert); aErr != nil {
				hasAssertionFailure = true
				res.Error = "assertion failed: " + scrubOutcome(rtCtx, outcome, aErr.Error())
				results = append(results, res)
				if runCfg.FailFast {
					stoppedOnFailure = true
					if !runCfg.Silent && runCfg.Format != "json" {
						fmt.Fprintf(outW, "  -> Stopped due to --fail-fast (%s)\n", res.Error)
					}
					break
				}
				continue
			}
		}
		if resp.Streamed && resp.StreamDiag != nil && resp.StreamDiag.ErrorEvents > 0 {
			hasAssertionFailure = true
			message := scrubOutcome(rtCtx, outcome, resp.StreamDiag.LastError)
			res.Error = fmt.Sprintf("stream error (%d error event(s)): %s", resp.StreamDiag.ErrorEvents, output.DiagnosticText(message))
			results = append(results, res)
			if runCfg.FailFast {
				stoppedOnFailure = true
				if !runCfg.Silent && runCfg.Format != "json" {
					fmt.Fprintf(outW, "  -> Stopped due to --fail-fast (%s)\n", res.Error)
				}
				break
			}
			continue
		}

		// --- Setup Scoped Chaining Vars (without os.Setenv) ---
		rtCtx.Env.SetCapture("HTTLI_LAST_STATUS", fmt.Sprintf("%d", resp.StatusCode), false)
		if wErr := workspace.AtomicWriteFileUnlocked(tmpBodyPath, resp.Body); wErr == nil {
			rtCtx.Env.SetCapture("HTTLI_LAST_BODY_PATH", tmpBodyPath, false)
		}
		if len(resp.Body) > 0 && len(resp.Body) <= 32768 && json.Valid(resp.Body) {
			rtCtx.Env.SetCapture("HTTLI_LAST_JSON", string(resp.Body), false)
		} else {
			rtCtx.Env.SetCapture("HTTLI_LAST_JSON", "", false)
		}

		if runCfg.FailFast && resp.StatusCode >= 400 {
			results = append(results, res)
			stoppedOnFailure = true
			if !runCfg.Silent && runCfg.Format != "json" {
				fmt.Fprintf(outW, "  -> Stopped due to --fail-fast (HTTP %d)\n", resp.StatusCode)
			}
			break
		}

		if len(cfg.Capture) > 0 {
			captured, cErr := output.ExtractCaptures(resp, cfg.Capture)
			if cErr != nil {
				res.Error = "capture failed: " + scrubOutcome(rtCtx, outcome, cErr.Error())
				results = append(results, res)
				if runCfg.FailFast {
					stoppedOnFailure = true
					if !runCfg.Silent && runCfg.Format != "json" {
						fmt.Fprintf(outW, "  -> Stopped due to --fail-fast (%s)\n", res.Error)
					}
					break
				}
				continue
			}
			for k, v := range captured {
				rtCtx.Env.SetCapture(k, v, config.IsSensitiveEnvKey(k))
			}
		}

		results = append(results, res)
	}

	if runCfg.ReportJUnit != "" {
		cases := make([]output.JUnitCase, 0, len(results))
		for _, r := range results {
			cases = append(cases, output.JUnitCase{
				Name: r.Name, Classname: "httli run-all",
				DurationMs: r.DurationMs, StatusCode: r.StatusCode, Error: r.Error,
			})
		}
		if err := writeJUnitReportFile(runCfg.ReportJUnit, cases); err != nil {
			fmt.Fprintf(errW, "Error writing JUnit report: %v\n", err)
			return 1
		}
	}

	// Print Summary
	if !runCfg.Silent {
		if runCfg.Format == "json" {
			data, _ := json.MarshalIndent(results, "", "  ")
			fmt.Fprintln(outW, string(data))
		} else {
			var successful, failed int
			var totalTime int64

			fmt.Fprintln(outW, "\nRun Summary:")
			fmt.Fprintln(outW, "------------------------------------------------")
			for _, r := range results {
				totalTime += r.DurationMs
				if r.Error != "" {
					failed++
					fmt.Fprintf(outW, "%s\t%s\tERROR: %s\n", st.Error.Render("FAIL"), r.Name, r.Error)
					continue
				}

				statusLabel := st.Success.Render(fmt.Sprintf("%d", r.StatusCode))
				if r.StatusCode >= 400 {
					failed++
					statusLabel = st.Error.Render(fmt.Sprintf("%d", r.StatusCode))
				} else {
					successful++
				}
				fmt.Fprintf(outW, "%s\t%s\t%dms\n", statusLabel, r.Name, r.DurationMs)
			}
			fmt.Fprintln(outW, "------------------------------------------------")
			fmt.Fprintln(outW, "Summary:")
			fmt.Fprintf(outW, "  Total:   %d\n", len(results))
			fmt.Fprintf(outW, "  Success: %s\n", st.Success.Render(fmt.Sprintf("%d", successful)))
			if failed > 0 {
				fmt.Fprintf(outW, "  Failed:  %s\n", st.Error.Render(fmt.Sprintf("%d", failed)))
			} else {
				fmt.Fprintf(outW, "  Failed:  %d\n", failed)
			}
			fmt.Fprintf(outW, "  Time:    %dms\n", totalTime)
		}
	}

	if hasAssertionFailure || runCfg.Fail || (runCfg.FailFast && stoppedOnFailure) {
		hasHTTPErr := false
		hasReqErr := false
		for _, r := range results {
			if r.Error != "" {
				hasReqErr = true
			} else if r.StatusCode >= 400 {
				hasHTTPErr = true
			}
		}
		if hasHTTPErr && !hasAssertionFailure {
			return 22
		}
		if hasReqErr || hasAssertionFailure {
			return 1
		}
	}

	return 0
}
