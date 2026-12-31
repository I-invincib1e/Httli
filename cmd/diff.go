package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/styles"
	"github.com/I-invincib1e/httli/internal/workspace"
)

var DiffCmd = &Command{
	Use:   "diff",
	Short: "Compare two endpoints, collections, or environments",
	Long: `Compare HTTP status, latency/TTFB/TTFT deltas, stream usage, and semantic JSON or SSE differences between two requests.

Usage:
  httli diff <collection> --envs <envA>,<envB> [flags]
  httli diff <urlA|colA> <urlB|colB> [flags]

Flags:
  --envs <envA,envB>   Compare one target across two .env environments
  --fail-on-diff       Exit nonzero when status codes or bodies differ
  --stream             Stream SSE/NDJSON responses for both targets
  --usage <SPEC>       Extract token usage (openai|anthropic|ollama|gemini|.in,.out)
  -x, --extract <PATH> Compare extracted streaming tokens/fields across endpoints
  --format json        Emit structured JSON diff report
  -e, --env <NAME>     Environment name when comparing two distinct targets
  -t, --timeout <DUR>  Request timeout (default: 30s)
  --read-only          Restrict comparison to GET, HEAD, and OPTIONS`,
	RunE: func(args []string) error {
		if code := runDiffCommand(args); code != 0 {
			return runtime.NewExitError(code, nil)
		}
		return nil
	},
}

func runDiffCommand(args []string) int {
	var positionals []string
	var flagArgs []string
	var envsSpec string
	failOnDiff := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--fail-on-diff" {
			failOnDiff = true
			continue
		}
		if strings.HasPrefix(a, "--envs=") {
			envsSpec = strings.TrimPrefix(a, "--envs=")
			continue
		}
		if a == "--envs" {
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "Error: --envs requires a comma-separated pair (e.g. --envs staging,prod)\n")
				return 1
			}
			i++
			envsSpec = args[i]
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && config.IsValueFlag(a) && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positionals = append(positionals, a)
	}

	policy := app.DefaultCLISecurityPolicy(app.DefaultCLIRole())
	if strings.EqualFold(policy.Role, domain.RoleViewer) {
		fmt.Fprintln(os.Stderr, "Error: role viewer cannot execute HTTP requests")
		return 1
	}
	if !policy.AllowLocalFiles {
		if err := checkLocalFileArgsBlocked(flagArgs); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
	}

	runCfg, err := config.ParseFlagsNoEnv(flagArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing arguments: %v\n", err)
		return 1
	}
	if err := runtime.ValidateEnvName(runCfg.Env); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	baseCtx, ws, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, runCfg.Env, policy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing runtime: %v\n", err)
		return 1
	}
	pool := client.DefaultTransportPool()

	var leftSide, rightSide output.DiffSide

	if envsSpec != "" {
		envParts := strings.Split(envsSpec, ",")
		if len(envParts) != 2 || strings.TrimSpace(envParts[0]) == "" || strings.TrimSpace(envParts[1]) == "" {
			fmt.Fprintf(os.Stderr, "Error: --envs expects two environment names (e.g. --envs staging,prod)\n")
			return 1
		}
		if len(positionals) != 1 {
			fmt.Fprintf(os.Stderr, "Usage: httli diff <collection|url> --envs <envA>,<envB> [flags]\n")
			return 1
		}
		envA := strings.TrimSpace(envParts[0])
		envB := strings.TrimSpace(envParts[1])
		if err := runtime.ValidateEnvName(envA); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		if err := runtime.ValidateEnvName(envB); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}

		leftCfg, err := loadDiffTarget(baseCtx, ws, positionals[0], runCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading target: %v\n", err)
			return 1
		}
		rightCfg, err := loadDiffTarget(baseCtx, ws, positionals[0], runCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading target: %v\n", err)
			return 1
		}

		leftSide, err = executeDiffSide(baseCtx, ws, pool, envA, leftCfg, envA)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error executing %s: %v\n", envA, baseCtx.ScrubError(err))
			return 1
		}
		rightSide, err = executeDiffSide(baseCtx, ws, pool, envB, rightCfg, envB)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error executing %s: %v\n", envB, baseCtx.ScrubError(err))
			return 1
		}
	} else {
		if len(positionals) != 2 {
			fmt.Fprintf(os.Stderr, "Usage:\n  httli diff <collection|url> --envs <envA>,<envB> [flags]\n  httli diff <urlA|colA> <urlB|colB> [flags]\n")
			return 1
		}
		leftCfg, err := loadDiffTarget(baseCtx, ws, positionals[0], runCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading left target: %v\n", err)
			return 1
		}
		rightCfg, err := loadDiffTarget(baseCtx, ws, positionals[1], runCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading right target: %v\n", err)
			return 1
		}
		leftSide, err = executeDiffSide(baseCtx, ws, pool, positionals[0], leftCfg, runCfg.Env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error executing %s: %v\n", positionals[0], baseCtx.ScrubError(err))
			return 1
		}
		rightSide, err = executeDiffSide(baseCtx, ws, pool, positionals[1], rightCfg, runCfg.Env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error executing %s: %v\n", positionals[1], baseCtx.ScrubError(err))
			return 1
		}
	}

	report := output.CompareResponses(leftSide, rightSide)
	outW := baseCtx.Out()
	st := styles.NewForWriter(outW)
	if err := output.DisplayDiffTo(outW, report, st, runCfg.Format == "json"); err != nil {
		fmt.Fprintf(os.Stderr, "Error formatting diff: %v\n", err)
		return 1
	}

	if failOnDiff && !report.Equal {
		return 1
	}
	return 0
}

func loadDiffTarget(rtCtx *runtime.Context, ws *workspace.Workspace, target string, runCfg *config.Config) (*config.Config, error) {
	if config.IsLikelyURLTarget(target) || strings.HasPrefix(strings.TrimSpace(target), "@") {
		if rtCtx != nil && !rtCtx.Policy.AllowPrivilegedMutators {
			return nil, &domain.PolicyError{
				Code: "MUTATORS_DENIED",
				Err:  fmt.Errorf("role %s cannot diff ad-hoc URLs", rtCtx.Policy.Role),
			}
		}
		clone := runtime.CloneConfig(runCfg)
		clone.URL = target
		if clone.Headers == nil {
			clone.Headers = make(map[string]string)
		}
		return clone, nil
	}
	cfg, err := collections.GetRequestInWorkspace(ws, target)
	if err != nil {
		return nil, err
	}
	if err := runtime.ApplyConfigOverrides(rtCtx, cfg, runCfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func executeDiffSide(
	baseCtx *runtime.Context,
	ws *workspace.Workspace,
	pool *client.TransportPool,
	label string,
	cfg *config.Config,
	envName string,
) (output.DiffSide, error) {
	sideScope := runtime.NewEnvScope(baseCtx.Policy, runtime.WithEnvWorkDir(baseCtx.WorkDir))
	if err := sideScope.LoadDotEnv(envName); err != nil {
		return output.DiffSide{}, err
	}
	sideCtx := baseCtx.Clone()
	sideCtx.Env = sideScope
	sideCtx.Scrubber = redact.NewScrubber(sideScope, redact.WithHeuristic(false))

	outcome, err := app.ExecuteCLIRequest(context.Background(), sideCtx, cfg, app.CLIExecuteOptions{
		Workspace:     ws,
		Pool:          pool,
		ExplicitEnv:   envName,
		SuppressWrite: true,
	})
	if err != nil {
		return output.DiffSide{}, err
	}
	resp := outcome.Resp
	sc := outcome.Collector
	usageStats := outcome.Usage

	activeScrubber := domain.SecretScrubber(sideCtx.Scrubber)
	if outcome.Scrubber != nil {
		activeScrubber = outcome.Scrubber
	}

	side := output.DiffSide{
		Label:         label,
		Method:        cfg.Method,
		URL:           config.SanitizeURL(cfg.URL),
		StatusCode:    resp.StatusCode,
		StatusText:    resp.Status,
		DurationMs:    resp.Duration.Milliseconds(),
		TTFBMs:        resp.TTFB.Milliseconds(),
		Headers:       resp.Headers,
		Body:          activeScrubber.ScrubBytes(resp.Body),
		Usage:         usageStats,
		ExtractedText: activeScrubber.ScrubString(sc.ExtractedText()),
		StreamEvents:  sc.Events(),
	}
	if outcome.ResolvedConn != nil {
		side.URL = config.SanitizeURL(outcome.ResolvedConn.TargetURL)
	}
	if resp.Streamed {
		side.StreamMode = string(resp.StreamMode)
		side.Events = resp.EventCount
		if resp.HasTTFE {
			v := resp.TTFE.Milliseconds()
			side.TTFEMs = &v
		}
		if resp.HasTTFT {
			v := resp.TTFT.Milliseconds()
			side.TTFTMs = &v
		}
		if resp.StreamDiag != nil {
			side.Termination = resp.StreamDiag.Termination
		}
	}
	return side, nil
}

func init() {
	RootCmd.AddCommand(DiffCmd)
}
