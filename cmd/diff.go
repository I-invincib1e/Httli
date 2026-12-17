package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/history"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/styles"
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
	Run: func(args []string) {
		os.Exit(runDiffCommand(args))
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

	runCfg, err := config.ParseFlagsNoEnv(flagArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing arguments: %v\n", err)
		return 1
	}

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

		leftCfg, err := loadDiffTarget(positionals[0], runCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading target: %v\n", err)
			return 1
		}
		rightCfg, err := loadDiffTarget(positionals[0], runCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading target: %v\n", err)
			return 1
		}

		leftSide, err = executeDiffSide(envA, leftCfg, envA)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error executing %s: %v\n", envA, err)
			return 1
		}
		rightSide, err = executeDiffSide(envB, rightCfg, envB)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error executing %s: %v\n", envB, err)
			return 1
		}
	} else {
		if len(positionals) != 2 {
			fmt.Fprintf(os.Stderr, "Usage:\n  httli diff <collection|url> --envs <envA>,<envB> [flags]\n  httli diff <urlA|colA> <urlB|colB> [flags]\n")
			return 1
		}
		leftCfg, err := loadDiffTarget(positionals[0], runCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading left target: %v\n", err)
			return 1
		}
		rightCfg, err := loadDiffTarget(positionals[1], runCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading right target: %v\n", err)
			return 1
		}
		leftSide, err = executeDiffSide(positionals[0], leftCfg, runCfg.Env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error executing %s: %v\n", positionals[0], err)
			return 1
		}
		rightSide, err = executeDiffSide(positionals[1], rightCfg, runCfg.Env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error executing %s: %v\n", positionals[1], err)
			return 1
		}
	}

	report := output.CompareResponses(leftSide, rightSide)
	st := styles.New()
	if err := output.DisplayDiff(report, st, runCfg.Format == "json"); err != nil {
		fmt.Fprintf(os.Stderr, "Error formatting diff: %v\n", err)
		return 1
	}

	if failOnDiff && !report.Equal {
		return 1
	}
	return 0
}

func loadDiffTarget(target string, runCfg *config.Config) (*config.Config, error) {
	if config.IsLikelyURLTarget(target) {
		clone := *runCfg
		clone.URL = target
		clone.Headers = make(map[string]string, len(runCfg.Headers))
		for k, v := range runCfg.Headers {
			clone.Headers[k] = v
		}
		return &clone, nil
	}
	cfg, err := collections.GetRequest(target)
	if err != nil {
		return nil, err
	}
	cfg.ApplyOverrides(runCfg)
	return cfg, nil
}

func executeDiffSide(label string, cfg *config.Config, envName string) (output.DiffSide, error) {
	envMap := config.BuildEnvMap(envName)
	lookup := func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	}
	if err := cfg.InterpolateAllWithLookup(lookup); err != nil {
		return output.DiffSide{}, err
	}
	if err := config.CheckRequestPolicy(cfg, cfg.URL); err != nil {
		return output.DiffSide{}, err
	}
	resp, sc, usageStats, err := output.ExecuteRequestCollected(context.Background(), cfg)
	if err != nil {
		return output.DiffSide{}, err
	}
	history.Record(cfg, resp.StatusCode, resp.Duration.Milliseconds())
	side := output.DiffSide{
		Label:         label,
		Method:        cfg.Method,
		URL:           cfg.URL,
		StatusCode:    resp.StatusCode,
		StatusText:    resp.Status,
		DurationMs:    resp.Duration.Milliseconds(),
		TTFBMs:        resp.TTFB.Milliseconds(),
		Headers:       resp.Headers,
		Body:          resp.Body,
		Usage:         usageStats,
		ExtractedText: sc.ExtractedText(),
		StreamEvents:  sc.Events(),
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
