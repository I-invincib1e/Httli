package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/history"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/styles"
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
  httli col run-all --fail-fast  # stop on first error and exit nonzero`,
	Run: func(args []string) {
		os.Exit(runCollectionAll(args))
	},
}

func runCollectionAll(args []string) int {
	prefix, flagArgs := config.SplitPositionalAndFlags(args)

	// Parse the rest of flags
	runCfg, err := config.ParseFlags(flagArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	allNames, err := collections.ListAllNames()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	if len(allNames) == 0 {
		if !runCfg.Silent {
			fmt.Println("No collections found to run.")
		}
		return 0
	}

	// Filter by prefix
	var targets []string
	for _, name := range allNames {
		if prefix == "" || strings.HasPrefix(name, prefix) {
			targets = append(targets, name)
		}
	}

	if len(targets) == 0 {
		if !runCfg.Silent {
			fmt.Printf("No collections found matching prefix '%s'\n", prefix)
		}
		return 0
	}

	targets, err = collections.ResolveExecutionOrder(targets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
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

	st := styles.New()
	if !runCfg.Silent && runCfg.Format != "json" {
		fmt.Printf("Running %d requests...\n\n", len(targets))
	}

	// Use a private per-run temporary directory (0700) instead of a shared /tmp file.
	runTmpDir, err := os.MkdirTemp("", "httli-run-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating temporary directory: %v\n", err)
		return 1
	}
	var capturedKeys []string
	defer os.RemoveAll(runTmpDir)
	defer func() {
		os.Unsetenv("HTTLI_LAST_STATUS")
		os.Unsetenv("HTTLI_LAST_BODY_PATH")
		os.Unsetenv("HTTLI_LAST_JSON")
		for _, k := range capturedKeys {
			os.Unsetenv(k)
		}
	}()

	tmpBodyPath := filepath.Join(runTmpDir, "last_body.json")
	stoppedOnFailure := false
	hasAssertionFailure := false

	for i, name := range targets {
		if !runCfg.Silent && runCfg.Format != "json" {
			fmt.Printf("[%d/%d] %s...\n", i+1, len(targets), name)
		}

		cfg, err := collections.GetRequest(name)
		if err != nil {
			res := runResult{Name: name, Error: err.Error()}
			results = append(results, res)
			if runCfg.FailFast {
				stoppedOnFailure = true
				break
			}
			continue
		}

		// Merge overriding configs
		cfg.ApplyOverrides(runCfg)

		// Interpolate AFTER env has been updated by previous runs!
		if err := cfg.InterpolateAll(); err != nil {
			res := runResult{Name: name, Error: err.Error()}
			results = append(results, res)
			if runCfg.FailFast {
				stoppedOnFailure = true
				break
			}
			continue
		}

		// Remove previous step's temp body only after the next step has interpolated
		os.Remove(tmpBodyPath)

		resp, _, usageStats, err := output.ExecuteRequestCollected(context.Background(), cfg)
		if err != nil {
			res := runResult{Name: name, Method: cfg.Method, URL: cfg.URL, Error: err.Error()}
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
				history.Record(cfg, resp.StatusCode, res.DurationMs)
			}
			results = append(results, res)
			if runCfg.FailFast {
				stoppedOnFailure = true
				break
			}
			continue
		}

		duration := resp.Duration.Milliseconds()
		history.Record(cfg, resp.StatusCode, duration)

		res := runResult{
			Name:       name,
			Method:     cfg.Method,
			URL:        cfg.URL,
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
				res.Error = "assertion failed: " + aErr.Error()
				results = append(results, res)
				if runCfg.FailFast {
					stoppedOnFailure = true
					if !runCfg.Silent && runCfg.Format != "json" {
						fmt.Printf("  -> Stopped due to --fail-fast (%s)\n", res.Error)
					}
					break
				}
				continue
			}
		}

		// --- Setup Chaining Env Vars ---
		os.Setenv("HTTLI_LAST_STATUS", fmt.Sprintf("%d", resp.StatusCode))

		// Always write to private per-run temp file (0600)
		if err := os.WriteFile(tmpBodyPath, resp.Body, 0600); err == nil {
			os.Setenv("HTTLI_LAST_BODY_PATH", tmpBodyPath)
		}

		// If JSON and small (<32KB), expose directly in HTTLI_LAST_JSON
		if len(resp.Body) > 0 && len(resp.Body) <= 32768 {
			if json.Valid(resp.Body) {
				os.Setenv("HTTLI_LAST_JSON", string(resp.Body))
			} else {
				os.Unsetenv("HTTLI_LAST_JSON")
			}
		} else {
			os.Unsetenv("HTTLI_LAST_JSON")
		}

		if runCfg.FailFast && resp.StatusCode >= 400 {
			results = append(results, res)
			stoppedOnFailure = true
			if !runCfg.Silent && runCfg.Format != "json" {
				fmt.Printf("  -> Stopped due to --fail-fast (HTTP %d)\n", resp.StatusCode)
			}
			break
		}

		if len(cfg.Capture) > 0 {
			captured, cErr := output.ExtractCaptures(resp, cfg.Capture)
			if cErr != nil {
				res.Error = "capture failed: " + cErr.Error()
				results = append(results, res)
				if runCfg.FailFast {
					stoppedOnFailure = true
					if !runCfg.Silent && runCfg.Format != "json" {
						fmt.Printf("  -> Stopped due to --fail-fast (%s)\n", res.Error)
					}
					break
				}
				continue
			}
			for k, v := range captured {
				os.Setenv(k, v)
				capturedKeys = append(capturedKeys, k)
			}
		}

		results = append(results, res)
	}

	// Print Summary
	if !runCfg.Silent {
		if runCfg.Format == "json" {
			data, _ := json.MarshalIndent(results, "", "  ")
			fmt.Println(string(data))
		} else {
			var successful, failed int
			var totalTime int64

			fmt.Println("\nRun Summary:")
			fmt.Println("------------------------------------------------")
			for _, r := range results {
				totalTime += r.DurationMs
				if r.Error != "" {
					failed++
					fmt.Printf("%s\t%s\tERROR: %s\n", st.Error.Render("FAIL"), r.Name, r.Error)
					continue
				}

				statusLabel := st.Success.Render(fmt.Sprintf("%d", r.StatusCode))
				if r.StatusCode >= 400 {
					failed++
					statusLabel = st.Error.Render(fmt.Sprintf("%d", r.StatusCode))
				} else {
					successful++
				}
				fmt.Printf("%s\t%s\t%dms\n", statusLabel, r.Name, r.DurationMs)
			}
			fmt.Println("------------------------------------------------")
			fmt.Printf("Summary:\n")
			fmt.Printf("  Total:   %d\n", len(results))
			fmt.Printf("  Success: %s\n", st.Success.Render(fmt.Sprintf("%d", successful)))
			if failed > 0 {
				fmt.Printf("  Failed:  %s\n", st.Error.Render(fmt.Sprintf("%d", failed)))
			} else {
				fmt.Printf("  Failed:  %d\n", failed)
			}
			fmt.Printf("  Time:    %dms\n", totalTime)
		}
	}

	// Apply final failure state: explicit assertions always fail nonzero, --fail-fast exits nonzero when
	// stopped on a failure, and --fail exits nonzero if any request failed.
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
