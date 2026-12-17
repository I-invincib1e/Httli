package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/history"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/styles"
)

var RequestCmd = &Command{
	Use:              "request",
	Short:            "Make HTTP requests directly",
	Long:             "Send one-time HTTP requests to any URL with full flag support.",
	ShowRequestFlags: true,
}

var RequestSendCmd = &Command{
	Use:              "send",
	Short:            "Send a new raw request",
	ShowRequestFlags: true,
	Run: func(args []string) {
		parseArgs := args
		if pos, flagArgs := config.SplitPositionalAndFlags(args); pos != "" &&
			(strings.Contains(pos, "://") || strings.HasPrefix(pos, "localhost")) {
			parseArgs = append([]string{"-u", pos}, flagArgs...)
		}

		cfg, err := config.ParseFlags(parseArgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing arguments: %v\n", err)
			os.Exit(1)
		}
		if err := cfg.Validate(); err != nil {
			fmt.Fprintf(os.Stderr, "Error validating arguments: %v\n", err)
			os.Exit(1)
		}

		os.Exit(executeAndRender(cfg))
	},
}

func executeAndRender(cfg *config.Config) int {
	if err := cfg.InterpolateAll(); err != nil {
		fmt.Fprintf(os.Stderr, "Error interpolating: %v\n", err)
		return 1
	}

	if err := config.CheckRequestPolicy(cfg, cfg.URL); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	st := styles.New()

	if cfg.Verbose {
		fmt.Fprintf(os.Stderr, "Loaded env file(s) internally.\n")
	}

	output.DisplayRequest(cfg, st)

	if cfg.DryRun {
		fmt.Println("\n[Dry Run] Request fully interpolated, no network call made.")
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	renderer, streamCB := output.NewStreamRenderer(cfg, st)
	resp, err := client.ExecuteRequestWithStream(ctx, cfg, streamCB)
	if err != nil {
		var aborted *client.StreamAbortedError
		if errors.As(err, &aborted) && aborted.Resp != nil {
			history.Record(cfg, aborted.Resp.StatusCode, aborted.Resp.Duration.Milliseconds())
			renderer.FinishAborted(aborted.Resp, aborted.Err)
		} else {
			renderer.Close()
		}
		fmt.Fprintf(os.Stderr, "Error executing request: %v\n", err)
		return 1
	}

	history.Record(cfg, resp.StatusCode, resp.Duration.Milliseconds())

	var usageStats *output.UsageStats
	if resp.Streamed {
		usageStats = renderer.UsageStats(resp)
		if err := renderer.Finish(resp); err != nil {
			fmt.Fprintf(os.Stderr, "Error finalizing stream output: %v\n", err)
			return 1
		}
	} else {
		if ue, uErr := output.NewUsageExtractor(cfg.Usage); uErr == nil && ue != nil {
			ue.ObserveJSON(resp.Body)
			usageStats = ue.Finalize(resp)
		}
		if cfg.Diag && !cfg.Verbose && cfg.Format != "json" && cfg.Extract == "" && !cfg.Quiet {
			if cfg.OutputFile != "" {
				if err := os.WriteFile(cfg.OutputFile, resp.Body, 0644); err != nil {
					fmt.Fprintf(os.Stderr, "Error saving file: %v\n", err)
					return 1
				}
			}
			output.DisplayDiagnosticsReport(os.Stdout, cfg, resp, usageStats, nil, st)
		} else {
			if err := output.DisplayResponse(cfg, resp, st); err != nil {
				fmt.Fprintf(os.Stderr, "Error displaying response: %v\n", err)
				return 1
			}
			if cfg.Diag && cfg.Format != "json" && !cfg.Silent && !cfg.StatusOnly && !(cfg.Raw && cfg.Extract == "") {
				targetW := os.Stderr
				if cfg.Extract == "" {
					targetW = os.Stdout
				}
				output.DisplayDiagnosticsReport(targetW, cfg, resp, usageStats, nil, st)
			}
		}
	}

	if len(cfg.Assert) > 0 {
		if err := output.EvaluateAssertionsWithUsage(resp, usageStats, cfg.Assert); err != nil {
			fmt.Fprintf(os.Stderr, "Assertion failed: %v\n", err)
			return 1
		}
	}

	if len(cfg.Capture) > 0 {
		captured, err := output.ExtractCaptures(resp, cfg.Capture)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error capturing variable: %v\n", err)
			return 1
		}
		for k := range captured {
			if cfg.Verbose {
				fmt.Fprintf(os.Stderr, "Captured variable: %s\n", k)
			}
		}
	}

	// --fail: exit 22 on HTTP 4xx/5xx (curl convention)
	if cfg.Fail && resp.StatusCode >= 400 {
		return 22
	}

	return 0
}

func init() {
	RequestCmd.Run = func(args []string) {
		RequestCmd.PrintHelp()
	}
	RequestCmd.AddCommand(RequestSendCmd)
	RootCmd.AddCommand(RequestCmd)
}
