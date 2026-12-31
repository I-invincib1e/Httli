package cmd

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/history"
	"github.com/I-invincib1e/httli/internal/runtime"
)

var HistoryCmd = &Command{
	Use:   "history",
	Short: "View request history",
	Long: `View, inspect, rerun, or clear your executed request history.

The last 50 requests are saved automatically as metadata only (timestamp, method, sanitized URL, status, duration).
Pass --no-history on any request to skip recording it.`,
	RunE: func(args []string) error {
		cfg, err := config.ParseFlagsNoEnv(args)
		if err != nil {
			return err
		}
		rtCtx, _, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, cfg.Env, app.DefaultCLISecurityPolicy(app.DefaultCLIRole()))
		if err != nil {
			return err
		}
		history.ListTo(rtCtx.Out(), rtCtx.Err(), cfg.Format)
		return nil
	},
}

var HistoryShowCmd = &Command{
	Use:   "show",
	Short: "Show details of a history entry",
	RunE: func(args []string) error {
		if len(args) < 1 {
			fmt.Fprintf(os.Stderr, "Usage: httli history show <index>\n")
			return runtime.NewExitError(1, nil)
		}
		idx, err := strconv.Atoi(args[0])
		if err != nil {
			return fmt.Errorf("invalid index %q", args[0])
		}
		rtCtx, _, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, "", app.DefaultCLISecurityPolicy(app.DefaultCLIRole()))
		if err != nil {
			return err
		}
		if _, err := history.ShowTo(rtCtx.Out(), idx); err != nil {
			return err
		}
		return nil
	},
}

var HistoryClearCmd = &Command{
	Use:   "clear",
	Short: "Clear all request history",
	RunE: func(args []string) error {
		if err := history.Clear(); err != nil {
			return err
		}
		fmt.Println("History cleared.")
		return nil
	},
}

var RerunCmd = &Command{
	Use:   "rerun",
	Short: "Re-execute a request from history",
	Long:  "Re-execute a previous request by its history index number.",
	RunE: func(args []string) error {
		idxArg, flagArgs := config.SplitPositionalAndFlags(args)
		if idxArg == "" {
			fmt.Fprintf(os.Stderr, "Usage: httli rerun <index> [flags]\n")
			return runtime.NewExitError(1, nil)
		}
		idx, err := strconv.Atoi(idxArg)
		if err != nil {
			return fmt.Errorf("invalid index %q", idxArg)
		}

		policy := app.DefaultCLISecurityPolicy(app.DefaultCLIRole())
		if strings.EqualFold(policy.Role, domain.RoleViewer) || !policy.AllowPrivilegedMutators {
			return &domain.PolicyError{
				Code: "MUTATORS_DENIED",
				Err:  fmt.Errorf("role %s cannot re-run raw history URLs (use saved collections via 'httli col run')", policy.Role),
			}
		}
		if !policy.AllowLocalFiles {
			if err := checkLocalFileArgsBlocked(flagArgs); err != nil {
				return err
			}
		}

		runCfg, err := config.ParseFlagsNoEnv(flagArgs)
		if err != nil {
			return err
		}

		entry, err := history.Get(idx)
		if err != nil {
			return err
		}

		rtCtx, ws, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, runCfg.Env, policy)
		if err != nil {
			return err
		}

		// Restore request metadata from history (headers/body/auth are not stored for security)
		cfg := &config.Config{
			Method:  entry.Method,
			URL:     entry.URL,
			Headers: make(map[string]string),
			Timeout: 30 * time.Second,
		}

		if err := runtime.ApplyConfigOverrides(rtCtx, cfg, runCfg); err != nil {
			return err
		}
		if code := executeAndRenderWithContext(rtCtx, ws, cfg, &app.CLIExecuteOptions{Workspace: ws, ExplicitEnv: runCfg.Env}); code != 0 {
			return runtime.NewExitError(code, nil)
		}
		return nil
	},
}

func init() {
	HistoryCmd.AddCommand(HistoryShowCmd)
	HistoryCmd.AddCommand(HistoryClearCmd)
	RootCmd.AddCommand(HistoryCmd)
	RootCmd.AddCommand(RerunCmd)
}
