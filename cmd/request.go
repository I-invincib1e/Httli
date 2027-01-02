package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/workspace"
)

var RequestCmd = &Command{
	Use:              "request",
	Short:            "Make HTTP requests directly",
	Long:             "Send one-time HTTP requests to any URL (or @conn/path) with full flag support.",
	ShowRequestFlags: true,
}

var RequestSendCmd = &Command{
	Use:              "send",
	Short:            "Send a new raw request",
	ShowRequestFlags: true,
	RunE: func(args []string) error {
		parseArgs := args
		if pos, flagArgs := config.SplitPositionalAndFlags(args); config.IsLikelyURLTarget(pos) || strings.HasPrefix(strings.TrimSpace(pos), "@") {
			parseArgs = append([]string{"-u", pos}, flagArgs...)
		}

		policy := app.DefaultCLISecurityPolicy(app.DefaultCLIRole())
		if strings.EqualFold(policy.Role, domain.RoleViewer) {
			return &domain.PolicyError{
				Code: "VIEWER_EXECUTION_DENIED",
				Err:  fmt.Errorf("role viewer cannot execute HTTP requests"),
			}
		}
		if !policy.AllowPrivilegedMutators {
			return &domain.PolicyError{
				Code: "MUTATORS_DENIED",
				Err:  fmt.Errorf("role %s cannot execute ad-hoc requests (use saved collections via 'httli col run')", policy.Role),
			}
		}
		if !policy.AllowLocalFiles {
			if err := checkLocalFileArgsBlocked(parseArgs); err != nil {
				return err
			}
		}

		cfg, err := config.ParseFlagsNoEnv(parseArgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing arguments: %v\n", err)
			return runtime.NewExitError(1, nil)
		}
		if err := cfg.Validate(); err != nil {
			fmt.Fprintf(os.Stderr, "Error validating arguments: %v\n", err)
			return runtime.NewExitError(1, nil)
		}

		if code := executeAndRender(cfg); code != 0 {
			return runtime.NewExitError(code, nil)
		}
		return nil
	},
}

func requireWorkspaceEditorRole(action string) error {
	role := app.DefaultCLIRole()
	if strings.EqualFold(role, domain.RoleRunner) || strings.EqualFold(role, domain.RoleViewer) {
		return &domain.PolicyError{
			Code: "WORKSPACE_MUTATION_DENIED",
			Err:  fmt.Errorf("role %s is not permitted to %s", role, action),
		}
	}
	return nil
}

func checkLocalFileArgsBlocked(args []string) error {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-f", a == "--file", a == "--cacert", a == "-o", a == "--output", a == "--report-junit":
			return fmt.Errorf("policy violation: %s is blocked when AllowLocalFiles is false", a)
		case strings.HasPrefix(a, "--file="), strings.HasPrefix(a, "-f="),
			strings.HasPrefix(a, "--cacert="), strings.HasPrefix(a, "-o="), strings.HasPrefix(a, "--output="), strings.HasPrefix(a, "--report-junit="):
			return fmt.Errorf("policy violation: local file flag %q is blocked when AllowLocalFiles is false", a)
		case (a == "-d" || a == "--data" || a == "--json") && i+1 < len(args):
			if strings.HasPrefix(args[i+1], "@") {
				return fmt.Errorf("policy violation: body file/stdin %q is blocked when AllowLocalFiles is false", args[i+1])
			}
		case strings.HasPrefix(a, "--data=@"), strings.HasPrefix(a, "-d=@"), strings.HasPrefix(a, "--json=@"):
			return fmt.Errorf("policy violation: body file/stdin is blocked when AllowLocalFiles is false")
		}
	}
	return nil
}

func executeAndRender(cfg *config.Config) int {
	policy := app.DefaultCLISecurityPolicy(app.DefaultCLIRole())
	rtCtx, ws, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, cfg.Env, policy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing runtime: %v\n", err)
		return 1
	}
	return executeAndRenderWithContext(rtCtx, ws, cfg, nil)
}

func executeAndRenderWithContext(rtCtx *runtime.Context, ws *workspace.Workspace, cfg *config.Config, opts *app.CLIExecuteOptions) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var execOpts app.CLIExecuteOptions
	if opts != nil {
		execOpts = *opts
	}
	if execOpts.Workspace == nil {
		execOpts.Workspace = ws
	}
	outcome, err := app.ExecuteCLIRequest(ctx, rtCtx, cfg, execOpts)
	if err != nil {
		fmt.Fprintf(rtCtx.Err(), "Error: %v\n", err)
		if outcome != nil && outcome.ExitCode != 0 {
			return outcome.ExitCode
		}
		return 1
	}
	if outcome != nil {
		return outcome.ExitCode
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
