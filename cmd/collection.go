package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/styles"
)

var CollectionCmd = &Command{
	Use:     "collection",
	Short:   "Manage saved requests",
	Long:    "Save, run, list, show, update, delete, export, and import API request collections.",
	Aliases: []string{"col"},
}

var CollectionSaveCmd = &Command{
	Use:              "save",
	Short:            "Save a new request (fails if exists)",
	ShowRequestFlags: true,
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("save collection requests"); err != nil {
			return err
		}
		name, flagArgs := config.SplitPositionalAndFlags(args)
		if name == "" {
			fmt.Fprintf(os.Stderr, "Error: missing name\nUsage: httli collection save <name> [options]\n")
			return runtime.NewExitError(1, nil)
		}
		cfg, err := config.ParseFlagsNoEnv(flagArgs)
		if err != nil {
			return err
		}

		if err := collections.SaveRequest(name, cfg); err != nil {
			return err
		}
		fmt.Printf("Successfully saved request '%s'\n", name)
		return nil
	},
}

var CollectionUpdateCmd = &Command{
	Use:              "update",
	Short:            "Update an existing request",
	ShowRequestFlags: true,
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("update collection requests"); err != nil {
			return err
		}
		name, flagArgs := config.SplitPositionalAndFlags(args)
		if name == "" {
			fmt.Fprintf(os.Stderr, "Error: missing name\nUsage: httli collection update <name> [options]\n")
			return runtime.NewExitError(1, nil)
		}
		cfg, err := config.ParseFlagsNoEnv(flagArgs)
		if err != nil {
			return err
		}

		if err := collections.UpdateRequest(name, cfg); err != nil {
			return err
		}
		fmt.Printf("Successfully updated request '%s'\n", name)
		return nil
	},
}

var CollectionDeleteCmd = &Command{
	Use:   "delete",
	Short: "Delete a saved request",
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("delete collection requests"); err != nil {
			return err
		}
		if len(args) < 1 {
			fmt.Fprintf(os.Stderr, "Error: missing name\nUsage: httli collection delete <name>\n")
			return runtime.NewExitError(1, nil)
		}
		name := args[0]
		if err := collections.DeleteRequest(name); err != nil {
			return err
		}
		fmt.Printf("Successfully deleted request '%s'\n", name)
		return nil
	},
}

var CollectionShowCmd = &Command{
	Use:   "show",
	Short: "Display visually formatted saved request",
	RunE: func(args []string) error {
		if len(args) < 1 {
			fmt.Fprintf(os.Stderr, "Error: missing name\nUsage: httli collection show <name>\n")
			return runtime.NewExitError(1, nil)
		}
		name := args[0]
		cfg, err := collections.GetRequest(name)
		if err != nil {
			return err
		}
		st := styles.New()
		output.DisplayRequestTo(output.DefaultSinks(), cfg, st)
		return nil
	},
}

var CollectionListCmd = &Command{
	Use:   "list",
	Short: "List all saved requests",
	RunE: func(args []string) error {
		collections.ListCollectionsTo(os.Stdout)
		return nil
	},
}

var CollectionRunCmd = &Command{
	Use:              "run",
	Short:            "Execute a saved collection request",
	ShowRequestFlags: true,
	RunE: func(args []string) error {
		remoteOpts, remArgs, rErr := extractRemoteFlags(args)
		if rErr != nil {
			return rErr
		}
		name, flagArgs := config.SplitPositionalAndFlags(remArgs)
		if name == "" {
			fmt.Fprintf(os.Stderr, "Error: missing name\nUsage: httli collection run <name> [flags]\n")
			return runtime.NewExitError(1, nil)
		}

		policy := app.DefaultCLISecurityPolicy(app.DefaultCLIRole())
		if strings.EqualFold(policy.Role, domain.RoleViewer) && !remoteOpts.Remote {
			return &domain.PolicyError{
				Code: "VIEWER_EXECUTION_DENIED",
				Err:  fmt.Errorf("role viewer cannot execute HTTP requests"),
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

		if remoteOpts.Remote {
			return runRemoteCollectionRequest(name, runCfg, remoteOpts)
		}

		cfg, err := collections.GetRequest(name)
		if err != nil {
			return err
		}

		rtCtx, ws, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, runCfg.Env, policy)
		if err != nil {
			return err
		}
		if err := runtime.ApplyConfigOverrides(rtCtx, cfg, runCfg); err != nil {
			return err
		}
		if code := executeAndRenderWithContext(rtCtx, ws, cfg, &app.CLIExecuteOptions{
			Workspace:   ws,
			ExplicitEnv: runCfg.Env,
		}); code != 0 {
			return runtime.NewExitError(code, nil)
		}
		return nil
	},
}

var CollectionExportCmd = &Command{
	Use:   "export",
	Short: "Export collections to a JSON file",
	RunE: func(args []string) error {
		if len(args) < 1 {
			fmt.Fprintf(os.Stderr, "Usage: httli collection export <file.json>\n")
			return runtime.NewExitError(1, nil)
		}
		if err := collections.ExportCollections(args[0]); err != nil {
			return err
		}
		fmt.Printf("Collections exported to %s\n", args[0])
		return nil
	},
}

var CollectionImportCmd = &Command{
	Use:   "import",
	Short: "Import collections from a JSON file",
	Long: `Import API collections from a shared JSON file.

Conflict modes:
  --merge      (default) Add new, skip existing
  --overwrite  Replace existing entries
  --skip       Skip all conflicts`,
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("import collections"); err != nil {
			return err
		}
		if len(args) < 1 {
			fmt.Fprintf(os.Stderr, "Usage: httli collection import <file.json> [--overwrite|--skip]\n")
			return runtime.NewExitError(1, nil)
		}
		mode := "merge"
		for _, a := range args[1:] {
			switch a {
			case "--overwrite":
				mode = "overwrite"
			case "--skip":
				mode = "skip"
			}
		}
		return collections.ImportCollections(args[0], mode)
	},
}

func init() {
	CollectionCmd.Run = func(args []string) {
		CollectionCmd.PrintHelp()
	}
	CollectionCmd.AddCommand(CollectionSaveCmd)
	CollectionCmd.AddCommand(CollectionUpdateCmd)
	CollectionCmd.AddCommand(CollectionDeleteCmd)
	CollectionCmd.AddCommand(CollectionShowCmd)
	CollectionCmd.AddCommand(CollectionListCmd)
	CollectionCmd.AddCommand(CollectionRunCmd)
	CollectionCmd.AddCommand(CollectionRunAllCmd) // Defined in collection_runall.go
	CollectionCmd.AddCommand(CollectionExportCmd)
	CollectionCmd.AddCommand(CollectionDescribeCmd)
	CollectionCmd.AddCommand(CollectionImportCmd)
	CollectionCmd.AddCommand(CollectionImportCurlCmd)
	CollectionCmd.AddCommand(CollectionSkillCmd)
	RootCmd.AddCommand(CollectionCmd)
	RootCmd.AddCommand(ImportCurlCmd)
}

var CollectionImportCurlCmd = &Command{
	Use:   "import-curl",
	Short: "Save a pasted curl command with auto-sanitized {{VAR}} placeholders",
	Long: `Parse a curl command from arguments or stdin, convert literal credentials into
{{VAR}} placeholders automatically, and save it into your collection.

Examples:
  httli import-curl auth/login "curl -X POST https://api.example.com/login -H 'Authorization: Bearer secret' -d '{\"password\":\"pw\"}'"
  pbpaste | httli import-curl users/me`,
	RunE: runImportCurlCommand,
}

var ImportCurlCmd = &Command{
	Use:   "import-curl",
	Short: "Import a curl command into collections with auto-sanitized secrets",
	Long:  CollectionImportCurlCmd.Long,
	RunE:  runImportCurlCommand,
}

func runImportCurlCommand(args []string) error {
	if err := requireWorkspaceEditorRole("import curl commands"); err != nil {
		return err
	}
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: httli import-curl <name> [\"curl ...\"] (or pipe curl via stdin)\n")
		return runtime.NewExitError(1, nil)
	}
	name := args[0]
	rawCmd := ""
	if len(args) > 1 {
		rawCmd = strings.Join(args[1:], " ")
	} else {
		stdinBytes, err := io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("reading stdin: %w", err)
		}
		rawCmd = string(stdinBytes)
	}

	placeholders, err := collections.ImportCurlCommand(name, rawCmd)
	if err != nil {
		return err
	}

	fmt.Printf("Successfully imported '%s'\n", name)
	if len(placeholders) > 0 {
		wrapped := make([]string, 0, len(placeholders))
		for _, p := range placeholders {
			wrapped = append(wrapped, "{{"+p+"}}")
		}
		fmt.Printf("Sanitized credentials into placeholders: %s\n", strings.Join(wrapped, ", "))
		fmt.Printf("Add values to .env before running: %s\n", strings.Join(placeholders, ", "))
	}
	return nil
}

var CollectionSkillCmd = &Command{
	Use:   "skill",
	Short: "Generate a compact markdown cheat-sheet for AI coding agents",
	Long: `Print a token-efficient markdown reference of saved collections, placeholders, and safe flags
so AI coding agents can invoke your APIs cleanly without MCP schema overhead.`,
	RunE: func(args []string) error {
		prefix := ""
		if len(args) > 0 {
			prefix = args[0]
		}
		md, err := collections.BuildSkillMarkdown(prefix)
		if err != nil {
			return err
		}
		fmt.Print(md)
		return nil
	},
}

var CollectionDescribeCmd = &Command{
	Use:   "describe",
	Short: "Set a description for a saved request",
	Long:  "Annotate a saved request with a human-readable description shown in 'collection list'.",
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("describe collection requests"); err != nil {
			return err
		}
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Usage: httli collection describe <name> <description>\n")
			return runtime.NewExitError(1, nil)
		}
		name := args[0]
		description := strings.Join(args[1:], " ")
		if err := collections.DescribeRequest(name, description); err != nil {
			return err
		}
		fmt.Printf("Description set for '%s'\n", name)
		return nil
	},
}
