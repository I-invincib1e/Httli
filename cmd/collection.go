package cmd

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/exporter"
	"github.com/I-invincib1e/httli/internal/output"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/styles"
	"github.com/I-invincib1e/httli/internal/workspace"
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
		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}

		if err := collections.SaveRequestInWorkspace(ws, name, cfg); err != nil {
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
		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}

		if err := collections.UpdateRequestInWorkspace(ws, name, cfg); err != nil {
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
		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		if err := collections.DeleteRequestInWorkspace(ws, name); err != nil {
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
		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		cfg, err := collections.GetRequestInWorkspace(ws, name)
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
		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		collections.ListCollectionsToInWorkspace(ws, os.Stdout)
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

		runCfg, err := config.ParseCollectionRunFlags(flagArgs, remoteOpts.Remote)
		if err != nil {
			return err
		}
		if err := runtime.ValidateEnvName(runCfg.Env); err != nil {
			return err
		}

		if remoteOpts.Remote {
			return runRemoteCollectionRequest(name, runCfg, remoteOpts)
		}

		rtCtx, ws, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, runCfg.Env, policy)
		if err != nil {
			return err
		}
		cfg, err := collections.GetRequestInWorkspace(ws, name)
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
	Short: "Export collections (Httli JSON, Postman v2.1, OpenAPI 3.0, or cURL)",
	RunE: func(args []string) error {
		pos, flagArgs := splitExportPositionalAndFlags(args)
		fs := flag.NewFlagSet("httli collection export", flag.ContinueOnError)
		outFlag := fs.String("output", "", "Output file path (or '-' for stdout)")
		fs.StringVar(outFlag, "o", "", "Output file path (short)")
		formatFlag := fs.String("format", "", "Export format: httli | postman | openapi | openapi-yaml | openapi-json | curl")
		fs.StringVar(formatFlag, "f", "", "Export format (short)")
		prefixFlag := fs.String("prefix", "", "Only export requests matching namespace prefix")
		nameFlag := fs.String("name", "", "Collection or OpenAPI title")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}

		outPath := strings.TrimSpace(*outFlag)
		if outPath == "" {
			outPath = strings.TrimSpace(pos)
		}
		if outPath == "" {
			fmt.Fprintf(os.Stderr, "Usage: httli collection export <file|-> [--format httli|postman|openapi|openapi-yaml|openapi-json|curl] [--prefix <ns>] [--name <title>]\n")
			return runtime.NewExitError(1, nil)
		}

		format, err := exporter.ParseFormat(*formatFlag, outPath)
		if err != nil {
			return err
		}
		return runCollectionExport(outPath, format, *prefixFlag, *nameFlag)
	},
}

func runCollectionExport(outPath string, format exporter.Format, prefix, name string) error {
	return runCollectionExportWithPolicy(outPath, format, prefix, name, app.DefaultCLISecurityPolicy(app.DefaultCLIRole()))
}

func runCollectionExportWithPolicy(outPath string, format exporter.Format, prefix, name string, policy domain.SecurityPolicy) error {
	if outPath != "" && outPath != "-" {
		if !policy.AllowLocalFiles {
			return &domain.PolicyError{
				Code: "LOCAL_FILES_BLOCKED",
				Err:  fmt.Errorf("writing export file %q is blocked when AllowLocalFiles is false (use '-' or omit -o for stdout)", outPath),
			}
		}
	}
	ws, err := storage.ResolveWorkspace()
	if err != nil {
		return err
	}
	data, err := exporter.ExportWorkspace(exporter.Options{
		Workspace: ws,
		Format:    format,
		Prefix:    strings.TrimSpace(prefix),
		Name:      strings.TrimSpace(name),
	})
	if err != nil {
		return err
	}
	if outPath == "" || outPath == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := workspace.WriteOutputFile(outPath, data); err != nil {
		return err
	}
	fmt.Printf("Collections exported (%s) to %s\n", format, outPath)
	return nil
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
		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		return collections.ImportCollectionsInWorkspace(ws, args[0], mode, os.Stdout)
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

	ws, err := storage.ResolveWorkspace()
	if err != nil {
		return err
	}
	placeholders, err := collections.ImportCurlCommandInWorkspace(ws, name, rawCmd)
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
		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		md, err := collections.BuildSkillMarkdownInWorkspace(ws, prefix)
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
		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		if err := collections.DescribeRequestInWorkspace(ws, name, description); err != nil {
			return err
		}
		fmt.Printf("Description set for '%s'\n", name)
		return nil
	},
}
