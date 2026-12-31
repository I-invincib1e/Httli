package cmd

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/importer"
	"github.com/I-invincib1e/httli/internal/storage"
)

var ImportCmd = &Command{
	Use:   "import",
	Short: "Import collections and connections from Postman, OpenAPI, or curl",
	Long: `Import API collections and origin-locked connection profiles with automatic {{VAR}} secret sanitization.

Subcommands:
  postman <collection.json>   Import a Postman Collection v2.1 JSON (and optional --env environment.json)
  openapi <spec.yaml|json>    Import an OpenAPI 3.0/3.1 YAML or JSON specification
  curl <name> ["curl ..."]    Save a curl command with {{VAR}} placeholders`,
}

var ImportPostmanCmd = &Command{
	Use:   "postman",
	Short: "Import a Postman Collection v2.1 JSON file",
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("import Postman collections"); err != nil {
			return err
		}
		pos, flagArgs := config.SplitPositionalAndFlags(args)
		if pos == "" {
			return fmt.Errorf("usage: httli import postman <collection.json> [--env <env.json>] [--namespace <ns>] [--conn <name>] [--merge|--overwrite|--replace]")
		}

		fs := flag.NewFlagSet("httli import postman", flag.ContinueOnError)
		envFile := fs.String("env", "", "Optional Postman environment JSON export")
		ns := fs.String("namespace", "", "Namespace prefix for imported requests")
		connName := fs.String("conn", "", "Connection profile name to bind")
		includePrefix := fs.Bool("collection-prefix", false, "Include collection name as folder prefix")
		inferConns := fs.Bool("infer-connections", true, "Infer connection profiles from request origins")
		mergeFlag := fs.Bool("merge", false, "Keep existing entries (default)")
		overwriteFlag := fs.Bool("overwrite", false, "Overwrite conflicting entries")
		replaceFlag := fs.Bool("replace", false, "Replace entire collection and connections")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}

		raw, err := os.ReadFile(pos)
		if err != nil {
			return fmt.Errorf("read postman file %q: %w", pos, err)
		}

		res, err := importer.ImportPostmanCollection(raw, importer.PostmanOptions{
			Namespace:               strings.TrimSpace(*ns),
			IncludeCollectionPrefix: *includePrefix,
			ConnectionName:          strings.TrimSpace(*connName),
			InferConnections:        *inferConns,
		})
		if err != nil {
			return err
		}

		if strings.TrimSpace(*envFile) != "" {
			envBytes, err := os.ReadFile(*envFile)
			if err != nil {
				return fmt.Errorf("read postman environment %q: %w", *envFile, err)
			}
			parsedEnv, err := importer.ParsePostmanEnvironment(envBytes)
			if err != nil {
				return err
			}
			res.Variables = append(res.Variables, parsedEnv.Variables...)
		}

		mode := resolveImportMode(*mergeFlag, *overwriteFlag, *replaceFlag)
		return finalizeImport(res, mode)
	},
}

var ImportOpenAPICmd = &Command{
	Use:   "openapi",
	Short: "Import an OpenAPI 3.0/3.1 YAML or JSON file",
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("import OpenAPI specs"); err != nil {
			return err
		}
		pos, flagArgs := config.SplitPositionalAndFlags(args)
		if pos == "" {
			return fmt.Errorf("usage: httli import openapi <spec.yaml|json> [--namespace <ns>] [--conn <name>] [--skip-deprecated] [--merge|--overwrite|--replace]")
		}

		fs := flag.NewFlagSet("httli import openapi", flag.ContinueOnError)
		ns := fs.String("namespace", "", "Namespace prefix for imported operations")
		connName := fs.String("conn", "", "Connection profile name to assign")
		skipDep := fs.Bool("skip-deprecated", false, "Skip operations marked deprecated: true")
		mergeFlag := fs.Bool("merge", false, "Keep existing entries (default)")
		overwriteFlag := fs.Bool("overwrite", false, "Overwrite conflicting entries")
		replaceFlag := fs.Bool("replace", false, "Replace entire collection and connections")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}

		raw, err := os.ReadFile(pos)
		if err != nil {
			return fmt.Errorf("read openapi spec %q: %w", pos, err)
		}

		res, err := importer.ImportOpenAPI(raw, importer.OpenAPIOptions{
			Namespace:      strings.TrimSpace(*ns),
			ConnectionName: strings.TrimSpace(*connName),
			SkipDeprecated: *skipDep,
		})
		if err != nil {
			return err
		}

		mode := resolveImportMode(*mergeFlag, *overwriteFlag, *replaceFlag)
		return finalizeImport(res, mode)
	},
}

var ImportSubCurlCmd = &Command{
	Use:   "curl",
	Short: "Import a curl command with {{VAR}} placeholders",
	RunE:  runImportCurlCommand,
}

func resolveImportMode(merge, overwrite, replace bool) string {
	switch {
	case replace:
		return "replace"
	case overwrite:
		return "overwrite"
	case merge:
		return "merge"
	default:
		return "merge"
	}
}

func finalizeImport(res *importer.ImportResult, mode string) error {
	if err := importer.ValidateCollection(res.Collection); err != nil {
		return err
	}
	ws, err := storage.ResolveWorkspace()
	if err != nil {
		return err
	}
	if err := importer.WriteToWorkspace(ws, res, mode); err != nil {
		return err
	}

	fmt.Printf("Imported %d request(s) and %d connection profile(s) into %s\n",
		len(res.Collection.Requests), len(res.Connections.Connections), ws.Root)
	if len(res.Placeholders) > 0 {
		fmt.Printf("Required variables: %s\n", strings.Join(res.Placeholders, ", "))
	}
	if len(res.Variables) > 0 {
		fmt.Println("Discovered variables (secrets masked):")
		for _, v := range res.Variables {
			val := v.Value
			if v.IsSecret || config.IsSensitiveEnvKey(v.Key) {
				val = "***"
			}
			fmt.Printf("  %s=%s\n", v.Key, val)
		}
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
	}
	return nil
}

func init() {
	ImportCmd.Run = func(args []string) { ImportCmd.PrintHelp() }
	ImportCmd.AddCommand(ImportPostmanCmd)
	ImportCmd.AddCommand(ImportOpenAPICmd)
	ImportCmd.AddCommand(ImportSubCurlCmd)
	RootCmd.AddCommand(ImportCmd)
}
