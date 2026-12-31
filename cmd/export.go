package cmd

import (
	"flag"
	"fmt"
	"strings"

	"github.com/I-invincib1e/httli/internal/exporter"
)

var ExportCmd = &Command{
	Use:   "export",
	Short: "Export saved collections to Postman, OpenAPI, cURL, or Httli JSON",
	Long: `Export secret-free workspace collections (preserving {{VAR}} placeholders and resolving connection origins).

Subcommands:
  postman   Export Postman Collection v2.1 JSON
  openapi   Export OpenAPI 3.0.3 YAML (or JSON with --format openapi-json / .json extension)
  curl      Export shell-safe POSIX curl script
  httli     Export native .httli/collections.json format`,
}

var ExportPostmanCmd = newFormatExportCmd("postman", "Export collections to Postman Collection v2.1 JSON", exporter.FormatPostman)
var ExportOpenAPICmd = newFormatExportCmd("openapi", "Export collections to OpenAPI 3.0.3 YAML or JSON", "openapi")
var ExportCurlCmd = newFormatExportCmd("curl", "Export collections as a shell-safe curl script", exporter.FormatCurl)
var ExportHttliCmd = newFormatExportCmd("httli", "Export collections in native Httli JSON format", exporter.FormatHttli)

func splitExportPositionalAndFlags(args []string) (string, []string) {
	isExportValueFlag := func(a string) bool {
		switch a {
		case "-o", "--output", "-f", "--format", "--prefix", "--name":
			return true
		default:
			return false
		}
	}

	var positional string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			flagArgs = append(flagArgs, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagArgs = append(flagArgs, arg)
			if !strings.Contains(arg, "=") && isExportValueFlag(arg) && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if positional == "" {
			positional = arg
		} else {
			flagArgs = append(flagArgs, arg)
		}
	}
	return positional, flagArgs
}

func newFormatExportCmd(use, short string, defaultFmt exporter.Format) *Command {
	return &Command{
		Use:   use,
		Short: short,
		RunE: func(args []string) error {
			pos, flagArgs := splitExportPositionalAndFlags(args)
			fs := flag.NewFlagSet("httli export "+use, flag.ContinueOnError)
			outFlag := fs.String("output", "", "Output file path (defaults to stdout)")
			fs.StringVar(outFlag, "o", "", "Output file path (short)")
			formatFlag := fs.String("format", string(defaultFmt), "Explicit format override (e.g. openapi-json)")
			prefixFlag := fs.String("prefix", "", "Only export requests matching namespace prefix")
			nameFlag := fs.String("name", "", "Collection or OpenAPI title")
			if err := fs.Parse(flagArgs); err != nil {
				return err
			}

			outPath := strings.TrimSpace(*outFlag)
			if outPath == "" {
				outPath = strings.TrimSpace(pos)
			}
			format, err := exporter.ParseFormat(*formatFlag, outPath)
			if err != nil {
				return err
			}
			return runCollectionExport(outPath, format, *prefixFlag, *nameFlag)
		},
	}
}

func init() {
	ExportCmd.Run = func(args []string) { ExportCmd.PrintHelp() }
	ExportCmd.AddCommand(ExportPostmanCmd)
	ExportCmd.AddCommand(ExportOpenAPICmd)
	ExportCmd.AddCommand(ExportCurlCmd)
	ExportCmd.AddCommand(ExportHttliCmd)
	RootCmd.AddCommand(ExportCmd)
}

var _ = fmt.Sprintf
