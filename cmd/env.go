package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/config"
)

var EnvCmd = &Command{
	Use:   "env",
	Short: "Manage local environments",
}

var EnvListCmd = &Command{
	Use:   "list",
	Short: "List loaded variables (from .env, .env.local, etc.)",
	Long:  "List variables defined in .env, .env.local, and .env.<env> (with secrets masked).\nPass --all to also display uppercase process/shell environment variables.",
	RunE: func(args []string) error {
		showAll := false
		filtered := make([]string, 0, len(args))
		for _, a := range args {
			if a == "--all" {
				showAll = true
				continue
			}
			filtered = append(filtered, a)
		}

		cfg, err := config.ParseFlagsNoEnv(filtered)
		if err != nil {
			return err
		}

		policy := app.DefaultCLISecurityPolicy(app.DefaultCLIRole())
		rtCtx, ws, err := app.NewCLIRuntime(os.Stdout, os.Stderr, os.Stdin, cfg.Env, policy)
		if err != nil {
			return err
		}

		outW := rtCtx.Out()
		envName := cfg.Env
		if envName != "" {
			fmt.Fprintf(outW, "Active Environment: %s\n\n", envName)
		} else {
			fmt.Fprintf(outW, "Active Environment: (default)\n\n")
		}

		workDir := app.CLIWorkDirForWorkspace(ws)
		fmt.Fprintln(outW, "Loaded files (in order):")
		printIfExistsTo(outW, filepath.Join(workDir, ".env"), ".env")
		printIfExistsTo(outW, filepath.Join(workDir, ".env.local"), ".env.local")
		if envName != "" {
			printIfExistsTo(outW, filepath.Join(workDir, ".env."+envName), ".env."+envName)
		}

		// Show HTTLI chain vars if set
		chainVars := []string{"HTTLI_LAST_STATUS", "HTTLI_LAST_BODY_PATH", "HTTLI_LAST_JSON"}
		hasChain := false
		for _, k := range chainVars {
			if v := rtCtx.Env.Get(k); v != "" {
				if !hasChain {
					fmt.Fprintln(outW, "\nChaining Variables:")
					hasChain = true
				}
				display := v
				if len(display) > 60 {
					display = display[:57] + "..."
				}
				fmt.Fprintf(outW, "  %s = %s\n", k, display)
			}
		}

		fileVars, sources := mergedEnvInDir(workDir, envName)
		fmt.Fprintln(outW, "\nProject Variables (from .env* files):")
		if len(fileVars) == 0 {
			fmt.Fprintln(outW, "  (none defined in .env* files; pass --all to inspect shell variables)")
		} else {
			fKeys := make([]string, 0, len(fileVars))
			for k := range fileVars {
				fKeys = append(fKeys, k)
			}
			sort.Strings(fKeys)
			for _, k := range fKeys {
				effective := fileVars[k]
				note := sources[k]
				if shellVal, ok := os.LookupEnv(k); ok {
					effective = shellVal
					if shellVal != fileVars[k] {
						note = "overridden by shell env"
					}
				}
				display := formatEnvValueForList(k, effective)
				fmt.Fprintf(outW, "  %s = %s  (%s)\n", k, display, note)
			}
		}

		if showAll {
			fmt.Fprintln(outW, "\nAll Process Environment Variables:")
			var keys []string
			for _, pair := range os.Environ() {
				parts := strings.SplitN(pair, "=", 2)
				if len(parts) == 2 {
					k := parts[0]
					if isEnvFileStyle(k) && !strings.HasPrefix(k, "HTTLI_") {
						keys = append(keys, k)
					}
				}
			}
			sort.Strings(keys)
			if len(keys) == 0 {
				fmt.Fprintln(outW, "  (none found)")
			}
			for _, k := range keys {
				fmt.Fprintf(outW, "  %s = %s\n", k, formatEnvValueForList(k, os.Getenv(k)))
			}
		}

		return nil
	},
}

func mergedEnvInDir(dir, envName string) (map[string]string, map[string]string) {
	merged := make(map[string]string)
	sources := make(map[string]string)
	files := []string{".env", ".env.local"}
	if envName != "" {
		files = append(files, ".env."+envName)
	}
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(strings.TrimRight(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				key := strings.TrimSpace(k)
				val := strings.Trim(strings.TrimSpace(v), `"'`)
				if key != "" {
					merged[key] = val
					sources[key] = rel
				}
			}
		}
	}
	return merged, sources
}

func formatEnvValueForList(key, val string) string {
	if config.IsSensitiveEnvKey(key) && val != "" {
		return "***"
	}
	if len(val) > 60 {
		return val[:57] + "..."
	}
	return val
}

func printIfExistsTo(w io.Writer, path, label string) {
	if _, err := os.Stat(path); err == nil {
		fmt.Fprintf(w, "  ✓ %s\n", label)
	} else {
		fmt.Fprintf(w, "  ✗ %s (not found)\n", label)
	}
}

// isEnvFileStyle returns true if the key looks like a .env-style variable
// (uppercase letters, digits, underscores only, doesn't start with _)
func isEnvFileStyle(key string) bool {
	if len(key) == 0 || key[0] == '_' {
		return false
	}
	for _, c := range key {
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func init() {
	EnvCmd.Run = func(args []string) { EnvCmd.PrintHelp() }
	EnvCmd.AddCommand(EnvListCmd)
	RootCmd.AddCommand(EnvCmd)
}
