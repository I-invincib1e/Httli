package cmd

import (
	"fmt"
	"os"
	"sort"
	"strings"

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
	Run: func(args []string) {
		showAll := false
		filtered := make([]string, 0, len(args))
		for _, a := range args {
			if a == "--all" {
				showAll = true
				continue
			}
			filtered = append(filtered, a)
		}

		// Parse to get the env name flag and trigger LoadEnv
		cfg, err := config.ParseFlags(filtered)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		envName := cfg.Env
		if envName != "" {
			fmt.Printf("Active Environment: %s\n\n", envName)
		} else {
			fmt.Printf("Active Environment: (default)\n\n")
		}

		fmt.Println("Loaded files (in order):")
		printIfExists(".env")
		printIfExists(".env.local")
		if envName != "" {
			printIfExists(".env." + envName)
		}

		// Show HTTLI chain vars if set
		chainVars := []string{"HTTLI_LAST_STATUS", "HTTLI_LAST_BODY_PATH", "HTTLI_LAST_JSON"}
		hasChain := false
		for _, k := range chainVars {
			if v := os.Getenv(k); v != "" {
				if !hasChain {
					fmt.Println("\nChaining Variables:")
					hasChain = true
				}
				display := v
				if len(display) > 60 {
					display = display[:57] + "..."
				}
				fmt.Printf("  %s = %s\n", k, display)
			}
		}

		fileVars, sources := config.MergedEnvFromFiles(envName)
		fmt.Println("\nProject Variables (from .env* files):")
		if len(fileVars) == 0 {
			fmt.Println("  (none defined in .env* files; pass --all to inspect shell variables)")
		} else {
			fKeys := make([]string, 0, len(fileVars))
			for k := range fileVars {
				fKeys = append(fKeys, k)
			}
			sort.Strings(fKeys)
			for _, k := range fKeys {
				effective := os.Getenv(k)
				note := sources[k]
				if effective != fileVars[k] {
					note = "overridden by shell env"
				}
				display := formatEnvValueForList(k, effective)
				fmt.Printf("  %s = %s  (%s)\n", k, display, note)
			}
		}

		if showAll {
			fmt.Println("\nAll Process Environment Variables:")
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
				fmt.Println("  (none found)")
			}
			for _, k := range keys {
				fmt.Printf("  %s = %s\n", k, formatEnvValueForList(k, os.Getenv(k)))
			}
		}

		os.Exit(0)
	},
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

func printIfExists(filename string) {
	if _, err := os.Stat(filename); err == nil {
		fmt.Printf("  ✓ %s\n", filename)
	} else {
		fmt.Printf("  ✗ %s (not found)\n", filename)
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
