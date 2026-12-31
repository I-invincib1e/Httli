package cmd

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/workspace"
)

type Command struct {
	Use              string
	Short            string
	Long             string // optional detailed description
	ShowRequestFlags bool
	Run              func(args []string)
	RunE             func(args []string) error
	PreRun           func(args []string) error // optional: runs before Run, aborts on error
	PostRun          func(args []string)       // optional: runs after Run
	Subs             map[string]*Command
	Aliases          []string
}

func (c *Command) AddCommand(sub *Command) {
	if c.Subs == nil {
		c.Subs = make(map[string]*Command)
	}
	name := strings.Split(sub.Use, " ")[0]
	c.Subs[name] = sub
	for _, alias := range sub.Aliases {
		c.Subs[alias] = sub
	}
}

// PrintHelp prints contextual help for any command
func (c *Command) PrintHelp() {
	desc := c.Short
	if c.Long != "" {
		desc = c.Long
	}
	fmt.Fprintf(os.Stderr, "%s\n\n", desc)

	if len(c.Subs) > 0 {
		fmt.Fprintf(os.Stderr, "Commands:\n")
		names := collectCommandNames(c)
		sort.Strings(names)
		for _, primary := range names {
			sub := c.Subs[primary]
			aliasStr := ""
			if len(sub.Aliases) > 0 {
				aliasStr = fmt.Sprintf(" (alias: %s)", strings.Join(sub.Aliases, ", "))
			}
			fmt.Fprintf(os.Stderr, "  %-14s %s%s\n", primary, sub.Short, aliasStr)
		}
		fmt.Fprintln(os.Stderr)
	}

	fmt.Fprintf(os.Stderr, "Usage:\n  %s [command] [flags]\n\n", c.Use)
	fmt.Fprintf(os.Stderr, "Flags:\n  -h, --help   Show help for this command\n")
	if c.ShowRequestFlags {
		fmt.Fprintln(os.Stderr)
		config.PrintRequestFlags(os.Stderr)
	}
	fmt.Fprintf(os.Stderr, "\nUse \"%s [command] --help\" for more information.\n", c.Use)
}

// isHelp checks if an argument is a help flag
func isHelp(arg string) bool {
	return arg == "help" || arg == "--help" || arg == "-h"
}

// Execute executes the CLI and returns cleanly (may call os.Exit via legacy Run callbacks).
func (c *Command) Execute(args []string) {
	if code := c.ExecuteWithCode(args); code != 0 {
		os.Exit(code)
	}
}

// ExecuteWithCode recursively dispatches args to the matching command and returns an exit code
// via runtime.ExitError without forcing RunE handlers to invoke os.Exit directly.
func (c *Command) ExecuteWithCode(args []string) int {
	// Check help
	if len(args) > 0 && isHelp(args[0]) {
		c.PrintHelp()
		return 0
	}

	// Try subcommand dispatch
	if len(args) > 0 {
		if sub, ok := c.Subs[args[0]]; ok {
			return sub.ExecuteWithCode(args[1:])
		}
	}

	// Run self (with hooks)
	if c.RunE != nil || c.Run != nil {
		if c.PreRun != nil {
			if err := c.PreRun(args); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				return 1
			}
		}
		code := 0
		if c.RunE != nil {
			if err := c.RunE(args); err != nil {
				var exitErr *runtime.ExitError
				if errors.As(err, &exitErr) {
					code = exitErr.Code
					if exitErr.Err != nil {
						fmt.Fprintf(os.Stderr, "Error: %v\n", err)
					}
				} else {
					code = 1
					if err.Error() != "" {
						fmt.Fprintf(os.Stderr, "Error: %v\n", err)
					}
				}
			}
		} else {
			c.Run(args)
		}
		if c.PostRun != nil {
			c.PostRun(args)
		}
		return code
	}

	// No Run function — show help
	c.PrintHelp()
	return 0
}

// collectCommandNames dynamically gathers all top-level command names
func collectCommandNames(c *Command) []string {
	var names []string
	visited := make(map[*Command]bool)
	for k, sub := range c.Subs {
		if visited[sub] {
			continue
		}
		visited[sub] = true
		primary := strings.Split(sub.Use, " ")[0]
		if k != primary {
			continue
		}
		names = append(names, primary)
	}
	return names
}

var RootCmd = &Command{
	Use:              "httli",
	Short:            "A single Go binary, colorful HTTP CLI tool",
	Long:             "Httli is a single Go binary, colorful command-line HTTP client\nfor developers who want Postman-like workflows in the terminal.",
	ShowRequestFlags: true,
}

// Execute dispatches args from package main (for backwards compatibility).
func Execute(args []string) {
	if code := ExecuteWithCode(args); code != 0 {
		os.Exit(code)
	}
}

// ExecuteWithCode extracts global flags (--workspace / --workspace-dir), configures storage, and dispatches to subcommands.
func ExecuteWithCode(args []string) int {
	storage.SetWorkspaceDir("")

	// Separate --workspace-dir unconditionally; only strip --workspace globally when not invoking
	// server/login subcommands where --workspace identifies a server workspace slug or ID.
	wsDirFlag, cleanArgs, dirErr := extractWorkspaceDirFlag(args)
	if dirErr != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", dirErr)
		return 1
	}

	subCmdName := firstNonFlagToken(cleanArgs)
	if wsDirFlag != "" {
		storage.SetWorkspaceDir(wsDirFlag)
	} else if subCmdName != "server" && subCmdName != "login" {
		wsFlag, stripped, wsErr := workspace.ParseWorkspaceFlag(cleanArgs)
		if wsErr != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", wsErr)
			return 1
		}
		cleanArgs = stripped
		if wsFlag != "" {
			storage.SetWorkspaceDir(wsFlag)
		}
	}

	if err := config.LoadGlobalConfig(); err != nil {
		// Soft fail
	}

	if len(cleanArgs) == 0 {
		return RootCmd.ExecuteWithCode(cleanArgs)
	}

	arg := cleanArgs[0]

	if arg == "--version" || arg == "-V" {
		return VersionCmd.ExecuteWithCode(cleanArgs[1:])
	}

	// Support positional URL directly or @conn/path syntax (never expand bare /path arguments).
	if config.IsLikelyURLTarget(arg) || strings.HasPrefix(strings.TrimSpace(arg), "@") {
		return RequestSendCmd.ExecuteWithCode(cleanArgs)
	}

	// If it starts with a flag (dash), treat as a direct request unless asking for top-level help
	if strings.HasPrefix(arg, "-") {
		if isHelp(arg) {
			RootCmd.PrintHelp()
			return 0
		}
		return RequestSendCmd.ExecuteWithCode(cleanArgs)
	}

	// Delegate to recursive dispatch
	return RootCmd.ExecuteWithCode(cleanArgs)
}

func firstNonFlagToken(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return ""
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && (config.IsValueFlag(a) || a == "--workspace" || a == "--workspace-dir" || a == "--server" || a == "--token" || a == "--db" || a == "--audit" || a == "--addr" || a == "--slug") && i+1 < len(args) {
				i++
			}
			continue
		}
		return a
	}
	return ""
}

func extractWorkspaceDirFlag(args []string) (dir string, remaining []string, err error) {
	remaining = make([]string, 0, len(args))
	stop := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if stop {
			remaining = append(remaining, a)
			continue
		}
		if a == "--" {
			stop = true
			remaining = append(remaining, a)
			continue
		}
		if a == "--workspace-dir" {
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--workspace-dir requires a directory path")
			}
			val := strings.TrimSpace(args[i+1])
			if val == "" {
				return "", nil, fmt.Errorf("--workspace-dir cannot be empty")
			}
			dir = val
			i++
			continue
		}
		if strings.HasPrefix(a, "--workspace-dir=") {
			val := strings.TrimSpace(strings.TrimPrefix(a, "--workspace-dir="))
			if val == "" {
				return "", nil, fmt.Errorf("--workspace-dir cannot be empty")
			}
			dir = val
			continue
		}
		remaining = append(remaining, a)
	}
	return dir, remaining, nil
}

func findClosestCommand(arg string, subs map[string]*Command) string {
	best := ""
	minDist := 3
	for name := range subs {
		dist := levenshtein(arg, name)
		if dist < minDist {
			minDist = dist
			best = name
		}
	}
	return best
}

func levenshtein(s, t string) int {
	d := make([][]int, len(s)+1)
	for i := range d {
		d[i] = make([]int, len(t)+1)
	}
	for i := 0; i <= len(s); i++ {
		d[i][0] = i
	}
	for j := 0; j <= len(t); j++ {
		d[0][j] = j
	}
	for i := 1; i <= len(s); i++ {
		for j := 1; j <= len(t); j++ {
			cost := 1
			if s[i-1] == t[j-1] {
				cost = 0
			}
			nx := d[i-1][j] + 1
			ny := d[i][j-1] + 1
			nxy := d[i-1][j-1] + cost
			m := nx
			if ny < m {
				m = ny
			}
			if nxy < m {
				m = nxy
			}
			d[i][j] = m
		}
	}
	return d[len(s)][len(t)]
}

func init() {
	// Override default Run to handle flag-only invocations
	RootCmd.RunE = func(args []string) error {
		if len(args) > 0 && strings.HasPrefix(args[0], "-") {
			return runtime.NewExitError(RequestSendCmd.ExecuteWithCode(args), nil)
		}

		// Check for unknown commands and suggest
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			suggestion := findClosestCommand(args[0], RootCmd.Subs)
			fmt.Fprintf(os.Stderr, "Error: unknown command %q for \"httli\"\n", args[0])
			if suggestion != "" {
				fmt.Fprintf(os.Stderr, "\nDid you mean this?\n\t%s\n", suggestion)
			}
			fmt.Fprintf(os.Stderr, "\nRun 'httli --help' for usage.\n")
			return runtime.NewExitError(1, nil)
		}

		RootCmd.PrintHelp()
		return nil
	}
}
