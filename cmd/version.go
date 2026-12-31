package cmd

import (
	"fmt"
	"runtime/debug"
	"strings"
)

// Version is the current version string.
// Injected at build time via:
//
//	go build -ldflags "-X github.com/I-invincib1e/httli/cmd.Version=1.2.0" ./cmd/httli
var Version = "dev"

func resolveVersion(explicit, buildInfoVersion string) string {
	v := strings.TrimSpace(explicit)
	if v == "" || v == "dev" {
		bv := strings.TrimSpace(buildInfoVersion)
		if bv != "" && bv != "(devel)" {
			return bv
		}
	}
	return v
}

func formatVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		v = "dev"
	}
	if len(v) >= 2 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return "httli v" + v[1:]
	}
	if v[0] >= '0' && v[0] <= '9' {
		return "httli v" + v
	}
	return "httli " + v
}

var VersionCmd = &Command{
	Use:   "version",
	Short: "Print the version of httli",
	RunE: func(args []string) error {
		raw := Version
		if raw == "" || raw == "dev" {
			if info, ok := debug.ReadBuildInfo(); ok {
				raw = resolveVersion(raw, info.Main.Version)
			}
		}
		fmt.Println(formatVersion(raw))
		return nil
	},
}

func init() {
	RootCmd.AddCommand(VersionCmd)
}
