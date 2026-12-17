package cmd

import (
	"fmt"
	"os"
	"strings"
)

// Version is the current version string.
// Injected at build time via:
//
//	go build -ldflags "-X github.com/I-invincib1e/httli/cmd.Version=1.2.0" ./cmd/httli
var Version = "dev"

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
	Run: func(args []string) {
		fmt.Println(formatVersion(Version))
		os.Exit(0)
	},
}

func init() {
	RootCmd.AddCommand(VersionCmd)
}
