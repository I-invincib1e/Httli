package cmd

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/mcp"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/store"
)

var MCPCmd = &Command{
	Use:   "mcp",
	Short: "Start a runner-locked stdio MCP server for AI agents",
	Long: `Expose saved Httli collections over Model Context Protocol (JSON-RPC 2.0 stdio).

Hard security locks enforced unconditionally:
  - Role locked to runner (no ad-hoc URLs, custom headers, bodies, or mutators)
  - Local file I/O disabled for request execution
  - Strict dial-time SSRF guard active
  - All tool responses and errors scrubbed for exact resolved secrets`,
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli mcp", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		envName := fs.String("env", "", "Default environment name when callers omit env_name")
		fs.StringVar(envName, "e", "", "Default environment name (short)")
		wsIDFlag := fs.String("workspace-id", "", "Workspace ID/slug (required with --db; pinned for session)")
		allowHosts := fs.String("allow-hosts", "", "Comma-separated host allowlist")
		maxBytes := fs.Int64("max-bytes", mcp.DefaultMaxBufferedBodyBytes, "Maximum buffered upstream body bytes")
		readOnly := fs.Bool("read-only", false, "Restrict executed requests to GET, HEAD, and OPTIONS")
		dbPath := fs.String("db", "", "Optional bbolt store path instead of local .httli workspace files")
		var cidrStrings []string
		fs.Func("allow-cidr", "Allow private CIDR in strict SSRF mode (repeatable; loopback/IMDS stay blocked)", func(v string) error {
			cidrStrings = append(cidrStrings, v)
			return nil
		})
		if err := fs.Parse(args); err != nil {
			return err
		}

		allowedCIDRs, err := parseAllowedCIDRs(cidrStrings)
		if err != nil {
			return err
		}

		var (
			wsStore  app.RequestStore
			wsID     = strings.TrimSpace(*wsIDFlag)
			scrubber *redact.Scrubber
			cleanup  func()
		)

		if strings.TrimSpace(*dbPath) != "" {
			if wsID == "" {
				return fmt.Errorf("--workspace-id is required when --db is set")
			}
			vault, err := store.NewVaultFromEnv()
			if err != nil {
				return err
			}
			bs, err := store.NewBoltStore(strings.TrimSpace(*dbPath), vault, nil)
			if err != nil {
				return err
			}
			cleanup = func() { _ = bs.Close() }
			ws, err := bs.GetWorkspace(context.Background(), wsID)
			if err != nil || ws == nil {
				_ = bs.Close()
				if err == nil {
					err = fmt.Errorf("workspace not found")
				}
				return fmt.Errorf("resolve workspace %q: %w", wsID, err)
			}
			wsID = ws.ID
			wsStore = bs
			scrubber = redact.NewScrubber(nil)
		} else {
			ws, err := storage.ResolveWorkspace()
			if err != nil {
				return err
			}
			ls, err := app.NewLocalStore(app.LocalStoreOptions{
				Workspace:       ws,
				DefaultEnv:      strings.TrimSpace(*envName),
				AllowProcessEnv: true,
			})
			if err != nil {
				return err
			}
			wsStore = ls
			if wsID != "" && wsID != ws.ID && wsID != "default" {
				return fmt.Errorf("workspace %q does not match resolved local workspace %q", wsID, ws.ID)
			}
			wsID = ws.ID
			scrubber = redact.NewScrubber(ls)
		}
		if cleanup != nil {
			defer cleanup()
		}

		runner, err := app.NewCollectionRunner(app.RunnerConfig{Store: wsStore})
		if err != nil {
			return err
		}

		srv := mcp.NewServer(wsStore, runner, scrubber, mcp.Options{
			WorkspaceID:          wsID,
			AllowCrossWorkspace:  false,
			UserID:               "mcp-runner",
			DefaultEnv:           strings.TrimSpace(*envName),
			MaxBufferedBodyBytes: *maxBytes,
			AllowedHosts:         strings.TrimSpace(*allowHosts),
			AllowedCIDRs:         allowedCIDRs,
			ReadOnly:             *readOnly,
		})

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()

		return srv.Serve(ctx, os.Stdin, os.Stdout)
	},
}

func parseAllowedCIDRs(cidrStrings []string) ([]netip.Prefix, error) {
	if len(cidrStrings) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(cidrStrings))
	for _, raw := range cidrStrings {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid --allow-cidr %q: %w", raw, err)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("overly broad --allow-cidr %q (/0) is prohibited", raw)
		}
		out = append(out, p)
	}
	return out, nil
}

func init() {
	RootCmd.AddCommand(MCPCmd)
}
