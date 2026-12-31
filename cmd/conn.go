package cmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/storage"
)

var ConnCmd = &Command{
	Use:     "conn",
	Short:   "Manage origin-locked connection profiles",
	Long:    "List, inspect, add, and delete named connection profiles in .httli/connections.json.",
	Aliases: []string{"connection"},
}

var ConnListCmd = &Command{
	Use:   "list",
	Short: "List configured connection profiles",
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli conn list", flag.ContinueOnError)
		format := fs.String("format", "", "Output format ('json')")
		if err := fs.Parse(args); err != nil {
			return err
		}

		cf, err := conn.LoadDefaultConnections()
		if err != nil {
			return err
		}
		res := conn.NewConnectionResolver(cf)
		sums := res.Summaries()
		if *format == "json" {
			data, err := json.MarshalIndent(sums, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(data))
			return nil
		}
		if len(sums) == 0 {
			fmt.Println("No connection profiles found. Use 'httli conn add <name> --base-url <url>' to create one.")
			return nil
		}
		fmt.Println("Connection Profiles:")
		for _, s := range sums {
			envPart := ""
			if s.DefaultEnv != "" {
				envPart = fmt.Sprintf(" env=%s", s.DefaultEnv)
			}
			fmt.Printf("  - %-16s %s [auth=%s%s]\n", s.Name, s.Origin, s.AuthType, envPart)
		}
		return nil
	},
}

var ConnShowCmd = &Command{
	Use:   "show",
	Short: "Show a connection profile",
	RunE: func(args []string) error {
		if len(args) < 1 {
			return fmt.Errorf("usage: httli conn show <name>")
		}
		cf, err := conn.LoadDefaultConnections()
		if err != nil {
			return err
		}
		res := conn.NewConnectionResolver(cf)
		prof, ok := res.Get(args[0])
		if !ok {
			return fmt.Errorf("connection %q not found", args[0])
		}
		data, err := json.MarshalIndent(prof, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	},
}

var ConnAddCmd = &Command{
	Use:   "add",
	Short: "Add or update a connection profile",
	Long: `Add an origin-locked connection profile to .httli/connections.json.

Examples:
  httli conn add prod --base-url https://api.example.com --auth-type bearer --token-ref API_TOKEN
  httli conn add local --base-url http://127.0.0.1:8080 --allow-local-dev --env dev`,
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("add or update connection profiles"); err != nil {
			return err
		}
		name, flagArgs := config.SplitPositionalAndFlags(args)
		if name == "" {
			return fmt.Errorf("usage: httli conn add <name> --base-url <url> [flags]")
		}

		fs := flag.NewFlagSet("httli conn add", flag.ContinueOnError)
		baseURL := fs.String("base-url", "", "Canonical base URL (e.g. https://api.example.com)")
		defEnv := fs.String("env", "", "Default environment name when executing this connection")
		authType := fs.String("auth-type", "none", "Auth type: none, bearer, basic, api_key, oauth2_cc, collection_login")
		tokenRef := fs.String("token-ref", "", "Env var name holding bearer token or API key")
		basicRef := fs.String("basic-ref", "", "Env var name holding user:pass")
		headerName := fs.String("header-name", "", "Header name for api_key or custom auth")
		tokenURL := fs.String("token-url", "", "OAuth2 token endpoint URL")
		clientIDRef := fs.String("client-id-ref", "", "Env var name holding OAuth2 client ID")
		clientSecretRef := fs.String("client-secret-ref", "", "Env var name holding OAuth2 client secret")
		loginCol := fs.String("login-collection", "", "Collection request path for collection_login")
		captureVar := fs.String("capture-var", "", "JSON path for collection_login token capture")
		refresh401 := fs.Bool("refresh-on-401", false, "Auto-refresh once via singleflight on HTTP 401")
		allowHTTPAuth := fs.Bool("allow-http-auth", false, "Allow sending credentials over plaintext HTTP")
		allowLocalDev := fs.Bool("allow-local-dev", false, "Allow loopback overrides for privileged dev roles")
		cacert := fs.String("cacert", "", "Custom CA certificate PEM path")
		allowedHosts := fs.String("allow-hosts", "", "Comma-separated host allowlist")
		readOnly := fs.Bool("read-only", false, "Restrict this connection to read-only methods")
		var headerFlags []string
		fs.Func("H", "Default header Key:Value (repeatable)", func(s string) error {
			headerFlags = append(headerFlags, s)
			return nil
		})
		fs.Func("header", "Default header Key:Value (repeatable)", func(s string) error {
			headerFlags = append(headerFlags, s)
			return nil
		})

		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if strings.TrimSpace(*baseURL) == "" {
			return fmt.Errorf("--base-url is required")
		}
		headers, err := config.ParseHeaderList(headerFlags)
		if err != nil {
			return err
		}

		prof := domain.ConnectionProfile{
			Name:          name,
			BaseURL:       strings.TrimSpace(*baseURL),
			DefaultEnv:    strings.TrimSpace(*defEnv),
			Headers:       headers,
			AllowedHosts:  strings.TrimSpace(*allowedHosts),
			ReadOnly:      *readOnly,
			AllowLocalDev: *allowLocalDev,
		}
		if strings.TrimSpace(*authType) != "" && !strings.EqualFold(strings.TrimSpace(*authType), "none") {
			prof.Auth = &domain.AuthProfile{
				Type:            strings.TrimSpace(*authType),
				TokenRef:        strings.TrimSpace(*tokenRef),
				BasicRef:        strings.TrimSpace(*basicRef),
				HeaderName:      strings.TrimSpace(*headerName),
				TokenURL:        strings.TrimSpace(*tokenURL),
				ClientIDRef:     strings.TrimSpace(*clientIDRef),
				ClientSecretRef: strings.TrimSpace(*clientSecretRef),
				LoginCollection: strings.TrimSpace(*loginCol),
				CaptureTokenVar: strings.TrimSpace(*captureVar),
				RefreshOn401:    *refresh401,
				AllowHTTPAuth:   *allowHTTPAuth,
			}
		}
		if strings.TrimSpace(*cacert) != "" {
			prof.TLS = &domain.TLSProfile{CACert: strings.TrimSpace(*cacert)}
		}
		if err := conn.ValidateProfile(prof); err != nil {
			return err
		}

		cf, err := conn.LoadDefaultConnections()
		if err != nil {
			return err
		}
		if cf.Connections == nil {
			cf.Connections = make(map[string]domain.ConnectionProfile)
		}
		cf.Connections[prof.Name] = prof

		path := storage.ConnectionsPath()
		if err := conn.SaveConnectionsFile(path, cf); err != nil {
			return err
		}
		fmt.Printf("Saved connection '%s' (%s)\n", prof.Name, prof.BaseURL)
		return nil
	},
}

var ConnDeleteCmd = &Command{
	Use:   "delete",
	Short: "Delete a connection profile",
	RunE: func(args []string) error {
		if err := requireWorkspaceEditorRole("delete connection profiles"); err != nil {
			return err
		}
		if len(args) < 1 {
			return fmt.Errorf("usage: httli conn delete <name>")
		}
		name := args[0]
		cf, err := conn.LoadDefaultConnections()
		if err != nil {
			return err
		}
		if _, ok := cf.Connections[name]; !ok {
			return fmt.Errorf("connection %q not found", name)
		}
		delete(cf.Connections, name)
		if err := conn.SaveConnectionsFile(storage.ConnectionsPath(), cf); err != nil {
			return err
		}
		fmt.Printf("Deleted connection '%s'\n", name)
		return nil
	},
}

func init() {
	ConnCmd.Run = func(args []string) { ConnCmd.PrintHelp() }
	ConnCmd.AddCommand(ConnListCmd)
	ConnCmd.AddCommand(ConnShowCmd)
	ConnCmd.AddCommand(ConnAddCmd)
	ConnCmd.AddCommand(ConnDeleteCmd)
	RootCmd.AddCommand(ConnCmd)
}
