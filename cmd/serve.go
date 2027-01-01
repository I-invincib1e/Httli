package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/auth"
	"github.com/I-invincib1e/httli/internal/client"
	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/conn"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/server"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/store"
)

func defaultServerDBPath() string {
	ws, err := storage.ResolveWorkspace()
	if err == nil && ws != nil {
		return filepath.Join(ws.Root, "httli.db")
	}
	return filepath.Join(".httli", "httli.db")
}

func openServerBoltStore(dbPath, auditPath string) (*store.BoltStore, *store.Vault, error) {
	vault, err := store.NewVaultFromEnv()
	if err != nil {
		return nil, nil, err
	}
	bs, err := openServerBoltStoreWithVault(dbPath, auditPath, vault)
	if err != nil {
		return nil, nil, err
	}
	return bs, vault, nil
}

func openServerBoltStoreWithVault(dbPath, auditPath string, vault *store.Vault) (*store.BoltStore, error) {
	if strings.TrimSpace(dbPath) == "" {
		dbPath = defaultServerDBPath()
	}
	var al *store.AuditLogger
	var err error
	if strings.TrimSpace(auditPath) != "" {
		al, err = store.NewAuditLogger(auditPath)
		if err != nil {
			return nil, err
		}
	}
	bs, err := store.NewBoltStore(dbPath, vault, al)
	if err != nil {
		if al != nil {
			_ = al.Close()
		}
		return nil, err
	}
	return bs, nil
}

var ServeCmd = &Command{
	Use:   "serve",
	Short: "Start the self-hosted Httli HTTP/SSE API server",
	Long: `Start a single-binary multi-user Httli HTTP/SSE API server backed by bbolt + envelope Vault.

Requires HTTLI_MASTER_KEY (32-byte hex or base64 key) on startup.`,
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli serve", flag.ContinueOnError)
		addr := fs.String("addr", ":8080", "Listen address")
		dbPath := fs.String("db", "", "Path to bbolt database file")
		auditPath := fs.String("audit", "", "Path to append-only JSONL audit log")
		trustProxy := fs.Bool("trust-proxy", false, "Trust X-Forwarded-For / X-Real-IP headers")
		tlsCert := fs.String("tls-cert", "", "Path to TLS certificate PEM file (requires --tls-key)")
		tlsKey := fs.String("tls-key", "", "Path to TLS private key PEM file (requires --tls-cert)")
		allowHosts := fs.String("allow-hosts", "", "Server-wide outbound host allowlist")
		maxBytes := fs.Int64("max-bytes", 1<<20, "Maximum buffered upstream response bytes")
		readOnly := fs.Bool("read-only", false, "Restrict executed requests to GET, HEAD, and OPTIONS")
		noUI := fs.Bool("no-ui", false, "Disable embedded read-only/runner Web UI on / and /ui/*")
		oidcIssuer := fs.String("oidc-issuer", os.Getenv("HTTLI_OIDC_ISSUER"), "OIDC issuer URL")
		oidcClientID := fs.String("oidc-client-id", os.Getenv("HTTLI_OIDC_CLIENT_ID"), "OIDC client ID")
		oidcSecret := fs.String("oidc-client-secret", os.Getenv("HTTLI_OIDC_CLIENT_SECRET"), "OIDC client secret")
		oidcRedirect := fs.String("oidc-redirect-url", os.Getenv("HTTLI_OIDC_REDIRECT_URL"), "OIDC callback URL")
		oidcAllowInsecureHTTP := fs.Bool("oidc-allow-insecure-http", strings.EqualFold(strings.TrimSpace(os.Getenv("HTTLI_OIDC_ALLOW_INSECURE_HTTP")), "true"), "Allow http:// OIDC URLs and private IPs for local development only")
		bootstrapAdmin := fs.String("bootstrap-admin", "", "Create initial admin account if absent (user:password)")
		bootstrapWS := fs.String("bootstrap-workspace", "", "Create initial workspace if absent (slug)")
		var cidrStrings []string
		fs.Func("allow-cidr", "Allow private CIDR in strict SSRF mode (repeatable; loopback/IMDS stay blocked)", func(v string) error {
			cidrStrings = append(cidrStrings, v)
			return nil
		})
		var trustedProxyCIDRStrings []string
		fs.Func("trusted-proxy-cidr", "Trusted reverse-proxy CIDR for X-Forwarded-For / X-Real-IP resolution (repeatable)", func(v string) error {
			trustedProxyCIDRStrings = append(trustedProxyCIDRStrings, v)
			return nil
		})
		if err := fs.Parse(args); err != nil {
			return err
		}

		certPath := strings.TrimSpace(*tlsCert)
		keyPath := strings.TrimSpace(*tlsKey)
		if (certPath == "") != (keyPath == "") {
			return fmt.Errorf("--tls-cert and --tls-key must be provided together")
		}

		trustedProxyCIDRs, err := parseTrustedProxyCIDRs(trustedProxyCIDRStrings)
		if err != nil {
			return err
		}

		allowedCIDRs, err := parseAllowedCIDRs(cidrStrings)
		if err != nil {
			return err
		}

		bs, vault, err := openServerBoltStore(*dbPath, *auditPath)
		if err != nil {
			return err
		}
		defer bs.Close()
		if al := bs.AuditLogger(); al != nil {
			defer al.Close()
		}

		scrubber := redact.NewScrubber(nil)
		if bs.AuditLogger() != nil {
			bs.AuditLogger().SetScrubber(scrubber)
		}

		signingKey, err := vault.DeriveSubkey("httli-session-jwt-signing-v1")
		if err != nil {
			return err
		}

		var oidcCfg *auth.OIDCConfig
		if strings.TrimSpace(*oidcIssuer) != "" && strings.TrimSpace(*oidcClientID) != "" && strings.TrimSpace(*oidcRedirect) != "" {
			oidcPolicy := domain.SecurityPolicy{
				Mode:             domain.ModeServer,
				SSRFMode:         domain.SSRFModeStrict,
				AllowInsecureTLS: false,
			}
			if *oidcAllowInsecureHTTP {
				oidcPolicy.SSRFMode = domain.SSRFModeOff
			}
			oidcHTTPClient, cliErr := client.NewSafeClientBuilder().
				WithTimeout(10 * time.Second).
				WithDialGuard(oidcPolicy).
				WithRedirectPolicy(nil).
				Build()
			if cliErr != nil {
				return fmt.Errorf("build OIDC HTTP client: %w", cliErr)
			}
			oidcCfg = &auth.OIDCConfig{
				Issuer:            strings.TrimSpace(*oidcIssuer),
				ClientID:          strings.TrimSpace(*oidcClientID),
				ClientSecret:      redact.NewSecretString(strings.TrimSpace(*oidcSecret)),
				RedirectURL:       strings.TrimSpace(*oidcRedirect),
				AllowInsecureHTTP: *oidcAllowInsecureHTTP,
				HTTPClient:        oidcHTTPClient,
			}
		}

		authSvc, err := auth.NewService(auth.Config{
			Store:      bs,
			SigningKey: signingKey,
			OIDC:       oidcCfg,
		})
		if err != nil {
			return err
		}

		if err := maybeBootstrapServer(context.Background(), bs, authSvc, *bootstrapAdmin, *bootstrapWS); err != nil {
			return err
		}

		runner, err := app.NewCollectionRunner(app.RunnerConfig{Store: bs})
		if err != nil {
			return err
		}

		srv, err := server.NewServer(server.Config{
			Store:             bs,
			Auth:              authSvc,
			Runner:            runner,
			Scrubber:          scrubber,
			TrustProxyHeaders: *trustProxy,
			TrustedProxyCIDRs: trustedProxyCIDRs,
			TLSCertFile:       certPath,
			TLSKeyFile:        keyPath,
			DisableWebUI:      *noUI,
			BasePolicy: domain.SecurityPolicy{
				Mode:                 domain.ModeServer,
				SSRFMode:             domain.SSRFModeStrict,
				AllowedHosts:         strings.TrimSpace(*allowHosts),
				AllowedCIDRs:         allowedCIDRs,
				ReadOnly:             *readOnly,
				MaxBufferedBodyBytes: *maxBytes,
			},
		})
		if err != nil {
			return err
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()

		fmt.Fprintf(os.Stderr, "Httli server listening on %s\n", *addr)
		return srv.ListenAndServe(ctx, *addr)
	},
}

func parseTrustedProxyCIDRs(rawCIDRs []string) ([]netip.Prefix, error) {
	if len(rawCIDRs) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(rawCIDRs))
	for _, raw := range rawCIDRs {
		for _, part := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			p, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid --trusted-proxy-cidr %q: %w", trimmed, err)
			}
			prefixes = append(prefixes, p)
		}
	}
	return prefixes, nil
}

func maybeBootstrapServer(ctx context.Context, bs *store.BoltStore, authSvc *auth.Service, adminSpec, wsSlug string) error {
	var adminUser *domain.User
	if strings.TrimSpace(adminSpec) != "" {
		uname, pw, ok := strings.Cut(adminSpec, ":")
		uname = strings.TrimSpace(uname)
		if !ok || uname == "" || pw == "" {
			return fmt.Errorf("--bootstrap-admin must be in 'username:password' format")
		}
		existing, err := bs.GetUserByUsername(ctx, uname)
		if err == nil {
			adminUser = existing
		} else if errors.Is(err, domain.ErrNotFound) {
			pwHash, hErr := authSvc.HashPassword(pw)
			if hErr != nil {
				return hErr
			}
			now := time.Now().UTC()
			u := domain.User{
				ID:           "usr_" + uname,
				Username:     uname,
				Email:        uname + "@local",
				DisplayName:  uname,
				PasswordHash: pwHash,
				SystemRole:   domain.RoleAdmin,
				CreatedAt:    now,
				UpdatedAt:    now,
			}
			if cErr := bs.CreateUser(ctx, u); cErr != nil {
				return cErr
			}
			adminUser = &u
		} else {
			return err
		}
	}

	if slug := strings.TrimSpace(wsSlug); slug != "" {
		var ws *domain.Workspace
		existing, err := bs.GetWorkspace(ctx, slug)
		if err == nil {
			ws = existing
		} else if errors.Is(err, domain.ErrNotFound) {
			now := time.Now().UTC()
			w := domain.Workspace{
				ID:        "ws_" + slug,
				Slug:      slug,
				Name:      slug,
				CreatedAt: now,
				UpdatedAt: now,
			}
			if cErr := bs.CreateWorkspace(ctx, w); cErr != nil {
				return cErr
			}
			ws = &w
		} else {
			return err
		}
		if adminUser != nil && ws != nil {
			now := time.Now().UTC()
			if err := bs.SetEnvMembership(ctx, domain.EnvMembership{
				WorkspaceID: ws.ID,
				UserID:      adminUser.ID,
				EnvName:     "*",
				Role:        domain.RoleOwner,
				CreatedAt:   now,
				UpdatedAt:   now,
			}); err != nil {
				return fmt.Errorf("grant owner membership to bootstrap admin %q: %w", adminUser.Username, err)
			}
		}
	}
	return nil
}

// --- Server Admin CLI Commands (httli server ...) ---

var ServerAdminCmd = &Command{
	Use:   "server",
	Short: "Manage self-hosted bbolt server database (users, workspaces, RBAC, secrets, sync)",
}

var ServerWorkspaceCmd = &Command{
	Use:   "workspace-create",
	Short: "Create a workspace in the server bbolt database",
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli server workspace-create", flag.ContinueOnError)
		dbPath := fs.String("db", "", "Path to bbolt database")
		slug := fs.String("slug", "", "Workspace slug (required)")
		name := fs.String("name", "", "Display name")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if strings.TrimSpace(*slug) == "" {
			return fmt.Errorf("--slug is required")
		}
		bs, _, err := openServerBoltStore(*dbPath, "")
		if err != nil {
			return err
		}
		defer bs.Close()

		displayName := strings.TrimSpace(*name)
		if displayName == "" {
			displayName = strings.TrimSpace(*slug)
		}
		now := time.Now().UTC()
		w := domain.Workspace{
			ID:        "ws_" + strings.TrimSpace(*slug),
			Slug:      strings.TrimSpace(*slug),
			Name:      displayName,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := bs.CreateWorkspace(context.Background(), w); err != nil {
			return err
		}
		fmt.Printf("Created workspace id=%s slug=%s\n", w.ID, w.Slug)
		return nil
	},
}

var ServerUserCmd = &Command{
	Use:   "user-create",
	Short: "Create a user account in the server bbolt database",
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli server user-create", flag.ContinueOnError)
		dbPath := fs.String("db", "", "Path to bbolt database")
		username := fs.String("username", "", "Username (required)")
		email := fs.String("email", "", "Email address")
		password := fs.String("password", "", "Password (required)")
		role := fs.String("role", domain.RoleRunner, "System role (owner|admin|editor|runner|viewer)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if strings.TrimSpace(*username) == "" || *password == "" {
			return fmt.Errorf("--username and --password are required")
		}
		if !auth.IsValidRole(strings.TrimSpace(*role)) {
			return fmt.Errorf("invalid role %q", *role)
		}
		bs, _, err := openServerBoltStore(*dbPath, "")
		if err != nil {
			return err
		}
		defer bs.Close()

		hash, err := auth.HashPassword(*password)
		if err != nil {
			return err
		}
		em := strings.TrimSpace(*email)
		if em == "" {
			em = strings.TrimSpace(*username) + "@local"
		}
		now := time.Now().UTC()
		u := domain.User{
			ID:           "usr_" + strings.TrimSpace(*username),
			Username:     strings.TrimSpace(*username),
			Email:        em,
			PasswordHash: hash,
			SystemRole:   strings.TrimSpace(*role),
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := bs.CreateUser(context.Background(), u); err != nil {
			return err
		}
		fmt.Printf("Created user id=%s username=%s role=%s\n", u.ID, u.Username, u.SystemRole)
		return nil
	},
}

var ServerMemberCmd = &Command{
	Use:   "member-set",
	Short: "Assign a user's RBAC role for a workspace environment",
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli server member-set", flag.ContinueOnError)
		dbPath := fs.String("db", "", "Path to bbolt database")
		wsID := fs.String("workspace", "", "Workspace ID or slug (required)")
		username := fs.String("user", "", "Username or user ID (required)")
		envName := fs.String("env", "*", "Environment name or '*'")
		role := fs.String("role", "", "RBAC role (owner|admin|editor|runner|viewer)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *wsID == "" || *username == "" || *role == "" {
			return fmt.Errorf("--workspace, --user, and --role are required")
		}
		if !auth.IsValidRole(*role) {
			return fmt.Errorf("invalid role %q", *role)
		}
		bs, _, err := openServerBoltStore(*dbPath, "")
		if err != nil {
			return err
		}
		defer bs.Close()

		ctx := context.Background()
		ws, err := bs.GetWorkspace(ctx, *wsID)
		if err != nil {
			return err
		}
		uid := *username
		if u, uErr := bs.GetUserByUsername(ctx, *username); uErr == nil {
			uid = u.ID
		}
		now := time.Now().UTC()
		if err := bs.SetEnvMembership(ctx, domain.EnvMembership{
			WorkspaceID: ws.ID,
			UserID:      uid,
			EnvName:     strings.TrimSpace(*envName),
			Role:        strings.TrimSpace(*role),
			CreatedAt:   now,
			UpdatedAt:   now,
		}); err != nil {
			return err
		}
		fmt.Printf("Set role %s for %s in %s (%s)\n", *role, uid, ws.Slug, *envName)
		return nil
	},
}

var ServerSyncCmd = &Command{
	Use:   "sync",
	Short: "Sync local .httli collections and connections into the server bbolt store",
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli server sync", flag.ContinueOnError)
		dbPath := fs.String("db", "", "Path to bbolt database")
		wsID := fs.String("workspace", "", "Target server workspace ID or slug (required)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if strings.TrimSpace(*wsID) == "" {
			return fmt.Errorf("--workspace is required")
		}

		localWS, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		bs, _, err := openServerBoltStore(*dbPath, "")
		if err != nil {
			return err
		}
		defer bs.Close()

		ctx := context.Background()
		targetWS, err := bs.GetWorkspace(ctx, *wsID)
		if err != nil {
			return err
		}

		colCount := 0
		if data, rErr := os.ReadFile(localWS.CollectionsPath()); rErr == nil {
			colStorage, decErr := collections.DecodeDomainStorage(data)
			if decErr != nil {
				return decErr
			}
			for fullName, rd := range colStorage.Requests {
				if err := collections.ValidateNoLiteralSecrets(collections.RequestData{
					Method:      rd.Method,
					URL:         rd.URL,
					Headers:     rd.Headers,
					Body:        rd.Body,
					BearerToken: rd.BearerToken,
					BasicAuth:   rd.BasicAuth,
				}); err != nil {
					return fmt.Errorf("request %q: %w", fullName, err)
				}
				cid, rid := app.SplitCollectionRequestName(fullName)
				if err := bs.PutCollectionRequest(ctx, targetWS.ID, cid, rid, rd); err != nil {
					return err
				}
				colCount++
			}
		} else if !errors.Is(rErr, os.ErrNotExist) {
			return rErr
		}

		connCount := 0
		if cf, cErr := conn.LoadConnectionsFile(localWS.ConnectionsPath()); cErr == nil {
			for _, prof := range cf.Connections {
				if err := conn.ValidateProfile(prof); err != nil {
					return err
				}
				if err := bs.PutConnection(ctx, targetWS.ID, prof); err != nil {
					return err
				}
				connCount++
			}
		} else if !errors.Is(cErr, os.ErrNotExist) {
			return cErr
		}

		fmt.Printf("Synced %d request(s) and %d connection(s) into workspace %s\n", colCount, connCount, targetWS.Slug)
		return nil
	},
}

var ServerSecretPutCmd = &Command{
	Use:   "secret-put",
	Short: "Write an encrypted secret directly into the server bbolt store",
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli server secret-put", flag.ContinueOnError)
		dbPath := fs.String("db", "", "Path to bbolt database")
		wsID := fs.String("workspace", "", "Target server workspace ID or slug (required)")
		envName := fs.String("env", "", "Environment name (required)")
		key := fs.String("key", "", "Variable name (required)")
		val := fs.String("value", "", "Variable value (required)")
		adminOnly := fs.Bool("admin-only", false, "Restrict plaintext reveal to admin/owner")
		plain := fs.Bool("plain", false, "Store as non-secret plaintext config")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *wsID == "" || *envName == "" || *key == "" {
			return fmt.Errorf("--workspace, --env, and --key are required")
		}
		bs, _, err := openServerBoltStore(*dbPath, "")
		if err != nil {
			return err
		}
		defer bs.Close()

		ctx := context.Background()
		ws, err := bs.GetWorkspace(ctx, *wsID)
		if err != nil {
			return err
		}
		if err := bs.PutEnvVar(ctx, domain.EnvVarRecord{
			WorkspaceID: ws.ID,
			EnvName:     strings.TrimSpace(*envName),
			Scope:       domain.ScopeShared,
			Key:         strings.TrimSpace(*key),
			IsSecret:    !*plain,
			AdminOnly:   *adminOnly,
			PlainValue:  *val,
			UpdatedBy:   "cli-admin",
			UpdatedAt:   time.Now().UTC(),
		}); err != nil {
			return err
		}
		fmt.Printf("Stored variable %s in %s (%s)\n", *key, ws.Slug, *envName)
		return nil
	},
}

var ServerRotateKEKCmd = &Command{
	Use:   "rotate-kek",
	Short: "Re-wrap all workspace DEKs under a new 32-byte master key",
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli server rotate-kek", flag.ContinueOnError)
		dbPath := fs.String("db", "", "Path to bbolt database")
		auditPath := fs.String("audit", "", "Path to append-only JSONL audit log")
		oldMasterKey := fs.String("old-master-key", "", "Current 32-byte master key (defaults to HTTLI_MASTER_KEY)")
		newMasterKey := fs.String("new-master-key", "", "New 32-byte master key (hex or base64)")
		newMasterKeyEnv := fs.String("new-master-key-env", "HTTLI_NEW_MASTER_KEY", "Environment variable containing the new 32-byte master key")
		if err := fs.Parse(args); err != nil {
			return err
		}

		rawNew := strings.TrimSpace(*newMasterKey)
		if rawNew == "" {
			envName := strings.TrimSpace(*newMasterKeyEnv)
			if envName == "" {
				envName = "HTTLI_NEW_MASTER_KEY"
			}
			rawNew = strings.TrimSpace(os.Getenv(envName))
		}
		if rawNew == "" {
			return fmt.Errorf("--new-master-key or %s is required", *newMasterKeyEnv)
		}
		newKeyBytes, err := store.ParseMasterKey(rawNew)
		if err != nil {
			return fmt.Errorf("invalid new master key: %w", err)
		}
		defer func() {
			for i := range newKeyBytes {
				newKeyBytes[i] = 0
			}
		}()

		var oldVault *store.Vault
		if rawOld := strings.TrimSpace(*oldMasterKey); rawOld != "" {
			oldKeyBytes, kErr := store.ParseMasterKey(rawOld)
			if kErr != nil {
				return fmt.Errorf("invalid old master key: %w", kErr)
			}
			defer func() {
				for i := range oldKeyBytes {
					oldKeyBytes[i] = 0
				}
			}()
			oldVault, err = store.NewVault(oldKeyBytes)
		} else {
			oldVault, err = store.NewVaultFromEnv()
		}
		if err != nil {
			return err
		}

		bs, err := openServerBoltStoreWithVault(*dbPath, *auditPath, oldVault)
		if err != nil {
			return err
		}
		defer bs.Close()
		if al := bs.AuditLogger(); al != nil {
			defer al.Close()
		}

		rotated, err := bs.RotateKEK(context.Background(), newKeyBytes)
		if err != nil {
			return err
		}
		fmt.Printf("Rotated master KEK across %d workspace(s)\n", rotated)
		return nil
	},
}

func init() {
	RootCmd.AddCommand(ServeCmd)
	ServerAdminCmd.Run = func(args []string) { ServerAdminCmd.PrintHelp() }
	ServerAdminCmd.AddCommand(ServerWorkspaceCmd)
	ServerAdminCmd.AddCommand(ServerUserCmd)
	ServerAdminCmd.AddCommand(ServerMemberCmd)
	ServerAdminCmd.AddCommand(ServerSyncCmd)
	ServerAdminCmd.AddCommand(ServerSecretPutCmd)
	ServerAdminCmd.AddCommand(ServerRotateKEKCmd)
	RootCmd.AddCommand(ServerAdminCmd)
}

var _ = json.Marshal
