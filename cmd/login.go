package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/I-invincib1e/httli/internal/app"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/styles"
	"github.com/I-invincib1e/httli/internal/workspace"
)

const remoteCredentialsFile = "remote.json"

type remoteCredentials struct {
	ServerURL string `json:"server_url"`
	Token     string `json:"token"`
	Workspace string `json:"workspace,omitempty"`
}

type remoteRunFlags struct {
	Remote            bool
	ServerURL         string
	Token             string
	Workspace         string
	AllowInsecureHTTP bool
}

func extractRemoteFlags(args []string) (remoteRunFlags, []string, error) {
	var out remoteRunFlags
	rem := make([]string, 0, len(args))
	stopFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if stopFlags {
			rem = append(rem, a)
			continue
		}
		if a == "--" {
			stopFlags = true
			rem = append(rem, a)
			continue
		}
		switch {
		case a == "--remote":
			out.Remote = true
		case strings.HasPrefix(a, "--remote="):
			v := strings.TrimPrefix(a, "--remote=")
			out.Remote = v == "" || strings.EqualFold(v, "true") || v == "1"
		case a == "--allow-insecure-http":
			out.AllowInsecureHTTP = true
		case strings.HasPrefix(a, "--allow-insecure-http="):
			v := strings.TrimPrefix(a, "--allow-insecure-http=")
			out.AllowInsecureHTTP = v == "" || strings.EqualFold(v, "true") || v == "1"
		case a == "--server":
			if i+1 >= len(args) {
				return out, nil, fmt.Errorf("--server requires a URL")
			}
			i++
			out.ServerURL = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "--server="):
			out.ServerURL = strings.TrimSpace(strings.TrimPrefix(a, "--server="))
		case a == "--token":
			if i+1 >= len(args) {
				return out, nil, fmt.Errorf("--token requires a bearer token or PAT")
			}
			i++
			out.Token = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "--token="):
			out.Token = strings.TrimSpace(strings.TrimPrefix(a, "--token="))
		case a == "--remote-workspace":
			if i+1 >= len(args) {
				return out, nil, fmt.Errorf("--remote-workspace requires a workspace ID or slug")
			}
			i++
			out.Workspace = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "--remote-workspace="):
			out.Workspace = strings.TrimSpace(strings.TrimPrefix(a, "--remote-workspace="))
		default:
			rem = append(rem, a)
		}
	}
	return out, rem, nil
}

var LoginCmd = &Command{
	Use:   "login",
	Short: "Authenticate with a self-hosted Httli server",
	RunE: func(args []string) error {
		fs := flag.NewFlagSet("httli login", flag.ContinueOnError)
		serverURL := fs.String("server", "", "Self-hosted Httli server base URL (required)")
		username := fs.String("username", "", "Username for password login")
		password := fs.String("password", "", "Password for password login")
		token := fs.String("token", "", "Personal Access Token (httli_pat_...) to store directly")
		wsSlug := fs.String("workspace", "", "Default remote workspace ID or slug")
		allowInsecureHTTP := fs.Bool("allow-insecure-http", false, "Allow sending credentials over non-loopback HTTP (unsafe)")
		if err := fs.Parse(args); err != nil {
			return err
		}

		base := strings.TrimRight(strings.TrimSpace(*serverURL), "/")
		if base == "" {
			return fmt.Errorf("--server is required")
		}
		if err := validateRemoteServerURL(base, *allowInsecureHTTP); err != nil {
			return err
		}

		tok := strings.TrimSpace(*token)
		if tok == "" {
			if strings.TrimSpace(*username) == "" || *password == "" {
				return fmt.Errorf("provide --token or both --username and --password")
			}
			payload, _ := json.Marshal(map[string]string{
				"username": strings.TrimSpace(*username),
				"password": *password,
			})
			hc := &http.Client{
				Timeout: 15 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			resp, err := hc.Post(base+"/v1/auth/login", "application/json", bytes.NewReader(payload))
			if err != nil {
				return fmt.Errorf("login request failed: %w", err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if resp.StatusCode >= 400 {
				return fmt.Errorf("login failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
			}
			var res struct {
				AccessToken string `json:"access_token"`
				Token       string `json:"token"`
			}
			if err := json.Unmarshal(body, &res); err != nil {
				return fmt.Errorf("unexpected login response from server")
			}
			tok = strings.TrimSpace(res.AccessToken)
			if tok == "" {
				tok = strings.TrimSpace(res.Token)
			}
			if tok == "" {
				return fmt.Errorf("unexpected login response from server")
			}
		}

		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		if err := ws.EnsureDirs(); err != nil {
			return err
		}
		creds := remoteCredentials{
			ServerURL: base,
			Token:     tok,
			Workspace: strings.TrimSpace(*wsSlug),
		}
		if err := workspace.AtomicWriteJSON(ws.PrivatePath(remoteCredentialsFile), creds); err != nil {
			return err
		}
		fmt.Printf("Logged in to %s (credentials saved with 0600 permissions)\n", base)
		return nil
	},
}

func resolveRemoteRequestSettings(runCfg *config.Config, remote remoteRunFlags) (remoteCredentials, string, *domain.SafeOverrides, error) {
	ws, err := storage.ResolveWorkspace()
	if err != nil {
		return remoteCredentials{}, "", nil, err
	}
	var creds remoteCredentials
	if data, rErr := workspace.ReadFileLocked(ws.PrivatePath(remoteCredentialsFile)); rErr == nil {
		_ = json.Unmarshal(data, &creds)
	}
	if remote.ServerURL != "" {
		creds.ServerURL = strings.TrimRight(remote.ServerURL, "/")
	}
	if remote.Token != "" {
		creds.Token = remote.Token
	}
	if remote.Workspace != "" {
		creds.Workspace = remote.Workspace
	}
	if creds.ServerURL == "" || creds.Token == "" {
		return remoteCredentials{}, "", nil, fmt.Errorf("remote server credentials not configured; run 'httli login --server <url>' or pass --server and --token")
	}
	if err := validateRemoteServerURL(creds.ServerURL, remote.AllowInsecureHTTP); err != nil {
		return remoteCredentials{}, "", nil, err
	}
	if creds.Workspace == "" {
		creds.Workspace = "default"
	}

	envName := strings.TrimSpace(runCfg.Env)
	if envName == "" {
		return remoteCredentials{}, "", nil, fmt.Errorf("-e/--env is required with --remote")
	}
	if err := runtime.ValidateEnvName(envName); err != nil {
		return remoteCredentials{}, "", nil, err
	}

	safe, mut := runtime.SplitConfigOverrides(runCfg)
	// -e/--env selects target env_name for /run, not a mutator override.
	mut.Env = nil
	if runtime.HasPrivilegedMutators(&mut) || hasUnsupportedRemoteFlags(runCfg) {
		return remoteCredentials{}, "", nil, &domain.PolicyError{
			Code: "REMOTE_MUTATOR_DENIED",
			Err:  fmt.Errorf("privileged mutators or local file/auth flags cannot be used in --remote collection runs"),
		}
	}
	return creds, envName, &safe, nil
}

func runRemoteCollectionRequest(fullName string, runCfg *config.Config, remote remoteRunFlags) error {
	creds, envName, safe, err := resolveRemoteRequestSettings(runCfg, remote)
	if err != nil {
		return err
	}

	colID, reqID := app.SplitCollectionRequestName(fullName)
	reqBody := map[string]interface{}{
		"collection_id": colID,
		"request_id":    reqID,
		"env_name":      envName,
		"stream":        runCfg.Stream,
		"overrides":     safe,
	}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/v1/workspaces/%s/run", strings.TrimRight(creds.ServerURL, "/"), url.PathEscape(creds.Workspace))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+creds.Token)
	httpReq.Header.Set("Content-Type", "application/json")
	if runCfg.Stream {
		httpReq.Header.Set("Accept", "text/event-stream")
	}

	var clientTimeout time.Duration
	if !runCfg.Stream {
		if runCfg.HasFlag("timeout") && runCfg.Timeout > 0 {
			clientTimeout = runCfg.Timeout
		} else {
			// Match server maxNonCLITimeout (2m) + framing slack so valid saved requests >30s don't abort client-side.
			clientTimeout = 125 * time.Second
		}
	}
	hc := &http.Client{
		Timeout: clientTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := hc.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("remote server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	isTTY := styles.IsWriterTTY(os.Stdout)

	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		lastStatusCode := 0
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				dataStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				if err := writeRemoteSSEChunk(os.Stdout, dataStr, runCfg, isTTY); err != nil {
					return err
				}
				var chunk domain.StreamChunk
				if json.Unmarshal([]byte(dataStr), &chunk) == nil && chunk.Summary != nil {
					lastStatusCode = chunk.Summary.StatusCode
				}
			}
		}
		if err := scanner.Err(); err != nil {
			return err
		}
		if runCfg.Fail && lastStatusCode >= 400 {
			return runtime.NewExitError(22, nil)
		}
		return nil
	}

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return err
	}
	return writeRemoteOutput(os.Stdout, rawResp, runCfg, isTTY)
}

func shouldSanitizeRemoteTerminal(runCfg *config.Config, isTTY bool) bool {
	if !isTTY {
		return false
	}
	if runCfg != nil && (runCfg.Raw || runCfg.Format == "json") {
		return false
	}
	return true
}

func writeRemoteSSEChunk(out io.Writer, dataStr string, runCfg *config.Config, isTTY bool) error {
	if out == nil {
		out = os.Stdout
	}
	if runCfg != nil && runCfg.Silent {
		return nil
	}
	sanitize := shouldSanitizeRemoteTerminal(runCfg, isTTY)
	_, err := fmt.Fprintln(out, sanitizeTerminalOutput(dataStr, sanitize))
	return err
}

func writeRemoteOutput(out io.Writer, rawResp []byte, runCfg *config.Config, isTTY bool) error {
	if out == nil {
		out = os.Stdout
	}
	var format string
	var raw, statusOnly, silent, fail bool
	if runCfg != nil {
		format = runCfg.Format
		raw = runCfg.Raw
		statusOnly = runCfg.StatusOnly
		silent = runCfg.Silent
		fail = runCfg.Fail
	}
	sanitize := shouldSanitizeRemoteTerminal(runCfg, isTTY)

	var parsed domain.RunResult
	if json.Unmarshal(rawResp, &parsed) == nil {
		if !silent {
			switch {
			case format == "json":
				pretty, err := json.MarshalIndent(parsed, "", "  ")
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintln(out, string(pretty)); err != nil {
					return err
				}
			case statusOnly:
				if _, err := fmt.Fprintln(out, parsed.StatusCode); err != nil {
					return err
				}
			case len(parsed.Body) > 0:
				bodyStr := sanitizeTerminalOutput(string(parsed.Body), sanitize)
				if raw {
					if _, err := io.WriteString(out, bodyStr); err != nil {
						return err
					}
				} else {
					if _, err := fmt.Fprintln(out, bodyStr); err != nil {
						return err
					}
				}
			}
		}
		if fail && parsed.StatusCode >= 400 {
			return runtime.NewExitError(22, nil)
		}
		return nil
	}

	if silent {
		return nil
	}
	text := sanitizeTerminalOutput(string(rawResp), sanitize)
	if raw {
		_, err := io.WriteString(out, text)
		return err
	}
	_, err := fmt.Fprintln(out, text)
	return err
}

// sanitizeTerminalOutput strips ANSI CSI/OSC/ESC escape sequences and ASCII/C1 control characters
// (normalizing \r\n and \r to \n while keeping \n and \t) when sanitize is true.
func sanitizeTerminalOutput(s string, sanitize bool) string {
	if !sanitize || s == "" {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		ch := s[i]
		if ch == 0x1b {
			i = skipESCSequence(s, i)
			continue
		}
		if ch == '\r' {
			if i+1 < len(s) && s[i+1] == '\n' {
				i += 2
			} else {
				i++
			}
			b.WriteByte('\n')
			continue
		}
		if ch == '\n' || ch == '\t' {
			b.WriteByte(ch)
			i++
			continue
		}
		if ch < 0x20 || ch == 0x7f {
			i++
			continue
		}
		if ch < 0x80 {
			b.WriteByte(ch)
			i++
			continue
		}

		if ch == 0x9b {
			i = skipCSISequence(s, i+1)
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if r == 0x009b {
			i = skipCSISequence(s, i+size)
			continue
		}
		if r >= 0x0080 && r <= 0x009f {
			i += size
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}

	return b.String()
}

func skipESCSequence(s string, escIdx int) int {
	i := escIdx + 1
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '[':
		return skipCSISequence(s, i+1)
	case ']', 'P', 'X', '^', '_':
		i++
		for i < len(s) {
			if s[i] == 0x07 {
				return i + 1
			}
			if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
				return i + 2
			}
			if s[i] == '\n' || s[i] == '\r' {
				return i
			}
			i++
		}
		return i
	default:
		if s[i] >= 0x20 && s[i] <= 0x2f {
			i++
			for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
				i++
			}
			if i < len(s) && s[i] >= 0x30 && s[i] <= 0x7e {
				return i + 1
			}
			return i
		}
		if s[i] >= 0x30 && s[i] <= 0x7e {
			return i + 1
		}
		return i
	}
}

func skipCSISequence(s string, i int) int {
	for i < len(s) && s[i] >= 0x20 && s[i] <= 0x3f {
		i++
	}
	if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7e {
		return i + 1
	}
	return i
}

func runRemoteCollectionAll(prefix string, runCfg *config.Config, remote remoteRunFlags) error {
	creds, envName, safe, err := resolveRemoteRequestSettings(runCfg, remote)
	if err != nil {
		return err
	}
	reqBody := map[string]interface{}{
		"prefix":    strings.TrimSpace(prefix),
		"env_name":  envName,
		"fail_fast": runCfg.FailFast,
		"overrides": safe,
	}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/v1/workspaces/%s/run-all", strings.TrimRight(creds.ServerURL, "/"), url.PathEscape(creds.Workspace))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+creds.Token)
	httpReq.Header.Set("Content-Type", "application/json")

	clientTimeout := 5 * time.Minute
	if runCfg.HasFlag("timeout") && runCfg.Timeout > 0 {
		batchGuess := runCfg.Timeout * 10
		if batchGuess > clientTimeout {
			clientTimeout = batchGuess
		}
	}
	hc := &http.Client{
		Timeout: clientTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := hc.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("remote server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	var batch domain.RunAllResult
	if err := json.Unmarshal(rawResp, &batch); err != nil {
		return fmt.Errorf("decode remote run-all response: %w", err)
	}

	outW := os.Stdout
	isTTY := styles.IsWriterTTY(outW)
	sanitize := shouldSanitizeRemoteTerminal(runCfg, isTTY)
	st := styles.NewForWriter(outW)

	if !runCfg.Silent {
		if len(batch.Results) == 0 && runCfg.Format != "json" {
			if prefix != "" {
				fmt.Fprintf(outW, "No collections found matching prefix '%s'\n", sanitizeTerminalOutput(prefix, sanitize))
			} else {
				fmt.Fprintln(outW, "No collections found to run.")
			}
			return nil
		}
		if runCfg.Format == "json" {
			data, _ := json.MarshalIndent(batch.Results, "", "  ")
			fmt.Fprintln(outW, string(data))
		} else {
			fmt.Fprintf(outW, "Running %d remote requests on %s (%s)...\n\n", len(batch.Results), sanitizeTerminalOutput(batch.WorkspaceID, sanitize), sanitizeTerminalOutput(batch.EnvName, sanitize))
			var successful, failed int
			var totalTime int64
			fmt.Fprintln(outW, "Run Summary:")
			fmt.Fprintln(outW, "------------------------------------------------")
			for _, r := range batch.Results {
				totalTime += r.DurationMs
				name := sanitizeTerminalOutput(r.Name, sanitize)
				if r.Error != "" {
					failed++
					fmt.Fprintf(outW, "%s\t%s\tERROR: %s\n", st.Error.Render("FAIL"), name, sanitizeTerminalOutput(r.Error, sanitize))
					continue
				}
				statusLabel := st.Success.Render(fmt.Sprintf("%d", r.StatusCode))
				if r.StatusCode >= 400 {
					failed++
					statusLabel = st.Error.Render(fmt.Sprintf("%d", r.StatusCode))
				} else {
					successful++
				}
				fmt.Fprintf(outW, "%s\t%s\t%dms\n", statusLabel, name, r.DurationMs)
			}
			fmt.Fprintln(outW, "------------------------------------------------")
			fmt.Fprintln(outW, "Summary:")
			fmt.Fprintf(outW, "  Total:   %d\n", len(batch.Results))
			fmt.Fprintf(outW, "  Success: %s\n", st.Success.Render(fmt.Sprintf("%d", successful)))
			if failed > 0 {
				fmt.Fprintf(outW, "  Failed:  %s\n", st.Error.Render(fmt.Sprintf("%d", failed)))
			} else {
				fmt.Fprintf(outW, "  Failed:  %d\n", failed)
			}
			fmt.Fprintf(outW, "  Time:    %dms\n", totalTime)
		}
	}

	hasHTTPErr := false
	hasReqErr := false
	hasAssertErr := false
	for _, r := range batch.Results {
		if r.Error != "" {
			if strings.HasPrefix(r.Error, "assertion failed:") || strings.HasPrefix(r.Error, "capture failed:") {
				hasAssertErr = true
			}
			hasReqErr = true
		} else if r.StatusCode >= 400 {
			hasHTTPErr = true
		}
	}
	if hasAssertErr || runCfg.Fail || (runCfg.FailFast && batch.StoppedOnFailure) {
		if hasHTTPErr && !hasAssertErr && !hasReqErr {
			return runtime.NewExitError(22, nil)
		}
		if hasReqErr || hasAssertErr {
			return runtime.NewExitError(1, nil)
		}
	}
	return nil
}

func validateRemoteServerURL(raw string, allowInsecureHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid --server URL %q", raw)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if allowInsecureHTTP || host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost") {
			return nil
		}
		return fmt.Errorf("refusing to send credentials over plaintext HTTP to non-loopback host %q (use https:// or pass --allow-insecure-http)", u.Host)
	default:
		return fmt.Errorf("unsupported --server scheme %q (expected https or http)", u.Scheme)
	}
}

func hasUnsupportedRemoteFlags(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return cfg.HasFlag("query") || len(cfg.Query) > 0 ||
		strings.TrimSpace(cfg.BodyFile) != "" ||
		strings.TrimSpace(cfg.BearerToken) != "" ||
		strings.TrimSpace(cfg.BasicAuth) != "" ||
		strings.TrimSpace(cfg.OutputFile) != "" ||
		strings.TrimSpace(cfg.Conn) != "" ||
		len(cfg.Assert) > 0
}

func init() {
	RootCmd.AddCommand(LoginCmd)
}
