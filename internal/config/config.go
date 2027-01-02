package config

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	neturl "net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var bracedPlaceholderTokenRe = regexp.MustCompile(`\{\{[^{}]+\}\}`)

// Config holds all configuration for the HTTP request
type Config struct {
	Method           string
	URL              string
	Query            []string // Repeatable --query k=v items appended URL-encoded
	Headers          map[string]string
	Body             string
	BodyFile         string
	Timeout          time.Duration
	FollowRedirects  bool
	Insecure         bool
	CACert           string
	BearerToken      string
	BasicAuth        string
	OutputFile       string
	Silent           bool
	Quiet            bool
	Verbose          bool
	StatusOnly       bool
	Env              string
	IgnoreMissingEnv bool
	Retry            int
	RetryDelay       int
	RetryBackoff     bool // opt-in exponential backoff
	RetryUnsafe      bool // opt-in retry for non-idempotent methods (POST, PATCH)
	DryRun           bool
	NoHistory        bool
	Stream           bool
	IdleTimeout      time.Duration
	Diag             bool
	Usage            string
	ReadOnly         bool
	AllowedHosts     string
	Conn             string // Explicit --conn <name> profile or saved RequestData.Connection

	// Output control flags
	Format      string // "json" for structured output, "" for pretty
	Fail        bool   // exit 22 on HTTP 4xx/5xx
	FailFast    bool   // stop batch execution on first error
	ReportJUnit string // write JUnit XML report to this path (run-all, CLI only)
	Raw         bool   // output raw body only, no chrome
	Extract     string // dot-notation path to extract from JSON response
	Shape       bool   // summarize JSON structure instead of printing full payload
	MaxBytes    int    // cap response output bytes for token budgets

	// Workflow assertions & in-memory captures
	Assert  []string
	Capture []string
	Order   *int

	// SetFlags tracks which long flag names were explicitly passed on the CLI.
	SetFlags map[string]bool `json:"-"`
}

// InterpolateAll substitutes all {{VAR}} templating in the Config using OS env vars.
func (c *Config) InterpolateAll() error {
	return c.InterpolateAllWithLookup(os.LookupEnv)
}

// InterpolateAllWithLookup substitutes {{VAR}} templates using the provided lookup function.
func (c *Config) InterpolateAllWithLookup(lookup func(string) (string, bool)) error {
	var err error
	c.URL, err = InterpolateWithLookup(c.URL, c.IgnoreMissingEnv, lookup)
	if err != nil {
		return err
	}

	c.Body, err = InterpolateWithLookup(c.Body, c.IgnoreMissingEnv, lookup)
	if err != nil {
		return err
	}

	c.BearerToken, err = InterpolateWithLookup(c.BearerToken, c.IgnoreMissingEnv, lookup)
	if err != nil {
		return err
	}

	c.BasicAuth, err = InterpolateWithLookup(c.BasicAuth, c.IgnoreMissingEnv, lookup)
	if err != nil {
		return err
	}

	c.CACert, err = InterpolateWithLookup(c.CACert, c.IgnoreMissingEnv, lookup)
	if err != nil {
		return err
	}

	for k, v := range c.Headers {
		c.Headers[k], err = InterpolateWithLookup(v, c.IgnoreMissingEnv, lookup)
		if err != nil {
			return err
		}
	}
	for i, q := range c.Query {
		if k, v, ok := strings.Cut(q, "="); ok {
			ik, kErr := InterpolateWithLookup(k, c.IgnoreMissingEnv, lookup)
			if kErr != nil {
				return kErr
			}
			iv, vErr := InterpolateWithLookup(v, c.IgnoreMissingEnv, lookup)
			if vErr != nil {
				return vErr
			}
			c.Query[i] = ik + "=" + iv
		} else {
			c.Query[i], err = InterpolateWithLookup(q, c.IgnoreMissingEnv, lookup)
			if err != nil {
				return err
			}
		}
	}
	return c.ResolveQueryParams(false)
}

// HasFlag reports whether a flag (by long name, e.g. "bearer", "timeout") was explicitly passed on the CLI.
func (c *Config) HasFlag(name string) bool {
	if len(c.SetFlags) == 0 {
		return false
	}
	return c.SetFlags[name]
}

// ApplyOverrides copies runtime override flags from a parsed runCfg onto a loaded config.
// When runCfg.SetFlags is populated (from ParseFlags), only explicitly passed flags override c.
func (c *Config) ApplyOverrides(runCfg *Config) {
	if runCfg.SetFlags != nil {
		if runCfg.HasFlag("ignore-missing-env") {
			c.IgnoreMissingEnv = runCfg.IgnoreMissingEnv
		}
		if runCfg.HasFlag("retry") {
			c.Retry = runCfg.Retry
		}
		if runCfg.HasFlag("retry-delay") {
			c.RetryDelay = runCfg.RetryDelay
		}
		if runCfg.HasFlag("retry-backoff") {
			c.RetryBackoff = runCfg.RetryBackoff
		}
		if runCfg.HasFlag("retry-unsafe") {
			c.RetryUnsafe = runCfg.RetryUnsafe
		}
		if runCfg.HasFlag("dry-run") {
			c.DryRun = runCfg.DryRun
		}
		if runCfg.HasFlag("format") {
			c.Format = runCfg.Format
		}
		if runCfg.HasFlag("fail") {
			c.Fail = runCfg.Fail
		}
		if runCfg.HasFlag("fail-fast") {
			c.FailFast = runCfg.FailFast
		}
		if runCfg.HasFlag("raw") {
			c.Raw = runCfg.Raw
		}
		if runCfg.HasFlag("extract") {
			c.Extract = runCfg.Extract
		}
		if runCfg.HasFlag("quiet") {
			c.Quiet = runCfg.Quiet
		}
		if runCfg.HasFlag("status-only") {
			c.StatusOnly = runCfg.StatusOnly
		}
		if runCfg.HasFlag("verbose") {
			c.Verbose = runCfg.Verbose
		}
		if runCfg.HasFlag("silent") {
			c.Silent = runCfg.Silent
		}
		if runCfg.HasFlag("no-history") {
			c.NoHistory = runCfg.NoHistory
		}
		if runCfg.HasFlag("stream") {
			c.Stream = runCfg.Stream
		}
		if runCfg.HasFlag("idle-timeout") {
			c.IdleTimeout = runCfg.IdleTimeout
		}
		if runCfg.HasFlag("diag") {
			c.Diag = runCfg.Diag
		}
		if runCfg.HasFlag("usage") {
			c.Usage = runCfg.Usage
		}
		if runCfg.HasFlag("read-only") {
			c.ReadOnly = runCfg.ReadOnly
		}
		if runCfg.HasFlag("allow-hosts") {
			c.AllowedHosts = runCfg.AllowedHosts
		}
		if runCfg.HasFlag("conn") {
			c.Conn = runCfg.Conn
		}
		if runCfg.HasFlag("shape") {
			c.Shape = runCfg.Shape
		}
		if runCfg.HasFlag("max-bytes") {
			c.MaxBytes = runCfg.MaxBytes
		}
		if runCfg.HasFlag("assert") {
			c.Assert = append([]string(nil), runCfg.Assert...)
		}
		if runCfg.HasFlag("capture") {
			c.Capture = append([]string(nil), runCfg.Capture...)
		}
		if runCfg.HasFlag("order") {
			if runCfg.Order != nil {
				v := *runCfg.Order
				c.Order = &v
			} else {
				c.Order = nil
			}
		}
		if runCfg.HasFlag("output") {
			c.OutputFile = runCfg.OutputFile
		}
		if runCfg.HasFlag("bearer") {
			c.BearerToken = runCfg.BearerToken
		}
		if runCfg.HasFlag("auth") {
			c.BasicAuth = runCfg.BasicAuth
		}
		if runCfg.HasFlag("data") || runCfg.HasFlag("file") || runCfg.HasFlag("json") {
			c.Body = runCfg.Body
		}
		if runCfg.HasFlag("url") {
			c.URL = runCfg.URL
			c.Query = nil
		}
		if runCfg.HasFlag("query") && len(runCfg.Query) > 0 {
			c.Query = append(append([]string(nil), c.Query...), runCfg.Query...)
		}
		if runCfg.HasFlag("env") {
			c.Env = runCfg.Env
		}
		if runCfg.HasFlag("follow") {
			c.FollowRedirects = runCfg.FollowRedirects
		}
		if runCfg.HasFlag("insecure") {
			c.Insecure = runCfg.Insecure
		}
		if runCfg.HasFlag("cacert") {
			c.CACert = runCfg.CACert
		}
		if runCfg.HasFlag("method") {
			c.Method = runCfg.Method
		}
		if runCfg.HasFlag("timeout") {
			c.Timeout = runCfg.Timeout
		}
		if len(runCfg.Headers) > 0 {
			if c.Headers == nil {
				c.Headers = make(map[string]string)
			}
			for k, v := range runCfg.Headers {
				SetHeaderCaseInsensitive(c.Headers, k, v)
			}
		}
		return
	}

	// Fallback when runCfg was constructed directly as a Go struct in tests/callers.
	c.IgnoreMissingEnv = runCfg.IgnoreMissingEnv
	c.Retry = runCfg.Retry
	c.RetryDelay = runCfg.RetryDelay
	c.RetryBackoff = runCfg.RetryBackoff
	c.RetryUnsafe = runCfg.RetryUnsafe
	c.DryRun = runCfg.DryRun
	c.Format = runCfg.Format
	c.Fail = runCfg.Fail
	c.FailFast = runCfg.FailFast
	c.Raw = runCfg.Raw
	c.Extract = runCfg.Extract
	c.Quiet = runCfg.Quiet
	c.StatusOnly = runCfg.StatusOnly
	c.Verbose = runCfg.Verbose
	c.Silent = runCfg.Silent
	c.NoHistory = runCfg.NoHistory
	c.Stream = runCfg.Stream
	c.Diag = runCfg.Diag
	if runCfg.IdleTimeout > 0 {
		c.IdleTimeout = runCfg.IdleTimeout
	}
	if runCfg.Usage != "" {
		c.Usage = runCfg.Usage
	}
	c.ReadOnly = runCfg.ReadOnly
	c.Shape = runCfg.Shape
	if runCfg.AllowedHosts != "" {
		c.AllowedHosts = runCfg.AllowedHosts
	}
	if runCfg.Conn != "" {
		c.Conn = runCfg.Conn
	}
	if runCfg.MaxBytes > 0 {
		c.MaxBytes = runCfg.MaxBytes
	}
	if len(runCfg.Assert) > 0 {
		c.Assert = append([]string(nil), runCfg.Assert...)
	}
	if len(runCfg.Capture) > 0 {
		c.Capture = append([]string(nil), runCfg.Capture...)
	}
	if runCfg.Order != nil {
		v := *runCfg.Order
		c.Order = &v
	}

	if len(runCfg.Query) > 0 {
		c.Query = append(append([]string(nil), c.Query...), runCfg.Query...)
	}
	if runCfg.OutputFile != "" {
		c.OutputFile = runCfg.OutputFile
	}
	if runCfg.BearerToken != "" {
		c.BearerToken = runCfg.BearerToken
	}
	if runCfg.BasicAuth != "" {
		c.BasicAuth = runCfg.BasicAuth
	}
	if runCfg.Body != "" {
		c.Body = runCfg.Body
	}
	if runCfg.Env != "" {
		c.Env = runCfg.Env
	}
	if runCfg.FollowRedirects {
		c.FollowRedirects = true
	}
	if runCfg.Insecure {
		c.Insecure = true
	}
	if runCfg.CACert != "" {
		c.CACert = runCfg.CACert
	}
	if len(runCfg.Headers) > 0 {
		if c.Headers == nil {
			c.Headers = make(map[string]string)
		}
		for k, v := range runCfg.Headers {
			SetHeaderCaseInsensitive(c.Headers, k, v)
		}
	}

	// Only override timeout if the user explicitly set a non-default value
	if runCfg.Timeout != 30*time.Second && runCfg.Timeout != 0 {
		c.Timeout = runCfg.Timeout
	}
}

// ParseFlags parses command-line flags and returns a Config struct.
// Note: This does NOT call InterpolateAll(). Callers that need interpolation
// (e.g. collection run, rerun) must call cfg.InterpolateAll() explicitly.
// Direct requests (request send) call InterpolateAll() in the command layer.
func ParseFlags(args []string) (*Config, error) {
	return parseFlagsWithOptions(args, flagOptions{loadEnv: true})
}

// ParseFlagsNoEnv parses CLI flags without mutating process env vars via .env loading.
func ParseFlagsNoEnv(args []string) (*Config, error) {
	return parseFlagsWithOptions(args, flagOptions{})
}

// ParseCollectionRunFlags rejects remote body overrides before reading files or stdin.
func ParseCollectionRunFlags(args []string, remote bool) (*Config, error) {
	return parseFlagsWithOptions(args, flagOptions{remote: remote})
}

type flagOptions struct {
	loadEnv bool
	remote  bool
}

func parseFlagsWithOptions(args []string, opts flagOptions) (*Config, error) {
	var method, url, body, jsonBody, bodyFile, bearerToken, basicAuth, outputFile, env, cacert string
	var format, extract, allowHosts, usage, connName, reportJUnit string
	var headerFlags, queryFlags, assertFlags, captureFlags stringSliceFlag
	var timeout, idleTimeout time.Duration
	var retry, retryDelay, maxBytes, order int
	var followRedirects, insecure, silent, quiet, verbose, statusOnly, ignoreMissingEnv, dryRun, noHistory, stream, diag, readOnly bool
	var fail, failFast, raw, retryBackoff, retryUnsafe, shape bool

	fs := flag.NewFlagSet("httli", flag.ContinueOnError)
	fs.Usage = PrintUsage

	registerStr := func(short, long string, target *string, defVal, usage string) {
		fs.StringVar(target, short, defVal, usage)
		fs.StringVar(target, long, defVal, usage)
	}
	registerBool := func(short, long string, target *bool, usage string) {
		fs.BoolVar(target, short, false, usage)
		fs.BoolVar(target, long, false, usage)
	}
	registerInt := func(short, long string, target *int, defVal int, usage string) {
		fs.IntVar(target, short, defVal, usage)
		fs.IntVar(target, long, defVal, usage)
	}
	registerDuration := func(short, long string, target *time.Duration, defVal time.Duration, usage string) {
		fs.DurationVar(target, short, defVal, usage)
		fs.DurationVar(target, long, defVal, usage)
	}

	registerStr("m", "method", &method, "GET", "HTTP method (GET, POST, PUT, DELETE, PATCH)")
	registerStr("u", "url", &url, "", "URL to request")
	fs.Var(&queryFlags, "query", "Append URL-encoded query parameter 'k=v' (repeatable)")
	registerStr("d", "data", &body, "", "Request body (JSON string, or @- for stdin, or @file)")
	fs.StringVar(&jsonBody, "json", "", "JSON request body (string, @file, or @-) and sets JSON headers")
	registerStr("f", "file", &bodyFile, "", "Read request body from file")
	fs.Var(&headerFlags, "H", "Request header as 'Key:Value' (repeatable)")
	fs.Var(&headerFlags, "header", "Request header as 'Key:Value' (repeatable)")
	registerStr("b", "bearer", &bearerToken, "", "Bearer token")
	registerStr("a", "auth", &basicAuth, "", "Basic auth (user:pass)")
	registerStr("o", "output", &outputFile, "", "Save response body to file")
	registerStr("e", "env", &env, "", "Environment name (loads .env.<name>)")
	registerDuration("t", "timeout", &timeout, 30*time.Second, "Request timeout (e.g. 5s, 1m)")
	registerBool("L", "follow", &followRedirects, "Follow redirects")
	registerBool("k", "insecure", &insecure, "Skip TLS certificate verification")
	fs.StringVar(&cacert, "cacert", "", "Path to custom CA certificate PEM file")
	registerBool("S", "silent", &silent, "Silent mode (no output at all, only exit code)")
	registerBool("q", "quiet", &quiet, "Quiet mode (output body only)")
	registerBool("v", "verbose", &verbose, "Verbose mode")
	registerBool("s", "status-only", &statusOnly, "Show only status code")

	// Extended flags
	fs.BoolVar(&ignoreMissingEnv, "ignore-missing-env", false, "Do not fail when {{VAR}} is missing")
	registerInt("r", "retry", &retry, 0, "Number of retries for failed network or 5xx requests")
	fs.IntVar(&retryDelay, "retry-delay", 2, "Delay in seconds between retries")
	fs.BoolVar(&retryBackoff, "retry-backoff", false, "Use exponential backoff for retries (delay doubles each attempt, capped at 30s)")
	fs.BoolVar(&retryUnsafe, "retry-unsafe", false, "Allow retrying non-idempotent requests (e.g. POST, PATCH)")
	fs.BoolVar(&dryRun, "dry-run", false, "Print request without execution")
	fs.BoolVar(&noHistory, "no-history", false, "Do not record this request in history")
	fs.BoolVar(&stream, "stream", false, "Stream response incrementally (SSE, NDJSON, or raw chunks)")
	fs.DurationVar(&idleTimeout, "idle-timeout", 0, "Abort stream if no bytes arrive within duration (e.g. 5s)")
	fs.BoolVar(&diag, "diag", false, "Print stream/router diagnostics report (timing, stalls, termination)")
	fs.StringVar(&usage, "usage", "", "Extract token usage preset (openai, anthropic, ollama, gemini) or .in,.out JSON paths")
	fs.BoolVar(&readOnly, "read-only", false, "Only permit GET, HEAD, and OPTIONS requests")
	fs.StringVar(&allowHosts, "allow-hosts", "", "Comma-separated allowed host patterns (overrides HTTLI_ALLOWED_HOSTS)")
	fs.StringVar(&connName, "conn", "", "Apply a named connection profile from .httli/connections.json")

	// Output control flags
	fs.StringVar(&format, "format", "", "Output format: 'json' for structured output")
	registerBool("F", "fail", &fail, "Exit with code 22 on HTTP 4xx/5xx responses")
	fs.BoolVar(&failFast, "fail-fast", false, "Stop batch execution on first error (for run-all)")
	fs.StringVar(&reportJUnit, "report-junit", "", "Write JUnit XML report to path (for run-all CI)")
	fs.BoolVar(&raw, "raw", false, "Output raw response body only (no headers, colors, or formatting)")
	registerStr("x", "extract", &extract, "", "Extract a value from JSON response (dot notation: .data.token)")
	fs.BoolVar(&shape, "shape", false, "Summarize JSON response structure instead of printing full payload")
	fs.IntVar(&maxBytes, "max-bytes", 0, "Cap stdout response preview size in bytes")

	// Chaining & contract flags
	fs.Var(&assertFlags, "assert", "Assert condition on response (repeatable: status=200, .ok==true)")
	fs.Var(&captureFlags, "capture", "Capture response value into in-memory env var (repeatable: TOKEN=.data.token)")
	fs.IntVar(&order, "order", 0, "Execution order priority for collection run-all (lower runs first)")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			// --help or -h was passed; usage already printed by fs.Usage
			os.Exit(0)
		}
		return nil, err
	}

	setFlags := make(map[string]bool)
	shortToLong := map[string]string{
		"m": "method", "u": "url", "d": "data", "f": "file",
		"H": "header", "b": "bearer", "a": "auth", "o": "output",
		"e": "env", "t": "timeout", "L": "follow", "k": "insecure", "S": "silent",
		"q": "quiet", "v": "verbose", "s": "status-only",
		"r": "retry", "F": "fail", "x": "extract",
	}
	fs.Visit(func(f *flag.Flag) {
		if long, ok := shortToLong[f.Name]; ok {
			setFlags[long] = true
		} else {
			setFlags[f.Name] = true
		}
	})

	if env == "" && Global.DefaultEnv != "" {
		env = Global.DefaultEnv
	}
	if opts.loadEnv {
		LoadEnv(env)
	}

	if opts.remote && (setFlags["json"] || setFlags["data"] || setFlags["file"]) {
		return nil, fmt.Errorf("body mutators are blocked with --remote")
	}

	// Handle @- (stdin) and @file body syntax
	if setFlags["json"] && (setFlags["data"] || setFlags["file"]) {
		return nil, fmt.Errorf("cannot combine --json with -d/--data or -f/--file")
	}

	var finalBody string
	switch {
	case setFlags["json"]:
		var err error
		finalBody, err = resolveBodyInput(jsonBody)
		if err != nil {
			return nil, err
		}
		trimmedJSON := strings.TrimSpace(finalBody)
		if trimmedJSON == "" {
			return nil, fmt.Errorf("--json requires a non-empty JSON payload")
		}
		if !strings.Contains(trimmedJSON, "{{") && !json.Valid([]byte(trimmedJSON)) {
			return nil, fmt.Errorf("--json requires valid JSON")
		}
	case body != "":
		var err error
		finalBody, err = resolveBodyInput(body)
		if err != nil {
			return nil, err
		}
	case bodyFile != "":
		fileContent, err := os.ReadFile(bodyFile)
		if err != nil {
			return nil, fmt.Errorf("error reading file: %w", err)
		}
		finalBody = string(fileContent)
	}

	parsedHeaders, err := ParseHeaderList(headerFlags)
	if err != nil {
		return nil, err
	}
	if setFlags["json"] {
		if !hasHeaderKeyCI(parsedHeaders, "Content-Type") {
			parsedHeaders["Content-Type"] = "application/json"
		}
		if !hasHeaderKeyCI(parsedHeaders, "Accept") {
			parsedHeaders["Accept"] = "application/json"
		}
	}

	for _, q := range queryFlags {
		if _, _, err := ParseQueryParam(q); err != nil {
			return nil, err
		}
	}
	var pendingQueries []string
	if len(queryFlags) > 0 {
		if CanInlineQuery(url, queryFlags) {
			url, err = AppendQueryParams(url, queryFlags, false)
			if err != nil {
				return nil, err
			}
		} else {
			pendingQueries = []string(queryFlags)
		}
	}

	if maxBytes < 0 {
		return nil, fmt.Errorf("--max-bytes cannot be negative")
	}
	if idleTimeout < 0 {
		return nil, fmt.Errorf("--idle-timeout cannot be negative")
	}
	if _, err := ParseUsageSpec(usage); err != nil {
		return nil, err
	}
	for _, expr := range assertFlags {
		if err := ValidateAssertExpr(expr); err != nil {
			return nil, err
		}
	}
	for _, spec := range captureFlags {
		if _, _, err := ParseCaptureSpec(spec); err != nil {
			return nil, err
		}
	}

	var orderPtr *int
	if setFlags["order"] {
		v := order
		orderPtr = &v
	}

	cfg := &Config{
		Method:           strings.ToUpper(method),
		URL:              url,
		Query:            pendingQueries,
		Headers:          parsedHeaders,
		Body:             finalBody,
		BodyFile:         bodyFile,
		Timeout:          timeout,
		FollowRedirects:  followRedirects,
		Insecure:         insecure,
		CACert:           cacert,
		BearerToken:      bearerToken,
		BasicAuth:        basicAuth,
		OutputFile:       outputFile,
		Silent:           silent,
		Quiet:            quiet,
		Verbose:          verbose,
		StatusOnly:       statusOnly,
		Env:              env,
		IgnoreMissingEnv: ignoreMissingEnv,
		Retry:            retry,
		RetryDelay:       retryDelay,
		RetryBackoff:     retryBackoff,
		RetryUnsafe:      retryUnsafe,
		DryRun:           dryRun,
		NoHistory:        noHistory,
		Stream:           stream,
		IdleTimeout:      idleTimeout,
		Diag:             diag,
		Usage:            usage,
		ReadOnly:         readOnly,
		AllowedHosts:     allowHosts,
		Conn:             connName,
		Format:           format,
		Fail:             fail,
		FailFast:         failFast,
		ReportJUnit:      reportJUnit,
		Raw:              raw,
		Extract:          extract,
		Shape:            shape,
		MaxBytes:         maxBytes,
		Assert:           []string(assertFlags),
		Capture:          []string(captureFlags),
		Order:            orderPtr,
		SetFlags:         setFlags,
	}

	return cfg, nil
}

// IsValueFlag reports whether flag consumes a separate value argument on the CLI.
func IsValueFlag(flag string) bool {
	switch flag {
	case "-m", "--method",
		"-u", "--url",
		"--query",
		"-d", "--data",
		"--json",
		"-f", "--file",
		"-H", "--header",
		"-b", "--bearer",
		"-a", "--auth",
		"-o", "--output",
		"-e", "--env",
		"-t", "--timeout",
		"--cacert",
		"-r", "--retry",
		"--retry-delay",
		"--idle-timeout", "--report-junit",
		"--usage",
		"--allow-hosts",
		"--conn",
		"--format",
		"-x", "--extract",
		"--max-bytes",
		"--assert",
		"--capture",
		"--order":
		return true
	default:
		return false
	}
}

// SplitPositionalAndFlags extracts the first positional argument regardless of whether
// flags appear before or after it, returning (positional, flagArgs).
func SplitPositionalAndFlags(args []string) (string, []string) {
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
			if !strings.Contains(arg, "=") && IsValueFlag(arg) && i+1 < len(args) {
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

// Validate checks if the configuration is valid
func (c *Config) Validate() error {
	if strings.TrimSpace(c.URL) == "" && strings.TrimSpace(c.Conn) == "" {
		return fmt.Errorf("URL is required")
	}
	if c.Format != "" && c.Format != "json" {
		return fmt.Errorf("unsupported format %q (supported: json)", c.Format)
	}
	return nil
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ", ")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

// ResolveQueryParams appends any pending --query parameters onto c.URL cleanly and clears c.Query.
func (c *Config) ResolveQueryParams(preservePlaceholders bool) error {
	if c == nil || len(c.Query) == 0 {
		return nil
	}
	updated, err := AppendQueryParams(c.URL, c.Query, preservePlaceholders)
	if err != nil {
		return err
	}
	c.URL = updated
	c.Query = nil
	return nil
}

// ParseQueryParam splits a '--query k=v' entry into key and value, rejecting missing '=' or empty keys.
func ParseQueryParam(raw string) (string, string, error) {
	k, v, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return "", "", fmt.Errorf("invalid --query %q: expected k=v", raw)
	}
	return k, v, nil
}

// AppendQueryParams URL-encodes each 'k=v' item in queries and appends it to rawURL before any '#fragment'.
func AppendQueryParams(rawURL string, queries []string, preservePlaceholders bool) (string, error) {
	if len(queries) == 0 {
		return rawURL, nil
	}
	base := rawURL
	frag := ""
	if idx := strings.IndexByte(rawURL, '#'); idx != -1 {
		base = rawURL[:idx]
		frag = rawURL[idx:]
	}
	var b strings.Builder
	b.WriteString(base)
	hasQuery := strings.Contains(base, "?")
	for _, q := range queries {
		k, v, err := ParseQueryParam(q)
		if err != nil {
			return "", err
		}
		if !hasQuery {
			b.WriteByte('?')
			hasQuery = true
		} else if s := b.String(); !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "&") {
			b.WriteByte('&')
		}
		b.WriteString(encodeQueryComponent(k, preservePlaceholders))
		b.WriteByte('=')
		b.WriteString(encodeQueryComponent(v, preservePlaceholders))
	}
	b.WriteString(frag)
	return b.String(), nil
}

func encodeQueryComponent(s string, preservePlaceholders bool) string {
	if !preservePlaceholders || !strings.Contains(s, "{{") {
		return neturl.QueryEscape(s)
	}
	locs := bracedPlaceholderTokenRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return neturl.QueryEscape(s)
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		if loc[0] > last {
			b.WriteString(neturl.QueryEscape(s[last:loc[0]]))
		}
		b.WriteString(s[loc[0]:loc[1]])
		last = loc[1]
	}
	if last < len(s) {
		b.WriteString(neturl.QueryEscape(s[last:]))
	}
	return b.String()
}

// CanInlineQuery reports whether query flags can be encoded before target resolution.
func CanInlineQuery(target string, items []string) bool {
	if strings.TrimSpace(target) == "" || strings.Contains(target, "{{") || strings.HasPrefix(target, "@") {
		return false
	}
	for _, item := range items {
		if strings.Contains(item, "{{") {
			return false
		}
	}
	return true
}

func resolveBodyInput(spec string) (string, error) {
	if spec == "@-" {
		stdinData, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("error reading stdin: %w", err)
		}
		return strings.TrimSpace(string(stdinData)), nil
	}
	if strings.HasPrefix(spec, "@") && spec != "@-" {
		filePath := spec[1:]
		fileContent, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("error reading body file '%s': %w", filePath, err)
		}
		return string(fileContent), nil
	}
	return spec, nil
}

func hasHeaderKeyCI(headers map[string]string, key string) bool {
	for existing := range headers {
		if strings.EqualFold(existing, key) {
			return true
		}
	}
	return false
}

// SetHeaderCaseInsensitive sets key in dst, replacing any existing key that matches case-insensitively.
func SetHeaderCaseInsensitive(dst map[string]string, key, val string) {
	for existing := range dst {
		if strings.EqualFold(existing, key) {
			delete(dst, existing)
			break
		}
	}
	dst[key] = val
}

// ParseHeaderList parses a slice of repeatable -H/--header flag values into a header map.
func ParseHeaderList(items []string) (map[string]string, error) {
	headers := make(map[string]string)
	for _, raw := range items {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if !strings.Contains(trimmed, ":") {
			return nil, fmt.Errorf("invalid header %q: expected 'Key:Value'", raw)
		}
		for _, pair := range splitHeaderPairs(trimmed) {
			parts := strings.SplitN(strings.TrimSpace(pair), ":", 2)
			if len(parts) != 2 || !isHeaderToken(strings.TrimSpace(parts[0])) {
				return nil, fmt.Errorf("invalid header %q: expected 'Key:Value'", raw)
			}
			SetHeaderCaseInsensitive(headers, strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
		}
	}
	return headers, nil
}

// splitHeaderPairs splits comma-separated Key:Value pairs only when the segment after
// a comma begins with a valid HTTP header token followed by ':' (and not '://').
func splitHeaderPairs(raw string) []string {
	var pairs []string
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] != ',' {
			continue
		}
		after := strings.TrimLeft(raw[i+1:], " \t")
		colonIdx := strings.IndexByte(after, ':')
		if colonIdx > 0 {
			candidateKey := after[:colonIdx]
			rest := after[colonIdx+1:]
			if isHeaderToken(candidateKey) && !strings.HasPrefix(rest, "//") {
				pairs = append(pairs, raw[start:i])
				start = i + 1
			}
		}
	}
	pairs = append(pairs, raw[start:])
	return pairs
}

// isHeaderToken reports whether s is a valid RFC 9110 HTTP header field name token.
func isHeaderToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

// PrintRequestFlags writes a concise grouped reference of request, streaming, and output flags.
func PrintRequestFlags(w io.Writer) {
	fmt.Fprintf(w, "Request Flags:\n")
	fmt.Fprintf(w, "  -m, --method <METHOD>     HTTP method (default: GET)\n")
	fmt.Fprintf(w, "  -u, --url <URL>           URL to request\n")
	fmt.Fprintf(w, "      --query <k=v>         Append URL-encoded query parameter (repeatable)\n")
	fmt.Fprintf(w, "  -d, --data <BODY>         Request body (string, @file, or @- for stdin)\n")
	fmt.Fprintf(w, "      --json <BODY>         JSON body (string, @file, or @-) and JSON headers\n")
	fmt.Fprintf(w, "  -f, --file <PATH>         Read request body from file\n")
	fmt.Fprintf(w, "  -H, --header <Key:Val>    Request header (repeatable)\n")
	fmt.Fprintf(w, "  -b, --bearer <TOKEN>      Bearer token\n")
	fmt.Fprintf(w, "  -a, --auth <user:pass>    Basic authentication\n")
	fmt.Fprintf(w, "  -e, --env <NAME>          Environment name (loads .env.<name>)\n")
	fmt.Fprintf(w, "      --conn <NAME>         Apply named connection profile from .httli/connections.json\n")
	fmt.Fprintf(w, "  -t, --timeout <DUR>       Total request timeout (default: 30s)\n")
	fmt.Fprintf(w, "  -L, --follow              Follow HTTP redirects\n")
	fmt.Fprintf(w, "  -k, --insecure            Skip TLS certificate verification\n")
	fmt.Fprintf(w, "      --cacert <PATH>       Path to custom CA certificate PEM file\n")

	fmt.Fprintf(w, "\nStreaming & Diagnostics Flags:\n")
	fmt.Fprintf(w, "      --stream              Stream SSE, NDJSON, or raw responses (TTFB/TTFE/TTFT)\n")
	fmt.Fprintf(w, "      --idle-timeout <DUR>  Abort stalled streams after inactivity (e.g. 5s)\n")
	fmt.Fprintf(w, "      --diag                Print stream & connection diagnostics card\n")
	fmt.Fprintf(w, "      --usage <SPEC>        Extract token usage (openai|anthropic|ollama|gemini|.in,.out)\n")

	fmt.Fprintf(w, "\nOutput & Agent Flags:\n")
	fmt.Fprintf(w, "  -x, --extract <PATH>      Extract JSON path (.choices[0].delta.content; live on streams)\n")
	fmt.Fprintf(w, "      --shape               Summarize JSON response structure instead of full payload\n")
	fmt.Fprintf(w, "      --max-bytes <N>       Cap stdout response preview size in bytes\n")
	fmt.Fprintf(w, "      --format json         Structured JSON output (or NDJSON when streaming)\n")
	fmt.Fprintf(w, "  -o, --output <FILE>       Save response body to file\n")
	fmt.Fprintf(w, "      --raw                 Raw response body only\n")
	fmt.Fprintf(w, "  -s, --status-only         Print only HTTP status code\n")
	fmt.Fprintf(w, "  -q, --quiet               Print response body only\n")
	fmt.Fprintf(w, "  -S, --silent              Suppress all output\n")
	fmt.Fprintf(w, "  -v, --verbose             Show headers, request body, and TTFB\n")

	fmt.Fprintf(w, "\nSafety, Control & Assertions:\n")
	fmt.Fprintf(w, "  -r, --retry <N>           Retries safe/idempotent methods on network error, 429, or 5xx\n")
	fmt.Fprintf(w, "      --retry-delay <S>     Seconds between retries (default: 2)\n")
	fmt.Fprintf(w, "      --retry-backoff       Exponential backoff for retries\n")
	fmt.Fprintf(w, "      --retry-unsafe        Allow --retry on non-idempotent methods (POST, PATCH)\n")
	fmt.Fprintf(w, "  -F, --fail                Exit 22 on HTTP 4xx/5xx\n")
	fmt.Fprintf(w, "      --fail-fast           Stop batch run-all on first failure and exit nonzero\n")
	fmt.Fprintf(w, "      --assert <EXPR>       Assert status, timing, stream, or JSON path (repeatable)\n")
	fmt.Fprintf(w, "      --capture <VAR=.PATH> Capture JSON path into memory for run-all (repeatable)\n")
	fmt.Fprintf(w, "      --order <N>           Execution priority in collection run-all (lower first)\n")
	fmt.Fprintf(w, "      --read-only           Restrict execution to GET, HEAD, and OPTIONS\n")
	fmt.Fprintf(w, "      --allow-hosts <LIST>  Allowed hosts (comma-separated, overrides HTTLI_ALLOWED_HOSTS)\n")
	fmt.Fprintf(w, "      --no-history          Do not record this request in history\n")
	fmt.Fprintf(w, "      --dry-run             Print resolved request without executing\n")
	fmt.Fprintf(w, "      --ignore-missing-env  Leave unresolved {{VAR}} placeholders as-is\n")
}

func PrintUsage() {
	PrintUsageTo(os.Stderr)
}

// PrintUsageTo writes CLI usage help to w.
func PrintUsageTo(w io.Writer) {
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, "Httli - A single Go binary HTTP client and developer workflow CLI\n\n")
	fmt.Fprintf(w, "Usage:\n")
	fmt.Fprintf(w, "  httli [flags]                         Quick request mode (supports @conn/path)\n")
	fmt.Fprintf(w, "  httli request send [flags]            Send a request\n")
	fmt.Fprintf(w, "  httli collection [command] [flags]    Manage saved requests\n")
	fmt.Fprintf(w, "  httli conn [command]                  Manage connection profiles\n")
	fmt.Fprintf(w, "  httli import [postman|openapi|curl]   Import collections & connections\n")
	fmt.Fprintf(w, "  httli import-curl <name> [\"curl...\"]  Save curl command with {{VAR}} placeholders\n")
	fmt.Fprintf(w, "  httli diff <targetA> [targetB]        Compare endpoints or environments\n")
	fmt.Fprintf(w, "  httli history                         View request history\n")
	fmt.Fprintf(w, "  httli rerun <index> [flags]           Re-execute from history\n")
	fmt.Fprintf(w, "  httli env list                        Show loaded environment\n")
	fmt.Fprintf(w, "  httli mcp [flags]                     Start runner-locked stdio MCP server\n")
	fmt.Fprintf(w, "  httli serve [flags]                   Start self-hosted multi-user API server\n")
	fmt.Fprintf(w, "  httli server [command]                Manage server database, users, and workspaces\n")
	fmt.Fprintf(w, "  httli login [flags]                   Authenticate with an Httli server\n")
	fmt.Fprintf(w, "  httli completion <shell>              Generate shell completions\n")
	fmt.Fprintf(w, "  httli version                         Print version\n\n")
	PrintRequestFlags(w)
	fmt.Fprintf(w, "\nRun 'httli --help' or 'httli <command> --help' for details.\n")
}
