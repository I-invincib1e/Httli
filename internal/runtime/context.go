package runtime

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/mattn/go-isatty"
)

// Context holds all injected runtime I/O streams, security policy, environment scope,
// actor identity, and secret scrubber without relying on global state or os.Stdout/os.Stderr.
type Context struct {
	Stdout      io.Writer
	Stderr      io.Writer
	Stdin       io.Reader
	Env         *EnvScope
	Policy      domain.SecurityPolicy
	Actor       domain.Actor
	Scrubber    domain.SecretScrubber
	WorkspaceID string
	WorkDir     string
	HomeDir     string
}

// ContextOption configures a runtime Context.
type ContextOption func(*Context)

// WithStdout sets the output writer for the Context.
func WithStdout(w io.Writer) ContextOption {
	return func(c *Context) { c.Stdout = w }
}

// WithStderr sets the error writer for the Context.
func WithStderr(w io.Writer) ContextOption {
	return func(c *Context) { c.Stderr = w }
}

// WithStdin sets the input reader for the Context.
func WithStdin(r io.Reader) ContextOption {
	return func(c *Context) { c.Stdin = r }
}

// WithEnv sets an explicit EnvScope on the Context.
func WithEnv(env *EnvScope) ContextOption {
	return func(c *Context) { c.Env = env }
}

// WithPolicy sets the SecurityPolicy on the Context.
func WithPolicy(policy domain.SecurityPolicy) ContextOption {
	return func(c *Context) { c.Policy = policy }
}

// WithActor sets the Actor identity on the Context.
func WithActor(actor domain.Actor) ContextOption {
	return func(c *Context) { c.Actor = actor }
}

// WithScrubber sets an explicit SecretScrubber on the Context.
func WithScrubber(scrubber domain.SecretScrubber) ContextOption {
	return func(c *Context) { c.Scrubber = scrubber }
}

// WithWorkspaceID sets the WorkspaceID on the Context.
func WithWorkspaceID(id string) ContextOption {
	return func(c *Context) { c.WorkspaceID = id }
}

// WithWorkDir sets the working directory used for local file operations when permitted.
func WithWorkDir(dir string) ContextOption {
	return func(c *Context) { c.WorkDir = dir }
}

// WithHomeDir sets the home directory used for local config lookup when permitted.
func WithHomeDir(dir string) ContextOption {
	return func(c *Context) { c.HomeDir = dir }
}

// NewContext creates an initialized runtime Context.
// Unset I/O streams default safely to io.Discard / empty reader rather than os.Stdout/os.Stderr/os.Stdin.
func NewContext(opts ...ContextOption) *Context {
	c := &Context{}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.Stdout == nil {
		c.Stdout = io.Discard
	}
	if c.Stderr == nil {
		c.Stderr = io.Discard
	}
	if c.Stdin == nil {
		c.Stdin = strings.NewReader("")
	}
	if c.Env == nil {
		c.Env = NewEnvScope(c.Policy, WithEnvWorkDir(c.WorkDir))
	}
	if c.Scrubber == nil {
		c.Scrubber = redact.NewScrubber(c.Env)
	}
	return c
}

// Out returns a scrubbed writer targeting Stdout (or io.Discard if Stdout is nil).
func (c *Context) Out() io.Writer {
	if c == nil || c.Stdout == nil {
		return io.Discard
	}
	if c.Scrubber != nil {
		return c.Scrubber.WrapWriter(c.Stdout)
	}
	return c.Stdout
}

// Err returns a scrubbed writer targeting Stderr (or io.Discard if Stderr is nil).
func (c *Context) Err() io.Writer {
	if c == nil || c.Stderr == nil {
		return io.Discard
	}
	if c.Scrubber != nil {
		return c.Scrubber.WrapWriter(c.Stderr)
	}
	return c.Stderr
}

// In returns Stdin (or an empty reader if nil).
func (c *Context) In() io.Reader {
	if c == nil || c.Stdin == nil {
		return strings.NewReader("")
	}
	return c.Stdin
}

// IsWriterTTY safely reports whether w writes to an interactive terminal.
// Returns false for nil writers, buffers, pipes, and non-terminal files.
// Unwraps wrapped writers (such as redact.Scrubber.WrapWriter) via Unwrap() io.Writer.
func IsWriterTTY(w io.Writer) bool {
	for depth := 0; w != nil && depth < 16; depth++ {
		if ttyer, ok := w.(interface{ IsTTY() bool }); ok {
			return ttyer.IsTTY()
		}
		if fder, ok := w.(interface{ Fd() uintptr }); ok {
			fd := fder.Fd()
			return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
		}
		if unwrapper, ok := w.(interface{ Unwrap() io.Writer }); ok {
			w = unwrapper.Unwrap()
			continue
		}
		return false
	}
	return false
}

// IsStdoutTTY reports whether the Context's Stdout writer is an interactive terminal.
func (c *Context) IsStdoutTTY() bool {
	if c == nil {
		return false
	}
	return IsWriterTTY(c.Stdout)
}

// IsStderrTTY reports whether the Context's Stderr writer is an interactive terminal.
func (c *Context) IsStderrTTY() bool {
	if c == nil {
		return false
	}
	return IsWriterTTY(c.Stderr)
}

// ScrubString scrubs secrets from s using the Context's Scrubber (or a default heuristic scrubber if nil).
func (c *Context) ScrubString(s string) string {
	if c != nil && c.Scrubber != nil {
		return c.Scrubber.ScrubString(s)
	}
	if c != nil && c.Env != nil {
		return redact.NewScrubber(c.Env).ScrubString(s)
	}
	return s
}

// ScrubBytes scrubs secrets from b using the Context's Scrubber.
func (c *Context) ScrubBytes(b []byte) []byte {
	if c != nil && c.Scrubber != nil {
		return c.Scrubber.ScrubBytes(b)
	}
	if c != nil && c.Env != nil {
		return redact.NewScrubber(c.Env).ScrubBytes(b)
	}
	return b
}

// ScrubError scrubs secrets from err using the Context's Scrubber.
func (c *Context) ScrubError(err error) error {
	if err == nil {
		return nil
	}
	if c != nil && c.Scrubber != nil {
		return c.Scrubber.ScrubError(err)
	}
	if c != nil && c.Env != nil {
		return redact.NewScrubber(c.Env).ScrubError(err)
	}
	return err
}

// DefaultEnv reads default_env from <HomeDir>/.httli/config.json when AllowLocalFiles is true
// without touching global config.Global state. Falls back to os.UserHomeDir when HomeDir is unset.
// Returns "" when AllowLocalFiles is false or no config exists.
func (c *Context) DefaultEnv() string {
	if c == nil || !c.Policy.AllowLocalFiles {
		return ""
	}
	homeDir := strings.TrimSpace(c.HomeDir)
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil || strings.TrimSpace(homeDir) == "" {
			return ""
		}
	}
	path := filepath.Join(homeDir, ".httli", "config.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var gc config.GlobalConfig
	if err := json.Unmarshal(data, &gc); err != nil {
		return ""
	}
	return strings.TrimSpace(gc.DefaultEnv)
}

// EffectiveAllowedHosts resolves the active host allowlist for cfg without consulting host
// HTTLI_ALLOWED_HOSTS when Policy.AllowLocalFiles is false.
func (c *Context) EffectiveAllowedHosts(cfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.AllowedHosts) != "" {
		return strings.TrimSpace(cfg.AllowedHosts)
	}
	if c == nil {
		return ""
	}
	if strings.TrimSpace(c.Policy.AllowedHosts) != "" {
		return strings.TrimSpace(c.Policy.AllowedHosts)
	}
	if c.Env != nil {
		return c.Env.EffectiveAllowedHosts(cfg)
	}
	if c.Policy.AllowLocalFiles && c.Policy.AllowProcessEnv {
		return strings.TrimSpace(os.Getenv(hostAllowedHostsEnvKey))
	}
	return ""
}

// Clone returns an isolated copy of Context with a cloned EnvScope and bound Scrubber.
func (c *Context) Clone() *Context {
	if c == nil {
		return nil
	}
	cp := *c
	if c.Env != nil {
		cp.Env = c.Env.Clone()
		cp.Scrubber = redact.NewScrubber(cp.Env)
	}
	return &cp
}
