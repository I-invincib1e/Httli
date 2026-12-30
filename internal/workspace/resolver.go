// Package workspace manages workspace path resolution, cross-platform advisory file locking,
// atomic 0600 persistence, and isolated encrypted session storage.
package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Standard workspace data filenames.
const (
	FileCollections = "collections.json"
	FileConnections = "connections.json"
	FileHistory     = "history.json"
	FileSessions    = "sessions.enc"
)

// Resolution source identifiers in precedence order.
const (
	SourceFlag   = "flag"
	SourceEnv    = "env"
	SourceLocal  = "local"
	SourceGlobal = "global"
)

// ResolveOptions configures workspace path resolution.
// Zero values fall back to process environment, working directory, and OS user home.
type ResolveOptions struct {
	WorkspaceFlag string
	Args          []string
	HttliHome     string
	CWD           string
	HomeDir       string
	UserID        string
}

// Workspace describes the resolved shared workspace directory and isolated per-user private directory.
type Workspace struct {
	ID         string
	Root       string
	PrivateDir string
	Source     string
	IsLocal    bool
}

// ParseWorkspaceFlag extracts --workspace <dir> or --workspace=<dir> from CLI args,
// returning the flag value and the remaining args with --workspace removed.
func ParseWorkspaceFlag(args []string) (workspace string, remaining []string, err error) {
	remaining = make([]string, 0, len(args))
	stopFlags := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if stopFlags {
			remaining = append(remaining, arg)
			continue
		}
		if arg == "--" {
			stopFlags = true
			remaining = append(remaining, arg)
			continue
		}
		if arg == "--workspace" {
			if i+1 >= len(args) {
				return "", nil, errors.New("--workspace flag requires a directory path")
			}
			val := strings.TrimSpace(args[i+1])
			if val == "" {
				return "", nil, errors.New("--workspace flag value cannot be empty")
			}
			workspace = val
			i++
			continue
		}
		if strings.HasPrefix(arg, "--workspace=") {
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--workspace="))
			if val == "" {
				return "", nil, errors.New("--workspace flag value cannot be empty")
			}
			workspace = val
			continue
		}
		remaining = append(remaining, arg)
	}
	return workspace, remaining, nil
}

// ResolveDefault resolves the active workspace using os.Args, HTTLI_HOME, ./.httli, and ~/.httli/.
func ResolveDefault() (*Workspace, error) {
	var args []string
	if len(os.Args) > 1 {
		args = os.Args[1:]
	}
	return Resolve(ResolveOptions{Args: args})
}

// Resolve determines the workspace root and isolated private state directory using precedence:
// --workspace flag > HTTLI_HOME env > ./.httli > ~/.httli/.
func Resolve(opts ResolveOptions) (*Workspace, error) {
	cwd := strings.TrimSpace(opts.CWD)
	if cwd == "" {
		wd, err := os.Getwd()
		if err != nil {
			cwd = "."
		} else {
			cwd = wd
		}
	}
	if absCWD, err := filepath.Abs(cwd); err == nil {
		cwd = absCWD
	}

	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}
	if homeDir != "" {
		if absHome, err := filepath.Abs(homeDir); err == nil {
			homeDir = absHome
		}
	}

	wsFlag := strings.TrimSpace(opts.WorkspaceFlag)
	if wsFlag == "" && len(opts.Args) > 0 {
		parsed, _, err := ParseWorkspaceFlag(opts.Args)
		if err != nil {
			return nil, err
		}
		wsFlag = parsed
	}

	httliHome := strings.TrimSpace(opts.HttliHome)
	if httliHome == "" {
		httliHome = strings.TrimSpace(os.Getenv("HTTLI_HOME"))
	}

	var root, source string
	switch {
	case wsFlag != "":
		source = SourceFlag
		p := resolveInputPath(cwd, homeDir, wsFlag)
		if filepath.Base(p) != ".httli" {
			nested := filepath.Join(p, ".httli")
			if info, err := os.Stat(nested); err == nil && info.IsDir() {
				p = nested
			}
		}
		root = p

	case httliHome != "":
		source = SourceEnv
		root = resolveInputPath(cwd, homeDir, httliHome)

	default:
		localDir := filepath.Join(cwd, ".httli")
		if info, err := os.Stat(localDir); err == nil && info.IsDir() {
			source = SourceLocal
			root = localDir
		} else {
			source = SourceGlobal
			if homeDir != "" {
				root = filepath.Join(homeDir, ".httli")
			} else {
				root = localDir
			}
		}
	}

	root = filepath.Clean(root)
	if absRoot, err := filepath.Abs(root); err == nil {
		root = absRoot
	}

	canonRoot := canonicalPath(root)
	wsID := sha256Hex(canonRoot)

	privHashInput := canonRoot
	if uid := strings.TrimSpace(opts.UserID); uid != "" {
		privHashInput = canonRoot + "\x00" + uid
	}
	privHash := sha256Hex(privHashInput)

	var privateBase string
	if homeDir != "" {
		privateBase = filepath.Join(homeDir, ".httli", "workspaces")
	} else {
		privateBase = filepath.Join(root, "workspaces")
	}
	privateDir := filepath.Join(privateBase, privHash)

	isLocal := source == SourceLocal
	if !isLocal && homeDir != "" {
		globalRoot := canonicalPath(filepath.Join(homeDir, ".httli"))
		isLocal = canonRoot != globalRoot && source != SourceGlobal
	}

	return &Workspace{
		ID:         wsID,
		Root:       root,
		PrivateDir: privateDir,
		Source:     source,
		IsLocal:    isLocal,
	}, nil
}

// SharedPath returns the full path for a shared workspace file (e.g. collections.json, connections.json).
func (w *Workspace) SharedPath(filename string) string {
	return filepath.Join(w.Root, filename)
}

// PrivatePath returns the full path for a per-user private workspace file (e.g. history.json, sessions.enc).
func (w *Workspace) PrivatePath(filename string) string {
	return filepath.Join(w.PrivateDir, filename)
}

// ResolvePath routes private state files (history.json, sessions.enc) to PrivateDir and shared files to Root.
func (w *Workspace) ResolvePath(filename string) string {
	switch filepath.Base(filename) {
	case FileHistory, FileSessions:
		return w.PrivatePath(filename)
	default:
		return w.SharedPath(filename)
	}
}

// CollectionsPath returns the path to the workspace's collections.json.
func (w *Workspace) CollectionsPath() string {
	return w.SharedPath(FileCollections)
}

// ConnectionsPath returns the path to the workspace's connections.json.
func (w *Workspace) ConnectionsPath() string {
	return w.SharedPath(FileConnections)
}

// HistoryPath returns the path to the workspace's isolated history.json.
func (w *Workspace) HistoryPath() string {
	return w.PrivatePath(FileHistory)
}

// SessionsPath returns the path to the workspace's isolated encrypted sessions.enc.
func (w *Workspace) SessionsPath() string {
	return w.PrivatePath(FileSessions)
}

// EnsureDirs creates Root and PrivateDir (along with missing parent dirs) using strict 0700 permissions.
func (w *Workspace) EnsureDirs() error {
	if w == nil {
		return errors.New("workspace is nil")
	}
	if err := EnsureDir(w.Root); err != nil {
		return fmt.Errorf("ensure workspace root: %w", err)
	}
	if err := EnsureDir(w.PrivateDir); err != nil {
		return fmt.Errorf("ensure workspace private dir: %w", err)
	}
	return nil
}

// EnsureDir creates dir and any missing parent directories with strict 0700 permissions.
func EnsureDir(dir string) error {
	clean := filepath.Clean(dir)
	if clean == "" || clean == "." {
		return nil
	}
	info, err := os.Stat(clean)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("path %q exists and is not a directory", clean)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Collect non-existent ancestor segments so we enforce 0700 only on directories we create.
	var toCreate []string
	cur := clean
	for {
		if _, statErr := os.Stat(cur); statErr == nil {
			break
		}
		toCreate = append(toCreate, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	if err := os.MkdirAll(clean, DirPerm); err != nil {
		return err
	}
	for i := len(toCreate) - 1; i >= 0; i-- {
		if err := os.Chmod(toCreate[i], DirPerm); err != nil {
			return err
		}
	}
	return nil
}

func resolveInputPath(cwd, homeDir, raw string) string {
	if raw == "~" && homeDir != "" {
		return homeDir
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		if homeDir != "" {
			raw = filepath.Join(homeDir, raw[2:])
		}
	}
	if !filepath.IsAbs(raw) {
		raw = filepath.Join(cwd, raw)
	}
	if abs, err := filepath.Abs(raw); err == nil {
		return abs
	}
	return filepath.Clean(raw)
}

func canonicalPath(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = resolved
	} else {
		// Walk up until an existing ancestor is found, resolve symlinks there, and re-append remainder.
		var tail []string
		cur := clean
		for {
			if resolved, rErr := filepath.EvalSymlinks(cur); rErr == nil {
				for i := len(tail) - 1; i >= 0; i-- {
					resolved = filepath.Join(resolved, tail[i])
				}
				clean = resolved
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			tail = append(tail, filepath.Base(cur))
			cur = parent
		}
	}
	if runtime.GOOS == "windows" && len(clean) >= 2 && clean[1] == ':' {
		clean = strings.ToUpper(clean[:1]) + clean[1:]
	}
	return clean
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
