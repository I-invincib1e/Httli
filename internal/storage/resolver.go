package storage

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/I-invincib1e/httli/internal/workspace"
)

var (
	workspaceOverrideMu  sync.RWMutex
	workspaceOverrideDir string
)

// SetWorkspaceDir overrides the resolved workspace root directory (equivalent to --workspace).
func SetWorkspaceDir(dir string) {
	workspaceOverrideMu.Lock()
	defer workspaceOverrideMu.Unlock()
	workspaceOverrideDir = dir
}

// WorkspaceDir returns the configured --workspace override directory, if any.
func WorkspaceDir() string {
	workspaceOverrideMu.RLock()
	defer workspaceOverrideMu.RUnlock()
	return workspaceOverrideDir
}

// ResolveWorkspace resolves the active workspace using precedence:
// --workspace flag (or SetWorkspaceDir) > HTTLI_HOME > ./.httli > ~/.httli/.
func ResolveWorkspace() (*workspace.Workspace, error) {
	var args []string
	if len(os.Args) > 1 {
		args = os.Args[1:]
	}
	return workspace.Resolve(workspace.ResolveOptions{
		WorkspaceFlag: WorkspaceDir(),
		Args:          args,
	})
}

func baseDirFallback() string {
	localDir := filepath.Join(".", ".httli")
	if info, err := os.Stat(localDir); err == nil && info.IsDir() {
		if abs, err := filepath.Abs(localDir); err == nil {
			return abs
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".httli")
	}
	return filepath.Join(home, ".httli")
}

// ResolvePath returns the full path for a given filename within the active workspace.
// Shared files (collections.json, connections.json) live in Workspace.Root;
// private per-user files (history.json, sessions.enc) live in Workspace.PrivateDir.
func ResolvePath(filename string) string {
	ws, err := ResolveWorkspace()
	if err == nil && ws != nil {
		return ws.ResolvePath(filename)
	}
	return filepath.Join(baseDirFallback(), filename)
}

// CollectionsPath returns the active shared collections.json path.
func CollectionsPath() string {
	return ResolvePath(workspace.FileCollections)
}

// ConnectionsPath returns the active shared connections.json path.
func ConnectionsPath() string {
	return ResolvePath(workspace.FileConnections)
}

// HistoryPath returns the active private history.json path.
func HistoryPath() string {
	return ResolvePath(workspace.FileHistory)
}

// SessionsPath returns the active private sessions.enc path.
func SessionsPath() string {
	return ResolvePath(workspace.FileSessions)
}

// EnsureDir creates the parent directory for a given path with 0700 permissions if it doesn't exist.
func EnsureDir(path string) error {
	return workspace.EnsureDir(filepath.Dir(path))
}

// IsProjectLocal returns true if storage is using a project-local .httli/ directory.
func IsProjectLocal() bool {
	ws, err := ResolveWorkspace()
	if err == nil && ws != nil {
		return ws.IsLocal
	}
	base := baseDirFallback()
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	return base != filepath.Join(home, ".httli")
}
