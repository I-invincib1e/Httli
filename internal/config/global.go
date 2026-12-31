package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// GlobalConfig holds optional user-level defaults from ~/.httli/config.json.
type GlobalConfig struct {
	DefaultEnv string `json:"default_env"`
}

// Global holds process-wide CLI configuration defaults.
//
// Deprecated: Use runtime.Context.DefaultEnv instead of package-global mutable state.
var Global GlobalConfig

// LoadGlobalConfig loads `~/.httli/config.json`. Soft failure (doesn't panic).
//
// Deprecated: Use runtime.Context.DefaultEnv instead of package-global mutable state.
func LoadGlobalConfig() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	path := filepath.Join(home, ".httli", "config.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return err // it's clean to ignore
	}
	return json.Unmarshal(data, &Global)
}
