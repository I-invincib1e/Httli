package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// interpolateRe is compiled once at package level (not per-call)
var interpolateRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_]+)\s*\}\}`)

// loadedEnvKeys records keys set into process env by LoadEnv (key -> source file)
// so later .env layers can override earlier ones while genuine shell/CI vars stay untouched.
var loadedEnvKeys = make(map[string]string)

// MergedEnvFromFiles reads .env, .env.local, and .env.<envName> in order, returning merged
// values alongside each key's winning source filename.
func MergedEnvFromFiles(envName string) (map[string]string, map[string]string) {
	merged := make(map[string]string)
	sources := make(map[string]string)
	files := []string{".env", ".env.local"}
	if envName != "" {
		files = append(files, ".env."+envName)
	}
	for _, f := range files {
		for k, v := range parseEnvFile(f) {
			merged[k] = v
			sources[k] = f
		}
	}
	return merged, sources
}

// LoadEnv reads .env, .env.local, and .env.<envName> in order so later files override
// earlier files, while pre-existing shell/CI environment variables are never overwritten.
func LoadEnv(envName string) {
	external := make(map[string]bool)
	for _, pair := range os.Environ() {
		if k, _, ok := strings.Cut(pair, "="); ok {
			if _, fromHttli := loadedEnvKeys[k]; !fromHttli {
				external[k] = true
			}
		}
	}

	merged, sources := MergedEnvFromFiles(envName)
	for key, val := range merged {
		if external[key] {
			continue
		}
		_ = os.Setenv(key, val)
		loadedEnvKeys[key] = sources[key]
	}
}

func parseEnvFile(filename string) map[string]string {
	result := make(map[string]string)
	data, err := os.ReadFile(filename)
	if err != nil {
		return result
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Strip trailing \r (Windows line endings)
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])
			val = strings.Trim(val, `"'`)
			if key != "" {
				result[key] = val
			}
		}
	}
	return result
}

func loadFile(filename string) {
	for key, val := range parseEnvFile(filename) {
		// Only set if not already defined in the environment
		if _, exists := os.LookupEnv(key); !exists {
			os.Setenv(key, val)
		}
	}
}

// BuildEnvMap builds an isolated environment map for envName by layering
// .env -> .env.local -> .env.<envName> without mutating process env vars.
// Genuine external process env vars take precedence over file values.
func BuildEnvMap(envName string) map[string]string {
	merged, _ := MergedEnvFromFiles(envName)
	for _, pair := range os.Environ() {
		if k, v, ok := strings.Cut(pair, "="); ok {
			if _, fromHttli := loadedEnvKeys[k]; !fromHttli {
				merged[k] = v
			}
		}
	}
	return merged
}

// Interpolate replaces {{VAR}} patterns with env vars.
// If ignoreMissing is false, it returns an error when a variable is not found.
func Interpolate(s string, ignoreMissing bool) (string, error) {
	return InterpolateWithLookup(s, ignoreMissing, os.LookupEnv)
}

// InterpolateWithLookup replaces {{VAR}} patterns using the supplied lookup callback.
func InterpolateWithLookup(s string, ignoreMissing bool, lookup func(string) (string, bool)) (string, error) {
	var extractErr error
	res := interpolateRe.ReplaceAllStringFunc(s, func(m string) string {
		match := interpolateRe.FindStringSubmatch(m)
		if len(match) > 1 {
			if val, exists := lookup(match[1]); exists {
				return val
			} else if !ignoreMissing {
				extractErr = fmt.Errorf("environment variable '%s' not found", match[1])
			}
		}
		return m
	})
	return res, extractErr
}
