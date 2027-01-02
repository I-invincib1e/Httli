package collections

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/runtime"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/workspace"
)

// Storage is the canonical collection storage schema shared with domain.
type Storage = domain.CollectionStorage

// RequestData is the canonical saved request template schema shared with domain.
type RequestData = domain.RequestData

// storagePath returns the resolved collections.json path.
func storagePath() string {
	return storage.CollectionsPath()
}

func resolveWorkspace(ws *workspace.Workspace) (*workspace.Workspace, error) {
	if ws != nil {
		return ws, nil
	}
	return storage.ResolveWorkspace()
}

func collectionsPathForWorkspace(ws *workspace.Workspace) (string, *workspace.Workspace, error) {
	resolved, err := resolveWorkspace(ws)
	if err != nil {
		return "", nil, err
	}
	return resolved.CollectionsPath(), resolved, nil
}

// InitStorage ensures the storage directory and file exist with 0700/0600 permissions.
func InitStorage() error {
	return InitStorageInWorkspace(nil)
}

// InitStorageInWorkspace ensures the collection storage directory and file exist inside ws.
func InitStorageInWorkspace(ws *workspace.Workspace) error {
	path, _, err := collectionsPathForWorkspace(ws)
	if err != nil {
		return err
	}
	if err := workspace.EnsureDir(filepath.Dir(path)); err != nil {
		return err
	}
	return workspace.UpdateFileLocked(path, func(existing []byte) ([]byte, error) {
		if len(bytes.TrimSpace(existing)) > 0 {
			return existing, nil
		}
		initial := Storage{Requests: make(map[string]RequestData)}
		data, err := json.MarshalIndent(initial, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	})
}

func decodeStorageBytes(data []byte) (Storage, error) {
	var s Storage
	if len(bytes.TrimSpace(data)) == 0 {
		s.Requests = make(map[string]RequestData)
		return s, nil
	}
	err := json.Unmarshal(data, &s)
	if s.Requests == nil {
		s.Requests = make(map[string]RequestData)
	}
	return s, err
}

func loadStorageFromWorkspace(ws *workspace.Workspace) (Storage, error) {
	path, _, err := collectionsPathForWorkspace(ws)
	if err != nil {
		return Storage{}, err
	}
	data, err := workspace.ReadFileLocked(path)
	if err != nil {
		return Storage{}, err
	}
	return decodeStorageBytes(data)
}

func encodeStorage(s Storage) ([]byte, error) {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func updateStorageInWorkspace(ws *workspace.Workspace, fn func(s *Storage) error) error {
	path, _, err := collectionsPathForWorkspace(ws)
	if err != nil {
		return err
	}
	if err := workspace.EnsureDir(filepath.Dir(path)); err != nil {
		return err
	}
	return workspace.UpdateFileLocked(path, func(existing []byte) ([]byte, error) {
		s, err := decodeStorageBytes(existing)
		if err != nil {
			return nil, err
		}
		if err := fn(&s); err != nil {
			return nil, err
		}
		return encodeStorage(s)
	})
}

func normalizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	name = strings.ToLower(name)
	if strings.Contains(name, "//") || name == "" {
		return "", fmt.Errorf("invalid collection name format: '%s'", name)
	}
	name = strings.TrimRight(name, "/")
	return name, nil
}

func exists(s Storage, name string) bool {
	_, ok := s.Requests[name]
	return ok
}

// configToRequestData converts a config.Config to a RequestData for storage.
func configToRequestData(cfg *config.Config) RequestData {
	return runtime.RequestDataFromConfig(cfg)
}

// requestDataToConfig hydrates a config.Config from stored RequestData.
func requestDataToConfig(req RequestData) *config.Config {
	cfg, err := runtime.ConfigFromRequestData(req)
	if err == nil {
		return cfg
	}
	sanitized := req
	if _, pErr := time.ParseDuration(sanitized.TimeoutStr); pErr != nil {
		sanitized.TimeoutStr = ""
	}
	if _, pErr := time.ParseDuration(sanitized.IdleTimeoutStr); pErr != nil {
		sanitized.IdleTimeoutStr = ""
	}
	cfg, _ = runtime.ConfigFromRequestData(sanitized)
	return cfg
}

// ValidateNoLiteralSecrets rejects collection entries containing literal credentials
// instead of {{VAR}} placeholders.
func ValidateNoLiteralSecrets(rd RequestData) error {
	if strings.TrimSpace(rd.BearerToken) != "" && !config.IsPlaceholderOnly(rd.BearerToken) {
		return fmt.Errorf("refusing to store literal bearer token in collection; use a {{VAR}} placeholder instead (e.g. -b '{{API_TOKEN}}')")
	}

	if strings.TrimSpace(rd.BasicAuth) != "" && !config.IsPlaceholderOnly(rd.BasicAuth) {
		parts := strings.SplitN(rd.BasicAuth, ":", 2)
		if len(parts) != 2 ||
			!config.IsPlaceholderOnly(parts[0]) ||
			(strings.TrimSpace(parts[1]) != "" && !config.IsPlaceholderOnly(parts[1])) {
			return fmt.Errorf("refusing to store literal basic auth credentials in collection; use {{VAR}} placeholders instead (e.g. -a '{{API_USER}}:{{API_PASS}}')")
		}
	}

	headerKeys := make([]string, 0, len(rd.Headers))
	for k := range rd.Headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)
	for _, k := range headerKeys {
		v := strings.TrimSpace(rd.Headers[k])
		if v == "" || !config.IsSensitiveHeader(k) {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "authorization", "proxy-authorization":
			if !config.IsPlaceholderOnly(stripAuthScheme(v)) {
				return fmt.Errorf("refusing to store literal credential in header %q; use a {{VAR}} placeholder instead (e.g. -H '%s: Bearer {{API_TOKEN}}')", k, k)
			}
		case "cookie", "set-cookie":
			if !config.IsPlaceholderOnly(v) && !cookieValuesArePlaceholders(v) {
				return fmt.Errorf("refusing to store literal cookie value in header %q; use a {{VAR}} placeholder instead", k)
			}
		default:
			if !config.IsPlaceholderOnly(v) {
				return fmt.Errorf("refusing to store literal credential in header %q; use a {{VAR}} placeholder instead", k)
			}
		}
	}

	if err := config.ValidateNoLiteralURLSecrets(rd.URL); err != nil {
		return err
	}
	for _, q := range rd.Query {
		if k, v, ok := strings.Cut(q, "="); ok && config.IsSensitiveParam(k) && strings.TrimSpace(v) != "" && !config.IsPlaceholderOnly(v) {
			return fmt.Errorf("refusing to store literal secret in query parameter %q; use a {{VAR}} placeholder instead", k)
		}
	}

	return config.ValidateNoLiteralBodySecrets(rd.Body, rd.Headers)
}

func stripAuthScheme(v string) string {
	fields := strings.Fields(v)
	if len(fields) >= 2 {
		switch strings.ToLower(fields[0]) {
		case "bearer", "basic", "token", "apikey", "digest":
			return strings.Join(fields[1:], " ")
		}
	}
	return v
}

func cookieValuesArePlaceholders(v string) bool {
	parts := strings.Split(v, ";")
	hasPair := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		hasPair = true
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			if !config.IsPlaceholderOnly(part) {
				return false
			}
			continue
		}
		val := strings.TrimSpace(kv[1])
		if val != "" && !config.IsPlaceholderOnly(val) {
			return false
		}
	}
	return hasPair
}

// SaveRequest saves a parsed config into the collection, failing if it already exists.
func SaveRequest(rawName string, cfg *config.Config) error {
	return SaveRequestInWorkspace(nil, rawName, cfg)
}

// SaveRequestInWorkspace saves a parsed config into ws's collection, failing if it already exists.
func SaveRequestInWorkspace(ws *workspace.Workspace, rawName string, cfg *config.Config) error {
	name, err := normalizeName(rawName)
	if err != nil {
		return err
	}
	rd := configToRequestData(cfg)
	if err := ValidateNoLiteralSecrets(rd); err != nil {
		return err
	}
	return updateStorageInWorkspace(ws, func(s *Storage) error {
		if exists(*s, name) {
			return fmt.Errorf("request '%s' already exists, use 'update' instead", name)
		}
		now := time.Now().Format(time.RFC3339)
		rd.CreatedAt = now
		rd.UpdatedAt = now
		s.Requests[name] = rd
		return nil
	})
}

// UpdateRequest updates an existing request in the collection.
// When cfg.SetFlags is present (CLI invocation), only explicitly passed flags are updated,
// preserving existing method, URL, headers, body, auth, timeout, and retry settings.
func UpdateRequest(rawName string, cfg *config.Config) error {
	return UpdateRequestInWorkspace(nil, rawName, cfg)
}

// UpdateRequestInWorkspace updates an existing request in ws's collection.
func UpdateRequestInWorkspace(ws *workspace.Workspace, rawName string, cfg *config.Config) error {
	name, err := normalizeName(rawName)
	if err != nil {
		return err
	}
	return updateStorageInWorkspace(ws, func(s *Storage) error {
		existing, ok := s.Requests[name]
		if !ok {
			return fmt.Errorf("request '%s' not found, use 'save' instead", name)
		}

		var rd RequestData
		if cfg.SetFlags != nil {
			merged := requestDataToConfig(existing)
			merged.ApplyOverrides(cfg)
			rd = configToRequestData(merged)
		} else {
			rd = configToRequestData(cfg)
		}

		if err := ValidateNoLiteralSecrets(rd); err != nil {
			return err
		}

		rd.CreatedAt = existing.CreatedAt     // preserve original creation time
		rd.Description = existing.Description // preserve description
		rd.Version = existing.Version
		rd.ETag = existing.ETag
		rd.OwnerID = existing.OwnerID
		rd.UpdatedBy = existing.UpdatedBy
		rd.UpdatedAt = time.Now().Format(time.RFC3339)
		s.Requests[name] = rd
		return nil
	})
}

// DescribeRequest sets or updates the description for a saved request.
func DescribeRequest(rawName, description string) error {
	return DescribeRequestInWorkspace(nil, rawName, description)
}

// DescribeRequestInWorkspace sets or updates the description for a saved request in ws.
func DescribeRequestInWorkspace(ws *workspace.Workspace, rawName, description string) error {
	name, err := normalizeName(rawName)
	if err != nil {
		return err
	}
	return updateStorageInWorkspace(ws, func(s *Storage) error {
		req, ok := s.Requests[name]
		if !ok {
			return fmt.Errorf("request '%s' not found", name)
		}
		req.Description = description
		req.UpdatedAt = time.Now().Format(time.RFC3339)
		s.Requests[name] = req
		return nil
	})
}

// DeleteRequest removes a request from the collection.
func DeleteRequest(rawName string) error {
	return DeleteRequestInWorkspace(nil, rawName)
}

// DeleteRequestInWorkspace removes a request from ws's collection.
func DeleteRequestInWorkspace(ws *workspace.Workspace, rawName string) error {
	name, err := normalizeName(rawName)
	if err != nil {
		return err
	}
	return updateStorageInWorkspace(ws, func(s *Storage) error {
		if !exists(*s, name) {
			return fmt.Errorf("request '%s' not found", name)
		}
		delete(s.Requests, name)
		return nil
	})
}

// GetRequest retrieves a saved request and builds a Config from it.
// Does NOT call InterpolateAll — callers must do that explicitly.
func GetRequest(rawName string) (*config.Config, error) {
	return GetRequestInWorkspace(nil, rawName)
}

// GetRequestInWorkspace retrieves a saved request from ws and hydrates a Config from it.
func GetRequestInWorkspace(ws *workspace.Workspace, rawName string) (*config.Config, error) {
	name, err := normalizeName(rawName)
	if err != nil {
		return nil, err
	}
	s, err := loadStorageFromWorkspace(ws)
	if err != nil {
		return nil, err
	}

	req, ok := s.Requests[name]
	if !ok {
		return nil, fmt.Errorf("request '%s' not found in collections", name)
	}

	return requestDataToConfig(req), nil
}

// ListCollections lists available saved requests, grouped by namespace, to stdout.
func ListCollections() {
	ListCollectionsTo(os.Stdout)
}

// ListCollectionsTo writes saved collections grouped by namespace to w.
func ListCollectionsTo(w io.Writer) {
	ListCollectionsToInWorkspace(nil, w)
}

// ListCollectionsToInWorkspace writes saved collections from ws grouped by namespace to w.
func ListCollectionsToInWorkspace(ws *workspace.Workspace, w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	resolved, err := resolveWorkspace(ws)
	if err != nil {
		fmt.Fprintln(w, "No collections found. Use 'httli collection save <name> [options]' to create one.")
		return
	}
	s, err := loadStorageFromWorkspace(resolved)
	if err != nil || len(s.Requests) == 0 {
		fmt.Fprintln(w, "No collections found. Use 'httli collection save <name> [options]' to create one.")
		return
	}

	var names []string
	for name := range s.Requests {
		names = append(names, name)
	}
	sort.Strings(names)

	groups := make(map[string][]string)
	var ungrouped []string

	for _, name := range names {
		if idx := strings.Index(name, "/"); idx > 0 {
			prefix := name[:idx]
			groups[prefix] = append(groups[prefix], name)
		} else {
			ungrouped = append(ungrouped, name)
		}
	}

	fmt.Fprintln(w, "Saved Requests:")

	for _, name := range ungrouped {
		req := s.Requests[name]
		orderTag := ""
		if req.Order != nil {
			orderTag = fmt.Sprintf(" (order %d)", *req.Order)
		}
		desc := ""
		if req.Description != "" {
			desc = "  # " + req.Description
		}
		fmt.Fprintf(w, "  - %s [%s %s]%s%s\n", name, req.Method, req.URL, orderTag, desc)
	}

	var prefixes []string
	for p := range groups {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)

	for _, prefix := range prefixes {
		fmt.Fprintf(w, "\n  %s/\n", prefix)
		for _, name := range groups[prefix] {
			req := s.Requests[name]
			shortName := name[len(prefix)+1:]
			orderTag := ""
			if req.Order != nil {
				orderTag = fmt.Sprintf(" (order %d)", *req.Order)
			}
			desc := ""
			if req.Description != "" {
				desc = "  # " + req.Description
			}
			fmt.Fprintf(w, "    - %s [%s %s]%s%s\n", shortName, req.Method, req.URL, orderTag, desc)
		}
	}

	if resolved != nil && resolved.IsLocal {
		fmt.Fprintf(w, "\n  (project-local: %s)\n", resolved.CollectionsPath())
	}
}

// ListAllNames returns all collection names sorted deterministically (for run-all pattern matching).
func ListAllNames() ([]string, error) {
	return ListAllNamesInWorkspace(nil)
}

// ListAllNamesInWorkspace returns all collection names in ws sorted deterministically.
func ListAllNamesInWorkspace(ws *workspace.Workspace) ([]string, error) {
	s, err := loadStorageFromWorkspace(ws)
	if err != nil {
		return nil, err
	}
	var names []string
	for name := range s.Requests {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// ResolveExecutionOrder returns targets ordered deterministically for batch execution.
// Ordering contract:
//  1. Explicit numeric "order" runs first in ascending order (ties broken alphabetically by name),
//     followed by unordered requests sorted alphabetically by name.
//  2. Capture dependencies (--capture VAR=.path -> {{VAR}}) ensure producers execute before
//     dependent consumers within the batch, preserving the base priority order among independent steps.
func ResolveExecutionOrder(targets []string) ([]string, error) {
	return ResolveExecutionOrderInWorkspace(nil, targets)
}

// ResolveExecutionOrderInWorkspace returns targets ordered deterministically using ws's collections.
func ResolveExecutionOrderInWorkspace(ws *workspace.Workspace, targets []string) ([]string, error) {
	if len(targets) <= 1 {
		return append([]string(nil), targets...), nil
	}
	s, err := loadStorageFromWorkspace(ws)
	if err != nil {
		return nil, err
	}
	return resolveStorageExecutionOrder(s, targets)
}

// ResolveExecutionOrderForStorage returns the execution order for targets inside s,
// ordering explicit --order values first (ascending, ties alphabetical) and ensuring
// --capture producers execute before requests that reference them.
func ResolveExecutionOrderForStorage(s Storage, targets []string) ([]string, error) {
	return resolveStorageExecutionOrder(s, targets)
}

func resolveStorageExecutionOrder(s Storage, targets []string) ([]string, error) {
	base := append([]string(nil), targets...)
	sort.Slice(base, func(i, j int) bool {
		ri := s.Requests[base[i]]
		rj := s.Requests[base[j]]
		if (ri.Order != nil) != (rj.Order != nil) {
			return ri.Order != nil
		}
		if ri.Order != nil && *ri.Order != *rj.Order {
			return *ri.Order < *rj.Order
		}
		return base[i] < base[j]
	})

	n := len(base)
	producers := make(map[string][]int)
	for i, name := range base {
		rd := s.Requests[name]
		for _, spec := range rd.Capture {
			varName, _, err := config.ParseCaptureSpec(spec)
			if err == nil {
				producers[varName] = append(producers[varName], i)
			}
		}
	}

	adj := make([]map[int]bool, n)
	indegree := make([]int, n)
	for i := range adj {
		adj[i] = make(map[int]bool)
	}

	for v, name := range base {
		rd := s.Requests[name]
		for _, reqVar := range collectRequestPlaceholders(rd) {
			ps := producers[reqVar]
			if len(ps) == 0 {
				continue
			}
			u := selectProducer(ps, v)
			if u < 0 || u == v || adj[u][v] {
				continue
			}
			adj[u][v] = true
			indegree[v]++
		}
	}

	done := make([]bool, n)
	ordered := make([]string, 0, n)
	for len(ordered) < n {
		next := -1
		for i := 0; i < n; i++ {
			if !done[i] && indegree[i] == 0 {
				next = i
				break
			}
		}
		if next == -1 {
			var cycle []string
			for i := 0; i < n; i++ {
				if !done[i] {
					cycle = append(cycle, base[i])
				}
			}
			return nil, fmt.Errorf("cyclic capture dependency detected among collection requests: %s", strings.Join(cycle, ", "))
		}
		done[next] = true
		ordered = append(ordered, base[next])
		for w := range adj[next] {
			indegree[w]--
		}
	}
	return ordered, nil
}

func selectProducer(producers []int, consumer int) int {
	if len(producers) == 1 {
		return producers[0]
	}
	// Multiple producers for the same variable: bind to the nearest preceding producer
	// in base priority order; if none precedes consumer, bind to the first producer != consumer.
	best := -1
	for _, p := range producers {
		if p < consumer {
			best = p
		}
	}
	if best >= 0 {
		return best
	}
	for _, p := range producers {
		if p != consumer {
			return p
		}
	}
	return -1
}

// ExportCollections writes all collections to a file.
func ExportCollections(path string) error {
	return ExportCollectionsInWorkspace(nil, path)
}

// ExportCollectionsInWorkspace writes all collections in ws to path.
func ExportCollectionsInWorkspace(ws *workspace.Workspace, path string) error {
	resolved, err := resolveWorkspace(ws)
	if err != nil {
		return err
	}
	if err := InitStorageInWorkspace(resolved); err != nil {
		return err
	}
	s, err := loadStorageFromWorkspace(resolved)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(s.Requests))
	for name := range s.Requests {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := ValidateNoLiteralSecrets(s.Requests[name]); err != nil {
			return fmt.Errorf("collection %q contains literal credentials and cannot be exported: %w", name, err)
		}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return workspace.WriteOutputFile(path, append(data, '\n'))
}

// ImportCollections reads a JSON file and merges into current storage.
// mode:
//
//	"merge"     — add new entries, skip existing (default)
//	"overwrite" — replace existing entries
//	"skip"      — skip all entries that conflict
func ImportCollections(path string, mode string) error {
	return ImportCollectionsTo(os.Stdout, path, mode)
}

// ImportCollectionsTo reads a JSON file, merges into current storage under a file lock, and reports to w.
func ImportCollectionsTo(w io.Writer, path string, mode string) error {
	return ImportCollectionsInWorkspace(nil, path, mode, w)
}

// ImportCollectionsInWorkspace reads a JSON file, merges into ws's storage under a file lock, and reports to w.
func ImportCollectionsInWorkspace(ws *workspace.Workspace, path string, mode string, w io.Writer) error {
	if w == nil {
		w = os.Stdout
	}
	resolved, err := resolveWorkspace(ws)
	if err != nil {
		return err
	}
	if err := InitStorageInWorkspace(resolved); err != nil {
		return err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read file: %w", err)
	}

	var incoming Storage
	if err := json.Unmarshal(data, &incoming); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}

	incomingNames := make([]string, 0, len(incoming.Requests))
	for name := range incoming.Requests {
		incomingNames = append(incomingNames, name)
	}
	sort.Strings(incomingNames)
	for _, name := range incomingNames {
		if err := ValidateNoLiteralSecrets(incoming.Requests[name]); err != nil {
			return fmt.Errorf("imported collection %q: %w", name, err)
		}
	}

	var added, skipped, overwritten int
	if err := updateStorageInWorkspace(resolved, func(s *Storage) error {
		added, skipped, overwritten = 0, 0, 0
		for name, req := range incoming.Requests {
			if exists(*s, name) {
				switch mode {
				case "overwrite":
					s.Requests[name] = req
					overwritten++
				case "skip":
					skipped++
				default:
					skipped++
				}
			} else {
				s.Requests[name] = req
				added++
			}
		}
		return nil
	}); err != nil {
		return err
	}

	fmt.Fprintf(w, "Import complete: %d added, %d skipped, %d overwritten\n", added, skipped, overwritten)
	return nil
}

// LoadAll returns a snapshot copy of all saved requests under shared lock.
func LoadAll() (Storage, error) {
	return LoadAllInWorkspace(nil)
}

// LoadAllInWorkspace returns a snapshot copy of all saved requests in ws under shared lock.
func LoadAllInWorkspace(ws *workspace.Workspace) (Storage, error) {
	s, err := loadStorageFromWorkspace(ws)
	if err != nil && errors.Is(err, os.ErrNotExist) {
		return Storage{Requests: make(map[string]RequestData)}, nil
	}
	return s, err
}

// DecodeDomainStorage parses raw collections.json bytes into domain.CollectionStorage.
func DecodeDomainStorage(data []byte) (domain.CollectionStorage, error) {
	var col domain.CollectionStorage
	if len(bytes.TrimSpace(data)) == 0 {
		col.Requests = make(map[string]domain.RequestData)
		return col, nil
	}
	if err := json.Unmarshal(data, &col); err != nil {
		return domain.CollectionStorage{}, err
	}
	if col.Requests == nil {
		col.Requests = make(map[string]domain.RequestData)
	}
	return col, nil
}

// SanitizeTemplateURLForSummary masks literal userinfo or sensitive query parameters in URL templates.
func SanitizeTemplateURLForSummary(rawURL string) string {
	return config.MaskURLForDisplay(rawURL)
}
